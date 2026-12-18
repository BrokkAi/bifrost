//! Python lowering into the language-neutral executable-semantics IR.
//!
//! This module deliberately interprets tree-sitter nodes and fields directly.
//! Graph construction, abrupt-completion routing, cleanup specialization, and
//! physical adjacency storage remain owned by the shared semantic substrate.

use brokk_bifrost_core::analyzer::tree_walk::children_by_field_name;
use brokk_bifrost_semantic::analyzer::semantic::inventory::{
    ProcedureInventoryBuilder, ProcedureInventoryOutcome,
};
use brokk_bifrost_semantic::analyzer::semantic::operand_obligations::{
    OperandObligationAccount, OperandOwner, OperandSlot, RequiredAbort,
};

#[derive(Clone, Copy)]
enum LexicalInputFlow {
    Flow(ValueId, ValueFlowKind),
    MutableCapture,
    UnsupportedCapture,
    None,
}

#[cfg(test)]
thread_local! {
    static OPERAND_OBLIGATION_TEST_FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static OPERAND_OBLIGATION_BYPASS_CONVERSION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static OPERAND_OBLIGATION_DROP_IDENTIFIER_NEXT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
use brokk_bifrost_semantic::analyzer::semantic::lowering::DecompositionExpansion;
use brokk_bifrost_semantic::analyzer::semantic::lowering::{
    AwaitScaffold, CallSiteScaffold, ProcedureLoweringStart,
};
use brokk_bifrost_semantic::analyzer::semantic::lowering::{
    CleanupRoutePlanner, CleanupSpecialization, ControlTarget, PointMetadata,
    ProcedureLoweringError, ProcedureLoweringSession, drive_procedure_work, finish_procedure_with,
    formal_multiplicity, lower_procedure_batch_classified, missing_field, node_text,
    nonempty_node_text, source_anchor,
};

use brokk_bifrost_semantic::analyzer::semantic::lowering::DecompositionStep;

use brokk_bifrost_semantic::analyzer::semantic::lowering::ShortCircuitKind;

use brokk_bifrost_semantic::analyzer::semantic::lowering::charge_lowering_traversal_step as charge_python_binding_step;

use brokk_bifrost_semantic::analyzer::semantic::lowering::field_matches;

use brokk_bifrost_semantic::analyzer::semantic::lowering::ordered_decomposition_steps;

use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_sequential_work;

use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_short_circuit_condition;
use std::cell::{Cell, OnceCell};
use std::sync::Arc;

use tree_sitter::Node;

use crate::analyzer::python::lexical_scope::python_lexical_scope_inventory_bounded;

use brokk_bifrost_analysis::analyzer::lexical_definitions::PythonMethodBinding;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner;
use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_with_nodes;
use brokk_bifrost_analysis::analyzer::semantic::cfg::{
    CleanupRegionId, CompletionKind, CompletionRequest, CompletionRoute, ProcedureCfgBuilder,
    ScopeBinding, ScopeFrameId,
};

use brokk_bifrost_semantic::analyzer::semantic::service::{
    LoweringFailure, ProgramSemanticsLowerer,
};

use brokk_bifrost_semantic::analyzer::semantic::service::SemanticAdapterIdentity;

use brokk_bifrost_analysis::analyzer::store::structural_vocabulary::{
    StructuralFormatIdentity, structural_format_identity,
};

use brokk_bifrost_analysis::analyzer::semantic::structural_identity::{
    StructuralNodeIndex, record_source_point, source_point,
};

use brokk_bifrost_analysis::analyzer::semantic::structural_identity::StructuralNodeIndexOutcome;

use brokk_bifrost_analysis::analyzer::semantic::*;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use crate::analyzer::PythonAnalyzer;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_python::bindings::{
    PythonDirectScopeBinding, PythonDirectScopeBindingKind, PythonLexicalNameResolution,
    PythonLexicalScopeInventory, is_comprehension, python_callable_receiver_binding_is_stable,
    python_capture_unstable_name, python_comprehension_binds_name_at_bounded,
    python_direct_scope_bindings_bounded, python_module_or_class_scope_binds_name_bounded,
    python_receiver_canonical_name, python_receiver_canonical_name_for, python_semantic_name,
    python_semantic_name_for, python_type_parameters, python_type_parameters_bind_name_bounded,
};
use brokk_bifrost_python::imports::{
    python_assignment_chain, python_import_infos_from_node,
    python_local_module_alias_path_before_filtered,
};
use brokk_bifrost_python::runtime_values::python_runtime_keyed_access_seed;
use brokk_bifrost_python::structural::{
    PythonDictionaryKeyValue, python_dictionary_key_value, python_exact_dictionary_string_key,
};
use brokk_bifrost_python::syntax::{
    diagnostic_declaration_identifier, is_attribute_identifier,
    python_attribute_names_nested_class_through_current_receiver_bounded,
    python_plain_string_literal, python_static_attribute_path,
};

mod dictionary_keys;

/// The python adapter lever (#11570): `levers/python-adapter.tokens`. Add a line there
/// when a change alters the semantics this lowerer publishes for unchanged
/// source; see `.agents/docs/cache-identity-levers.md`.
fn adapter_version() -> &'static [u8] {
    brokk_bifrost_core::lever_label!("python-value-semantics", "python-adapter.tokens").as_bytes()
}

const PYTHON_UNKNOWN_ITERATION_ELEMENT: &str = "python.unknown_iteration_element";
const PYTHON_UNKNOWN_UNPACK_ELEMENT: &str = "python.unknown_unpack_element";
const PYTHON_UNKNOWN_AUGMENTED_ASSIGNMENT: &str = "python.unknown_augmented_assignment";

impl_program_semantics_provider!(PythonAnalyzer, |analyzer| PythonSemanticLowerer::new(
    analyzer
));

struct PythonSemanticLowerer;

impl PythonSemanticLowerer {
    fn new(_analyzer: &PythonAnalyzer) -> Self {
        Self
    }
}

impl PythonAnalyzer {
    /// Obtain the production lowerer for store-backed semantic test fixtures.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn semantic_lowerer_for_test(&self) -> impl ProgramSemanticsLowerer {
        PythonSemanticLowerer::new(self)
    }
}

pub(super) fn policy_lowering_identity(
    models: Option<&brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
) -> SemanticAdapterIdentity {
    policy_lowering_identity_for_dependencies(
        brokk_bifrost_analysis::analyzer::semantic::lowering::semantic_model_dependency_fingerprint(
            models,
            b"python-semantic-model-set-v1\0",
        ),
    )
}

fn policy_lowering_identity_for_dependencies(
    dependencies: DependencyFingerprint,
) -> SemanticAdapterIdentity {
    python_identity_for_format(dependencies, structural_format_identity(Language::Python))
}

fn python_identity_for_format(
    dependencies: DependencyFingerprint,
    format: StructuralFormatIdentity,
) -> SemanticAdapterIdentity {
    SemanticAdapterIdentity::for_adapter(
        "python",
        adapter_version(),
        b"python-intrafile-execution-defaults-v1",
        format.dependency_fingerprint_with_legacy(
            b"bifrost.python-semantic.structural-facts-dependency.v1",
            dependencies,
        ),
    )
}

impl ProgramSemanticsLowerer for PythonSemanticLowerer {
    fn identity(&self) -> SemanticAdapterIdentity {
        python_identity_for_format(
            DependencyFingerprint::hash_bytes(b"no-intrafile-dependencies"),
            structural_format_identity(Language::Python),
        )
    }

    fn capabilities(&self) -> SemanticCapabilities {
        python_capabilities()
    }

    fn procedure_inventory(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticProcedureInventory>, SemanticProviderError> {
        let outcome = match enumerate_procedures(file, prepared, budget, cancellation)? {
            ProcedureEnumeration::Complete {
                value,
                inventory_work,
                ..
            } => SemanticOutcome::Complete {
                value: value
                    .specs
                    .into_iter()
                    .map(|spec| SemanticProcedureInventoryEntry {
                        locator: spec.locator,
                        kind: spec.kind,
                        source_range_holes: spec.source_range_holes,
                    })
                    .collect(),
                work: inventory_work,
            },
            ProcedureEnumeration::ExceededBudget { exceeded, work } => {
                SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                }
            }
            ProcedureEnumeration::Cancelled { work } => SemanticOutcome::Cancelled {
                partial: None,
                work,
            },
            ProcedureEnumeration::Unknown { work } => SemanticOutcome::Unknown {
                partial: None,
                work,
            },
        };
        Ok(Some(outcome))
    }

    fn lower(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError> {
        self.lower_classified(file, prepared, budget, cancellation, memory_owner)
            .map_err(|failure| failure.error)
    }

    fn lower_classified(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        _memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, LoweringFailure> {
        let (
            mut specs,
            mut module_bindings,
            module_has_wildcard_import,
            mut module_slots_unproved,
            scope_nodes,
            class_constructors,
            local_lambda_targets,
            initial_work,
        ) = match enumerate_procedures(file, prepared, budget, cancellation)? {
            ProcedureEnumeration::Complete {
                value,
                initial_work,
                ..
            } => (
                value.specs,
                value.module_bindings,
                value.module_has_wildcard_import,
                value.module_slots_unproved,
                value.scope_nodes,
                value.class_constructors,
                value.local_lambda_targets,
                initial_work,
            ),
            ProcedureEnumeration::ExceededBudget { exceeded, work } => {
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                });
            }
            ProcedureEnumeration::Cancelled { work } => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                });
            }
            ProcedureEnumeration::Unknown { work } => {
                return Ok(SemanticOutcome::Unknown {
                    partial: None,
                    work,
                });
            }
        };

        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "python.semantic.work file={:?} phase=inventory nested={}",
                file.rel_path(),
                initial_work.nested_entries,
            )
        });
        // Value mappings carry the structural identity of their own source
        // occurrence, so a query anchored on an ordinary structural row can
        // reach the executable value there. A refused index stops lowering.
        let mut initial_work = initial_work;
        let structural_node_index = match StructuralNodeIndex::for_source(
            &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
            prepared,
            budget.limits().nested_entries,
            budget,
            cancellation,
        )? {
            StructuralNodeIndexOutcome::Complete { index, work_items } => {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "python.semantic.work file={:?} phase=structural_index nested={work_items}",
                        file.rel_path(),
                    )
                });
                initial_work = initial_work.conservative_add(SemanticWork {
                    nested_entries: work_items,
                    ..SemanticWork::default()
                });
                Some(index)
            }
            StructuralNodeIndexOutcome::Exceeded { minimum_work_items } => {
                let work = initial_work.conservative_add(SemanticWork {
                    nested_entries: minimum_work_items,
                    ..SemanticWork::default()
                });
                let exceeded = budget
                    .check_admission(work)
                    .expect_err("structural index exceeds its semantic budget");
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                });
            }
            StructuralNodeIndexOutcome::Cancelled => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: initial_work,
                });
            }
        };
        let structural_node_index = structural_node_index.as_ref();

        let mut binding_steps = 0usize;
        let module_proofs = complete_module_variable_inventory(
            &scope_nodes,
            prepared.source(),
            &mut module_bindings,
            &mut specs,
            module_has_wildcard_import,
            module_slots_unproved,
            || {
                binding_steps = binding_steps.saturating_add(1);
                !cancellation.is_cancelled()
            },
        );
        let mut prepass_work = SemanticWork {
            nested_entries: binding_steps,
            ..SemanticWork::default()
        };
        let Some((class_names, builtin_proofs, binding_text_bytes)) = module_proofs else {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: initial_work.conservative_add(prepass_work),
            });
        };
        initial_work = initial_work.conservative_add(SemanticWork {
            owned_text_bytes: binding_text_bytes,
            ..SemanticWork::default()
        });

        let mut hazard_steps = 0usize;
        let hazards =
            brokk_bifrost_python::source_facts::PythonModuleMutationFacts::collect_bounded(
                prepared.tree().root_node(),
                prepared.source(),
                || {
                    hazard_steps = hazard_steps.saturating_add(1);
                    !cancellation.is_cancelled()
                },
            );
        prepass_work = prepass_work.conservative_add(SemanticWork {
            nested_entries: hazard_steps,
            ..SemanticWork::default()
        });
        let module_dynamic_hazards = match hazards {
            Some(hazards) => hazards.dynamic_hazard_ranges().collect(),
            None if cancellation.is_cancelled() => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: initial_work.conservative_add(prepass_work),
                });
            }
            None if !brokk_bifrost_python::source_facts::python_module_mutation_facts_root_supported(
                prepared.tree().root_node(),
            ) => {
                module_slots_unproved = true;
                HashSet::default()
            }
            None => unreachable!("mutation facts stopped without cancellation on a well-formed module"),
        };

        let mut binding_inventories = HashMap::default();
        // These proofs depend only on this prepared file. Keep them local and
        // initialize only after a procedure passes its existing admission work.
        let proven_instance_fields = OnceCell::new();
        let frame_access_imports = OnceCell::new();
        lower_procedure_batch_classified(
            &mut specs,
            initial_work,
            prepass_work,
            budget,
            cancellation,
            |spec, staged_budget, cancellation| {
                let local_lambda_targets = local_lambda_targets.get(&spec.id);
                lower_procedure(
                    file,
                    prepared,
                    spec,
                    &module_bindings,
                    module_has_wildcard_import,
                    module_slots_unproved,
                    &module_dynamic_hazards,
                    &class_names,
                    &class_constructors,
                    local_lambda_targets,
                    builtin_proofs,
                    structural_node_index,
                    &mut binding_inventories,
                    &proven_instance_fields,
                    &frame_access_imports,
                    cancellation,
                    staged_budget,
                )
            },
        )
    }
}

fn python_capabilities() -> SemanticCapabilities {
    let mut builder =
        brokk_bifrost_analysis::analyzer::semantic::capabilities::tree_sitter_adapter_capabilities(
        );
    for capability in [
        SemanticCapability::AsyncSuspendResume,
        SemanticCapability::GeneratorSuspension,
        // Partial: assigned module names use shared slots; reflective and
        // cross-module mutations and unbinding retain explicit gaps.
        SemanticCapability::StaticMemory,
    ] {
        builder = builder.partial(capability);
    }
    builder = builder.unsupported(SemanticCapability::NonLocalControl);
    builder.build()
}

#[derive(Clone)]
struct ProcedureSpec<'tree> {
    id: ProcedureId,
    callable: Node<'tree>,
    body: Node<'tree>,
    locator: SemanticLocator,
    lexical_parent: Option<ProcedureId>,
    kind: ProcedureKind,
    properties: ProcedureProperties,
    mutable_captures: HashSet<Box<str>>,
    source_range_holes: Vec<SourceSpan>,
}

struct PythonProcedureInventory<'tree> {
    specs: Vec<ProcedureSpec<'tree>>,
    module_bindings: HashMap<Box<str>, PythonModuleBinding<'tree>>,
    module_has_wildcard_import: bool,
    module_slots_unproved: bool,
    scope_nodes: Vec<Node<'tree>>,
    class_constructors: HashMap<usize, ProcedureId>,
    local_lambda_targets: HashMap<ProcedureId, HashMap<usize, ProcedureId>>,
}

enum PythonModuleBinding<'tree> {
    Class(Node<'tree>),
    Import(PythonModuleImport<'tree>),
    Variable(Node<'tree>),
    UnstableVariable,
    Other,
}

#[derive(Clone)]
struct PythonModuleImport<'tree> {
    candidates: Box<[PythonModuleImportCandidate]>,
    namespace_path: Option<Box<[Box<str>]>>,
    /// The first binding occurrence of the imported name. A read of the name
    /// from a callable loads the module-global storage this declares.
    declaration: Node<'tree>,
}

#[derive(Clone)]
struct PythonModuleImportCandidate {
    written_path: Box<[Box<str>]>,
    consumed_attributes: usize,
    unaliased_namespace_import: bool,
}

/// Whether each builtin this lowering reads still denotes its builtin at the
/// module level. A module binding of the same name, or a wildcard import that
/// could introduce one, removes the proof for that name alone.
#[derive(Debug, Clone, Copy)]
struct PythonBuiltinProofs {
    range: bool,
    exception: bool,
    base_exception: bool,
    name_error: bool,
    unbound_local_error: bool,
    object: bool,
    str: bool,
    isinstance: bool,
    hasattr: bool,
    r#type: bool,
}

type ProcedureEnumeration<'tree> = ProcedureInventoryOutcome<PythonProcedureInventory<'tree>>;

struct ProcedureEnumerationFrame<'tree> {
    node: Node<'tree>,
    lexical_parent: Option<ProcedureId>,
    declaration_path: usize,
    entry_precharged: bool,
}

fn enumerate_procedures<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<ProcedureEnumeration<'tree>, SemanticProviderError> {
    let root = prepared.tree().root_node();
    let mut inventory =
        ProcedureInventoryBuilder::new(file, prepared.dialect(), root, "python-source", budget)?;
    let mut specs: Vec<ProcedureSpec<'tree>> = Vec::new();
    let mut final_dispatch =
        brokk_bifrost_python::syntax::PythonFinalDispatch::new(root, prepared.source());
    let mut module_bindings: HashMap<Box<str>, PythonModuleBinding<'tree>> = HashMap::default();
    let mut module_wildcard_import = false;
    let mut module_binding_steps = 0usize;
    let mut module_slots_unproved = false;
    let ascii_source = prepared.source().is_ascii();
    let mut scope_nodes = Vec::new();
    let mut local_lambda_targets = HashMap::<ProcedureId, HashMap<usize, ProcedureId>>::default();
    let mut stack = vec![ProcedureEnumerationFrame {
        node: root,
        lexical_parent: None,
        declaration_path: inventory.root_path(),
        entry_precharged: false,
    }];

    while let Some(frame) = stack.pop() {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }
        if !frame.entry_precharged
            && let Err(stop) = inventory.charge_traversal_entry()
        {
            return Ok(stop.into_outcome());
        }
        if !module_slots_unproved {
            let source = prepared.source();
            let names = brokk_bifrost_python::source_facts::PYTHON_MODULE_NAMESPACE_NAMES;
            module_slots_unproved = match frame.node.kind() {
                "identifier" => node_text(source, frame.node).is_some_and(|name| {
                    names.contains(&name) || (!ascii_source && !name.is_ascii())
                }),
                "string" => brokk_bifrost_python::decode_python_string_value(frame.node, source)
                    .ok()
                    .is_some_and(|value| names.contains(&value.as_str())),
                _ => false,
            };
        }

        if matches!(
            frame.node.kind(),
            "module" | "function_definition" | "lambda" | "class_definition"
        ) {
            scope_nodes.push(frame.node);
        }

        if frame.lexical_parent.is_none() && frame.declaration_path == inventory.root_path() {
            let mut binding_scan_cancelled = false;
            let mut binding_scan_exceeded = None;
            let bindings =
                python_direct_scope_bindings_bounded(frame.node, prepared.source(), || {
                    module_binding_steps += 1;
                    if cancellation.is_cancelled() {
                        binding_scan_cancelled = true;
                        return false;
                    }
                    match inventory.charge_traversal_entry() {
                        Ok(()) => true,
                        Err(stop) => {
                            binding_scan_exceeded = Some(stop);
                            false
                        }
                    }
                });
            let Some(bindings) = bindings else {
                if binding_scan_cancelled {
                    return Ok(inventory.cancelled());
                }
                let stop =
                    binding_scan_exceeded.expect("bounded binding scan stopped without a cause");
                return Ok(stop.into_outcome());
            };
            if frame.node.kind() == "import_from_statement"
                && named_children(frame.node)
                    .into_iter()
                    .any(|child| child.kind() == "wildcard_import")
            {
                module_wildcard_import = true;
            }
            for binding in bindings {
                let Some(name) = node_text(prepared.source(), binding.declaration) else {
                    continue;
                };
                let next = python_module_binding(frame.node, &binding, name, prepared.source());
                if let Some(existing) = module_bindings.get_mut(name) {
                    let compatible = match (&mut *existing, next) {
                        (
                            PythonModuleBinding::Import(existing),
                            PythonModuleBinding::Import(next),
                        ) => merge_python_namespace_imports(existing, next),
                        _ => false,
                    };
                    if !compatible {
                        // Different module paths in conditional branches do
                        // not establish one class or member surface.
                        *existing = PythonModuleBinding::Other;
                    }
                    continue;
                }
                if let Err(stop) = inventory.observe_additional_work(SemanticWork {
                    owned_text_bytes: name.len(),
                    ..SemanticWork::default()
                }) {
                    return Ok(stop.into_outcome());
                }
                module_bindings.insert(name.into(), next);
            }
        }

        // The inventory already visits declarations to allocate their own
        // procedures. Record ownership holes here without another tree walk.
        if is_nested_execution_boundary(frame.node)
            && let Some(body) = frame.node.child_by_field_name("body")
            && let Some(owner) = frame.lexical_parent.or_else(|| {
                specs
                    .first()
                    .filter(|spec| spec.kind == ProcedureKind::Initializer)
                    .map(|spec| spec.id)
            })
        {
            let hole = source_anchor(body, 0)
                .map_err(SemanticProviderError::invalid_identity)?
                .span();
            let holes = &mut specs[owner.index()].source_range_holes;
            // Preorder discovery makes nested bodies follow their containing
            // hole. Retain only the outermost excluded body.
            if !holes.last().is_some_and(|previous| {
                previous.start_byte() <= hole.start_byte() && hole.end_byte() <= previous.end_byte()
            }) {
                // This vector moves into lowering, where retained entries are
                // charged once alongside the rest of the procedure's rows.
                holes.push(hole);
            }
        }
        let child_path = frame.declaration_path;
        let mut container_body_scope = None;
        if let Some(segment_kind) = declaration_container_kind(frame.node) {
            let name = declaration_container_name(prepared.source(), frame.node);
            let anchor =
                source_anchor(frame.node, 0).map_err(SemanticProviderError::invalid_identity)?;
            let container_path = inventory.push_container(
                frame.declaration_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )?;
            if let Some(body) = frame.node.child_by_field_name("body") {
                container_body_scope = Some((body.id(), container_path));
            }
        }

        let mut callable_body_scope = None;
        if let Some((kind, segment_kind, body, properties)) = callable_shape(
            prepared.source(),
            frame.node,
            frame.lexical_parent,
            &mut final_dispatch,
        ) {
            let name = callable_name(prepared.source(), frame.node);
            let anchor =
                source_anchor(frame.node, 0).map_err(SemanticProviderError::invalid_identity)?;
            let identity = match inventory.allocate_procedure(
                child_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )? {
                Ok(identity) => identity,
                Err(stop) => return Ok(stop.into_outcome()),
            };
            if kind == ProcedureKind::Lambda
                && let Some(owner) = frame.lexical_parent
                && !properties.is_generator
                && !frame.node.has_error()
            {
                // Defaults have definition-time effects this path does not lower.
                let mut plain_formals = true;
                if let Some(parameters) = frame.node.child_by_field_name("parameters") {
                    let mut cursor = parameters.walk();
                    for parameter in parameters.named_children(&mut cursor) {
                        if cancellation.is_cancelled() {
                            return Ok(inventory.cancelled());
                        }
                        if let Err(stop) = inventory.charge_traversal_entry() {
                            return Ok(stop.into_outcome());
                        }
                        if !matches!(parameter.kind(), "identifier" | "comment") {
                            plain_formals = false;
                            break;
                        }
                    }
                }
                if plain_formals {
                    local_lambda_targets
                        .entry(owner)
                        .or_default()
                        .insert(frame.node.id(), identity.id);
                }
            }
            specs.push(ProcedureSpec {
                id: identity.id,
                callable: frame.node,
                body,
                locator: identity.locator,
                lexical_parent: frame.lexical_parent,
                kind,
                properties,
                mutable_captures: HashSet::default(),
                source_range_holes: Vec::new(),
            });
            if kind != ProcedureKind::Initializer {
                callable_body_scope = Some((body.id(), identity.id, identity.declaration_path));
            }
        }

        if frame.node.kind() == "nonlocal_statement"
            && let Some(callable) = frame.lexical_parent
        {
            for declaration in named_children(frame.node) {
                let name = python_semantic_name(declaration, prepared.source());
                // Capture writes are not modeled yet. Conservatively open this
                // name in enclosing callables; a nearer binding may shadow it.
                // Reuse enumeration rather than rescanning each ancestor body.
                let mut ancestor = specs[callable.index()].lexical_parent;
                while let Some(owner) = ancestor {
                    if cancellation.is_cancelled() {
                        return Ok(inventory.cancelled());
                    }
                    if let Err(stop) = inventory.observe_additional_work(SemanticWork {
                        nested_entries: 1,
                        owned_text_bytes: name.len(),
                        ..SemanticWork::default()
                    }) {
                        return Ok(stop.into_outcome());
                    }
                    let spec = &mut specs[owner.index()];
                    assert_eq!(spec.id, owner);
                    spec.mutable_captures.insert(name.as_ref().into());
                    ancestor = spec.lexical_parent;
                }
            }
        }

        for child_index in (0..frame.node.child_count()).rev() {
            if cancellation.is_cancelled() {
                return Ok(inventory.cancelled());
            }
            let Some(child) = frame
                .node
                .child(child_index)
                .filter(|child| child.is_named())
            else {
                continue;
            };
            if let Err(stop) = inventory.charge_traversal_entry() {
                return Ok(stop.into_outcome());
            }
            let child_path = container_body_scope
                .filter(|(body_id, _)| *body_id == child.id())
                .map(|(_, path)| path)
                .unwrap_or(child_path);
            let (lexical_parent, declaration_path) = callable_body_scope
                .filter(|(body_id, _, _)| *body_id == child.id())
                .map(|(_, procedure, path)| (Some(procedure), path))
                .unwrap_or((frame.lexical_parent, child_path));
            stack.push(ProcedureEnumerationFrame {
                node: child,
                lexical_parent,
                declaration_path,
                entry_precharged: true,
            });
        }
    }

    let class_constructors = specs
        .iter()
        .filter(|spec| spec.kind == ProcedureKind::Constructor)
        .filter_map(|spec| {
            let class = enclosing_class_definition(spec.callable)?;
            Some((class.id(), spec.id))
        })
        .collect();
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "python.semantic.work file={:?} phase=inventory_bindings nested={module_binding_steps}",
            file.rel_path(),
        )
    });
    Ok(inventory.complete(PythonProcedureInventory {
        specs,
        module_bindings,
        module_has_wildcard_import: module_wildcard_import,
        module_slots_unproved,
        scope_nodes,
        class_constructors,
        local_lambda_targets,
    }))
}

fn complete_module_variable_inventory<'tree>(
    scope_nodes: &[Node<'tree>],
    source: &str,
    module_bindings: &mut HashMap<Box<str>, PythonModuleBinding<'tree>>,
    specs: &mut [ProcedureSpec<'tree>],
    wildcard: bool,
    module_slots_unproved: bool,
    mut step: impl FnMut() -> bool,
) -> Option<(HashSet<Box<str>>, PythonBuiltinProofs, usize)> {
    let mut module_first = HashMap::<Box<str>, Node<'tree>>::default();
    let mut global_first = HashMap::<Box<str>, Node<'tree>>::default();
    let mut variable_names = HashSet::<Box<str>>::default();
    for scope_node in scope_nodes {
        let scope = PythonLexicalScopeInventory::collect_bounded(
            *scope_node,
            source,
            std::iter::empty::<String>(),
            &mut step,
        )?;
        let module = scope_node.kind() == "module";
        let globals: HashSet<&str> = scope.global_names().collect();
        for node in scope.binding_nodes() {
            if !step() {
                return None;
            }
            let Some(name) = node_text(source, node) else {
                continue;
            };
            let target = if module {
                Some(&mut module_first)
            } else if globals.contains(name) {
                Some(&mut global_first)
            } else {
                None
            };
            if let Some(target) = target {
                let slot = target.entry(name.into()).or_insert(node);
                if node.start_byte() < slot.start_byte() {
                    *slot = node;
                }
            }
        }
        for node in scope.binding_write_nodes() {
            if !step() {
                return None;
            }
            let Some(name) = node_text(source, node) else {
                continue;
            };
            let mut parent = node.parent();
            let mut annotation_only = false;
            while let Some(current) = parent {
                if !step() {
                    return None;
                }
                if current.kind() == "assignment" {
                    annotation_only = current.child_by_field_name("right").is_none();
                    break;
                }
                if current.id() == scope_node.id()
                    || matches!(
                        current.kind(),
                        "for_statement"
                            | "with_statement"
                            | "delete_statement"
                            | "named_expression"
                            | "augmented_assignment"
                    )
                {
                    break;
                }
                parent = current.parent();
            }
            if !annotation_only && (module || globals.contains(name)) {
                variable_names.insert(name.into());
            }
        }
    }
    let binding_text_bytes = variable_names.iter().map(|name| name.len()).sum();
    for name in variable_names {
        if !step() {
            return None;
        }
        if module_slots_unproved || (name.is_ascii() && python_capture_unstable_name(&name)) {
            module_bindings.insert(name, PythonModuleBinding::UnstableVariable);
            continue;
        }
        let anchor = module_first
            .get(name.as_ref())
            .or_else(|| global_first.get(name.as_ref()))
            .expect("variable has a binding occurrence");
        module_bindings.insert(name, PythonModuleBinding::Variable(*anchor));
    }
    if !wildcard {
        for spec in specs {
            if spec.properties.call_boundary == ProcedureCallBoundary::Unknown
                && builtin_descriptor_preserves_call_boundary(
                    spec.callable,
                    source,
                    module_bindings,
                    &mut step,
                )?
            {
                spec.properties.call_boundary = ProcedureCallBoundary::Direct;
            }
        }
    }
    let unshadowed = |name: &str| !module_bindings.contains_key(name) && !wildcard;
    let builtin_proofs = PythonBuiltinProofs {
        range: unshadowed("range"),
        exception: unshadowed("Exception"),
        base_exception: unshadowed("BaseException"),
        name_error: unshadowed("NameError"),
        unbound_local_error: unshadowed("UnboundLocalError"),
        object: unshadowed("object"),
        str: unshadowed("str"),
        isinstance: unshadowed("isinstance"),
        hasattr: unshadowed("hasattr"),
        r#type: unshadowed("type"),
    };
    let class_names = module_bindings
        .iter()
        .filter_map(|(name, binding)| {
            matches!(binding, PythonModuleBinding::Class(_)).then_some(name.clone())
        })
        .collect();
    Some((class_names, builtin_proofs, binding_text_bytes))
}

fn python_module_binding<'tree>(
    node: Node<'tree>,
    scope_binding: &PythonDirectScopeBinding<'tree>,
    local_name: &str,
    source: &str,
) -> PythonModuleBinding<'tree> {
    if scope_binding.kind == PythonDirectScopeBindingKind::ClassDeclaration {
        return PythonModuleBinding::Class(node);
    }
    if !matches!(node.kind(), "import_statement" | "import_from_statement") {
        return PythonModuleBinding::Other;
    }
    let matches = python_import_infos_from_node(node, source)
        .into_iter()
        .filter(|import| !import.is_wildcard && import.local_name() == Some(local_name));
    let mut binding: Option<PythonModuleImport<'tree>> = None;
    for import in matches {
        let Some(path) = import.path else {
            return PythonModuleBinding::Other;
        };
        let is_namespace_import = path.kind == Some(StructuredImportPathKind::Namespace);
        let consumed_attributes =
            if path.kind == Some(StructuredImportPathKind::Namespace) && import.alias.is_none() {
                path.segments.len().saturating_sub(1)
            } else {
                0
            };
        let namespace_path = is_namespace_import.then(|| {
            let segments = if import.alias.is_some() {
                vec![local_name.to_owned()]
            } else {
                let binding_segment_count = path.segments.len().saturating_sub(consumed_attributes);
                path.segments[..binding_segment_count].to_vec()
            };
            segments
                .into_iter()
                .map(String::into_boxed_str)
                .collect::<Vec<_>>()
                .into_boxed_slice()
        });
        let written_path: Box<[Box<str>]> = path
            .segments
            .iter()
            .cloned()
            .map(String::into_boxed_str)
            .collect();
        let next = PythonModuleImport {
            candidates: Box::new([PythonModuleImportCandidate {
                written_path,
                consumed_attributes,
                unaliased_namespace_import: path.kind == Some(StructuredImportPathKind::Namespace)
                    && import.alias.is_none(),
            }]),
            namespace_path,
            declaration: scope_binding.declaration,
        };
        if let Some(binding) = binding.as_mut() {
            if !merge_python_namespace_imports(binding, next) {
                return PythonModuleBinding::Other;
            }
        } else {
            binding = Some(next);
        }
    }
    binding.map_or(PythonModuleBinding::Other, PythonModuleBinding::Import)
}

fn merge_python_namespace_imports<'tree>(
    existing: &mut PythonModuleImport<'tree>,
    next: PythonModuleImport<'tree>,
) -> bool {
    let Some(namespace_path) = existing.namespace_path.as_ref() else {
        return false;
    };
    if next.namespace_path.as_ref() != Some(namespace_path)
        || existing
            .candidates
            .iter()
            .chain(next.candidates.iter())
            .any(|candidate| candidate.written_path.is_empty())
    {
        return false;
    }
    let mut candidates = existing.candidates.to_vec();
    for candidate in next.candidates {
        if !candidates.iter().any(|existing| {
            existing.written_path == candidate.written_path
                && existing.consumed_attributes == candidate.consumed_attributes
        }) {
            candidates.push(candidate);
        }
    }
    existing.candidates = candidates.into_boxed_slice();
    true
}

/// The built-in descriptors keep the authored callable's parameters and
/// returns; the existing method-binding lowering accounts for their receiver.
/// Prove the built-in identity in an ordinary class namespace rather than
/// trusting the decorator's spelling. Other scopes and transformations remain
/// unknown until their name and namespace contracts are modeled.
fn builtin_descriptor_preserves_call_boundary(
    callable: Node<'_>,
    source: &str,
    module_bindings: &HashMap<Box<str>, PythonModuleBinding<'_>>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    if !scope_step() {
        return None;
    }
    let decorated = callable.parent().expect("decorated callable has a parent");
    debug_assert_eq!(decorated.kind(), "decorated_definition");
    let Some(class) = decorated.parent().and_then(|body| body.parent()) else {
        return Some(false);
    };
    if class.kind() != "class_definition"
        || class
            .child_by_field_name("superclasses")
            .is_some_and(|bases| bases.named_child_count() != 0)
    {
        return Some(false);
    }
    let parent = class
        .parent()
        .expect("class declaration has an enclosing scope");
    let outer = if parent.kind() == "decorated_definition" {
        parent
            .parent()
            .expect("decorated class has an enclosing scope")
    } else {
        parent
    };
    if outer.kind() != "module" {
        return Some(false);
    }
    let mut expression = None;
    let mut cursor = decorated.walk();
    for child in decorated.named_children(&mut cursor) {
        if !scope_step() {
            return None;
        }
        if child.kind() == "decorator" {
            if expression.is_some() {
                return Some(false);
            }
            expression = child.named_child(0);
        }
    }
    let Some(expression) = expression.filter(|node| node.kind() == "identifier") else {
        return Some(false);
    };
    let Some(name @ ("staticmethod" | "classmethod")) = node_text(source, expression) else {
        return Some(false);
    };
    if module_bindings.contains_key(name) {
        return Some(false);
    }
    python_module_or_class_scope_binds_name_bounded(class, name, source, scope_step)
        .map(|shadowed| !shadowed)
}

fn declaration_container_kind(node: Node<'_>) -> Option<DeclarationSegmentKind> {
    (node.kind() == "class_definition").then_some(DeclarationSegmentKind::Type)
}

use brokk_bifrost_analysis::analyzer::common::declaration_container_name;

fn callable_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    if node.kind() == "module" {
        return Some(FILE_INITIALIZER_SEGMENT_NAME.into());
    }
    brokk_bifrost_semantic::analyzer::semantic::lowering::callable_name_with_binding(
        source,
        node,
        || enclosing_binding_name(source, node),
    )
}

fn enclosing_binding_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let mut value = node;
    loop {
        let parent = value.parent()?;
        match parent.kind() {
            "parenthesized_expression" => value = parent,
            "assignment" if field_matches(parent, "right", value) => {
                return parent
                    .child_by_field_name("left")
                    .and_then(|left| nonempty_node_text(source, left))
                    .map(Box::<str>::from);
            }
            "named_expression" if field_matches(parent, "value", value) => {
                return parent
                    .child_by_field_name("name")
                    .and_then(|name| nonempty_node_text(source, name))
                    .map(Box::<str>::from);
            }
            _ => return None,
        }
    }
}

fn callable_shape<'tree>(
    source: &str,
    node: Node<'tree>,
    lexical_parent: Option<ProcedureId>,
    final_dispatch: &mut brokk_bifrost_python::syntax::PythonFinalDispatch<'tree, '_>,
) -> Option<(
    ProcedureKind,
    DeclarationSegmentKind,
    Node<'tree>,
    ProcedureProperties,
)> {
    if node.kind() == "module" {
        let has_statements = named_children(node).into_iter().any(|statement| {
            let statement = if statement.kind() == "decorated_definition" {
                statement
                    .child_by_field_name("definition")
                    .unwrap_or(statement)
            } else {
                statement
            };
            !matches!(
                statement.kind(),
                "comment" | "function_definition" | "class_definition"
            )
        });
        return has_statements.then_some((
            ProcedureKind::Initializer,
            DeclarationSegmentKind::Initializer,
            node,
            ProcedureProperties {
                is_static: true,
                is_synthetic: true,
                invocation: ProcedureInvocationKind::Immediate,
                ..ProcedureProperties::new(brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation)
            },
        ));
    }
    let (kind, segment_kind, body) = match node.kind() {
        "function_definition" => {
            let kind = python_function_kind(node, lexical_parent);
            // `__init__` is Python's constructor: a class call `A(...)`
            // dispatches to it, and the dispatch oracle matches a class
            // definition only against Constructor-kind procedures
            // (`procedure_matches_definition`). The method-kind gate keeps a
            // module-level `def __init__` an ordinary function.
            let kind = if kind == ProcedureKind::Method
                && callable_name(source, node).as_deref() == Some("__init__")
            {
                ProcedureKind::Constructor
            } else {
                kind
            };
            let segment = match kind {
                ProcedureKind::Method => DeclarationSegmentKind::Method,
                ProcedureKind::Constructor => DeclarationSegmentKind::Constructor,
                ProcedureKind::LocalFunction => DeclarationSegmentKind::LocalFunction,
                _ => DeclarationSegmentKind::Function,
            };
            (kind, segment, callable_body(node)?)
        }
        "lambda" => (
            ProcedureKind::Lambda,
            DeclarationSegmentKind::Lambda,
            callable_body(node)?,
        ),
        _ => return None,
    };
    let is_async = has_direct_token(node, "async");
    let is_generator = body_contains_yield(body);
    // A decorator may replace the function object that callers invoke, so the
    // authored parameters and returns are not an authoritative call boundary.
    // This deliberately uses only the AST relationship: even wraps-like
    // metadata does not prove that the replacement preserves the boundary.
    let call_boundary = if node
        .parent()
        .is_some_and(|parent| parent.kind() == "decorated_definition")
    {
        ProcedureCallBoundary::Unknown
    } else {
        ProcedureCallBoundary::Direct
    };
    let dispatch_extensibility = final_dispatch.dispatch(node);
    Some((
        kind,
        segment_kind,
        body,
        ProcedureProperties {
            is_async,
            is_generator,
            is_static: false,
            is_synthetic: false,
            invocation: if is_async || is_generator {
                ProcedureInvocationKind::Deferred
            } else {
                ProcedureInvocationKind::Immediate
            },
            construction_return: if kind == ProcedureKind::Constructor {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::PreservesAllocation
            } else {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation
            },
            dispatch_extensibility,
            call_boundary,
            receiver_binding: if formal_parameter_slots_for_owner(Language::Python, node, source)
                .is_some_and(|layout| layout.python_binding == Some(PythonMethodBinding::Class))
            {
                brokk_bifrost_analysis::analyzer::semantic::ProcedureReceiverBinding::Class
            } else {
                brokk_bifrost_analysis::analyzer::semantic::ProcedureReceiverBinding::Instance
            },
        },
    ))
}

fn enclosing_class_definition(node: Node<'_>) -> Option<Node<'_>> {
    let mut parent = node.parent();
    while let Some(candidate) = parent {
        match candidate.kind() {
            "class_definition" => return Some(candidate),
            "function_definition" | "lambda" => return None,
            _ => parent = candidate.parent(),
        }
    }
    None
}

fn enclosing_class_name<'source>(source: &'source str, node: Node<'_>) -> Option<&'source str> {
    enclosing_class_definition(node)
        .and_then(|class| class.child_by_field_name("name"))
        .and_then(|name| node_text(source, name))
}

fn python_function_kind(node: Node<'_>, lexical_parent: Option<ProcedureId>) -> ProcedureKind {
    let mut parent = node.parent();
    while let Some(candidate) = parent {
        match candidate.kind() {
            "decorated_definition" | "block" => parent = candidate.parent(),
            "class_definition" => return ProcedureKind::Method,
            "function_definition" | "lambda" => return ProcedureKind::LocalFunction,
            _ => parent = candidate.parent(),
        }
    }
    if lexical_parent.is_some() {
        ProcedureKind::LocalFunction
    } else {
        ProcedureKind::Function
    }
}

fn callable_body(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("body")
}

use brokk_bifrost_core::analyzer::tree_walk::has_child_of_kind as has_direct_token;

fn body_contains_yield(body: Node<'_>) -> bool {
    // Nested defaults execute in this scope; nested callable/class bodies do not.
    brokk_bifrost_analysis::analyzer::tree_walk::body_contains_kind_with_children(
        body,
        "yield",
        brokk_bifrost_python::bindings::python_executable_scope_children,
    )
}

/// Builtins whose call reads the calling frame's local namespace without
/// receiving it as an argument.
fn reads_calling_frame(name: &str) -> bool {
    matches!(name, "locals" | "vars" | "dir" | "eval" | "exec")
}

/// Names that withhold a fresh-container or local-list certificate. This is
/// wider than `reads_calling_frame`, which also drives LocalFlow gaps: the
/// frame-object routes (`currentframe`, `_getframe`, `stack`, `f_*`) and the
/// `builtins` module only keep a proof from being issued, so an ordinary
/// function that happens to be named `stack` loses a certificate but never
/// makes other local-flow answers incomplete.
fn frame_access_name(name: &str) -> bool {
    reads_calling_frame(name)
        || matches!(
            name,
            "breakpoint"
                | "_getframe"
                | "currentframe"
                | "f_locals"
                | "f_back"
                | "f_globals"
                | "stack"
                | "builtins"
                | "__builtins__"
        )
}

/// Builtins that can reach the caller's frame when called. `dir` only returns
/// names, and the frame attributes (`currentframe`, `_getframe`, `stack`,
/// `f_*`) need an `f_locals` or `f_globals` access inside the function, which
/// the per-callable screen catches. A plain local named `stack` is not a
/// frame access.
fn aliases_calling_frame(name: &str) -> bool {
    matches!(
        name,
        "locals" | "vars" | "eval" | "exec" | "breakpoint" | "builtins" | "__builtins__"
    )
}

/// File-local bindings that name a frame-access object under another name,
/// such as `from builtins import locals as scope`, plus whether the file
/// contains a frame-access identifier outside a direct call position.
/// Computed once per prepared file and shared by the local-list proof and the
/// syntactic guard.
#[derive(Default, Debug)]
struct PythonFrameAccessImports {
    aliases: HashSet<Box<str>>,
    /// A frame-access name was used somewhere other than as the direct
    /// function of a call (an assignment alias, an argument, a container
    /// entry, an import binding, and so on). No function in the file can
    /// prove a fresh container then.
    file_fails_closed: bool,
}

/// Collect frame-access import bindings and unsafe frame-name uses from the
/// file. Any import of a frame-access name under any binding name is
/// recorded, and every function whose callable references that binding fails
/// closed. A frame-access identifier outside the direct function position of
/// a call can alias the frame object itself, so it fails the whole file
/// closed. A `builtins`/`__builtins__` receiver of an attribute whose
/// attribute is not itself a frame-access name (for example `builtins.len`)
/// is ordinary module use; `builtins.locals`, `builtins.eval` and any other
/// frame-access use still fail. A frame-access identifier in attribute-field
/// position is exempt only when that attribute is the direct function of a
/// call (`x.locals()`); an uncalled `x.locals` or `b.eval` can alias the
/// builtin and fails the file closed. Any non-ASCII identifier also fails the
/// whole file closed: Python normalizes identifiers with NFKC, so a fullwidth
/// spelling of a frame-access name would otherwise compare unequal while
/// binding the same builtin. Import statements are classified by their
/// bindings, so their identifiers skip the frame-name test, but their
/// spelling still gets the non-ASCII test. A wildcard import
/// binds only the original names, which the identifier screen already
/// matches when used.
fn python_frame_access_imports(
    root: Node<'_>,
    source: &str,
    cancellation: &CancellationToken,
) -> Result<PythonFrameAccessImports, PythonLoweringError> {
    let mut aliases: HashSet<Box<str>> = HashSet::default();
    let mut file_fails_closed = false;
    let mut visited = 0usize;
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        visited += 1;
        if visited.is_multiple_of(1024) && cancellation.is_cancelled() {
            return Err(PythonLoweringError::Cancelled(Box::default()));
        }
        if node.kind() == "identifier"
            && node_text(source, node).is_some_and(|name| !name.is_ascii())
        {
            file_fails_closed = true;
            break;
        }
        if node.kind() == "identifier"
            && let Some(name) = node_text(source, node)
            && aliases_calling_frame(name)
            && !node.parent().is_some_and(|parent| {
                (parent.kind() == "attribute"
                    && field_matches(parent, "attribute", node)
                    && parent.parent().is_some_and(|caller| {
                        caller.kind() == "call" && field_matches(caller, "function", parent)
                    }))
                    || (parent.kind() == "call" && field_matches(parent, "function", node))
                    || (matches!(name, "builtins" | "__builtins__")
                        && parent.kind() == "attribute"
                        && field_matches(parent, "object", node)
                        && parent
                            .child_by_field_name("attribute")
                            .is_none_or(|attribute| {
                                node_text(source, attribute).is_none_or(|attribute_name| {
                                    !aliases_calling_frame(attribute_name)
                                })
                            }))
            })
        {
            file_fails_closed = true;
            break;
        }
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            // Import identifiers skip the general walk, so check their
            // spelling here: `from builtins import locals as <fullwidth
            // scope>` binds the NFKC-normalized name `scope`.
            let mut import_nodes = vec![node];
            while let Some(import_node) = import_nodes.pop() {
                if import_node.kind() == "identifier"
                    && node_text(source, import_node).is_some_and(|name| !name.is_ascii())
                {
                    file_fails_closed = true;
                    break;
                }
                let mut cursor = import_node.walk();
                import_nodes.extend(import_node.named_children(&mut cursor));
            }
            if file_fails_closed {
                break;
            }
            let mut cursor = node.walk();
            for imported in node.children_by_field_name("name", &mut cursor) {
                let (name_node, bound_node) = if imported.kind() == "aliased_import" {
                    let Some(name) = imported.child_by_field_name("name") else {
                        continue;
                    };
                    let Some(alias) = imported.child_by_field_name("alias") else {
                        continue;
                    };
                    (name, alias)
                } else {
                    (imported, imported)
                };
                let imported_name = if name_node.kind() == "dotted_name" {
                    let mut inner = name_node.walk();
                    name_node
                        .named_children(&mut inner)
                        .filter(|child| child.kind() == "identifier")
                        .last()
                } else {
                    Some(name_node)
                };
                let Some(imported_name) = imported_name.and_then(|node| node_text(source, node))
                else {
                    continue;
                };
                if frame_access_name(imported_name)
                    && let Some(bound) = node_text(source, bound_node)
                {
                    aliases.insert(Box::<str>::from(bound));
                }
            }
            continue;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    Ok(PythonFrameAccessImports {
        aliases,
        file_fails_closed,
    })
}

/// Whether this identifier can read the calling frame, so a local can be
/// rebound without being named. The list proof and the syntactic guard share
/// this screen, including file-local import aliases.
fn calls_read_the_calling_frame(
    node: Node<'_>,
    source: &str,
    imports: &PythonFrameAccessImports,
) -> bool {
    node.kind() == "identifier"
        && node_text(source, node)
            .is_some_and(|name| frame_access_name(name) || imports.aliases.contains(name))
}

/// Whether a lowered callable is an optimized function scope, whose locals
/// live in fast slots.
fn is_function_scope(callable: Node<'_>) -> bool {
    matches!(callable.kind(), "function_definition" | "lambda")
}

/// Whether some call in this procedure's own body can rebind one of its
/// locals without a projected binding event, so no local-flow proof in the
/// procedure holds. The names may be rebound, so a match only keeps local-flow
/// proofs open; it never establishes a fact. A nested callable has its own
/// frame and sees only the enclosing locals it captures.
///
/// A function or lambda body resolves every local at compile time to a fast
/// slot, which `eval`, `exec` and a `locals()` snapshot cannot rebind; those
/// calls only read the frame, so `call_expression` records the gap at the
/// call's own point. A debugger entered through `breakpoint()` can assign a
/// fast local through `frame.f_locals`. A module or class body has no fast
/// slots: `exec` and `eval` there can bind a name in the namespace the body
/// reads.
fn body_rebinds_locals_dynamically(source: &str, callable: Node<'_>, body: Node<'_>) -> bool {
    let function_scope = is_function_scope(callable);
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node.id() != callable.id() && is_nested_execution_boundary(node) {
            stack.extend(brokk_bifrost_python::bindings::python_executable_scope_children(node));
            continue;
        }
        if node.kind() == "call"
            && let Some(function) = node.child_by_field_name("function")
            && function.kind() == "identifier"
            && node_text(source, function).is_some_and(|name| {
                name == "breakpoint" || (!function_scope && reads_calling_frame(name))
            })
        {
            return true;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

type PythonLoweringError = ProcedureLoweringError;

type EdgeTarget = ControlTarget;

#[derive(Debug, Clone, Copy)]
enum Work<'tree> {
    Statement {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    Expression {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    ComprehensionClause {
        node: Node<'tree>,
        index: usize,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    // A statement condition only routes control, preserving the shared arm
    // targets that scope conditional analysis evidence.
    Condition {
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
    },
    // A condition evaluated as an expression must also retain the selected
    // operand value before continuing along its truth edge.
    ValueCondition {
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
    },
}

#[derive(Debug, Clone, Copy)]
struct CleanupRegion<'tree> {
    id: CleanupRegionId,
    body: CleanupBody<'tree>,
    outer_scope: ScopeFrameId,
}

#[derive(Debug, Clone, Copy)]
enum CleanupBody<'tree> {
    Statement(Node<'tree>),
    Unbind {
        node: Node<'tree>,
        value: ValueId,
    },
    /// A `with` statement runs the implicit `__exit__` of every context
    /// manager it entered at the construct's own exit, so the region carries
    /// the statement whose clause names those context managers. `after` is the
    /// statement's own exit point, where a suppressed exception resumes.
    WithStatement {
        node: Node<'tree>,
        after: ProgramPointId,
    },
}

impl<'tree> CleanupBody<'tree> {
    const fn source_node(self) -> Node<'tree> {
        match self {
            Self::Statement(node)
            | Self::Unbind { node, .. }
            | Self::WithStatement { node, .. } => node,
        }
    }
}

struct ComprehensionBindings<'tree> {
    values: HashMap<Box<str>, ValueId>,
    outer_iterables: Vec<Node<'tree>>,
    clauses: Vec<Node<'tree>>,
}

/// Spell names inside one procedure using its enclosing compiler class context.
/// Nested callable/class bodies have separate procedures; their headers execute
/// in this context. An all-underscore class has no private prefix.
fn python_procedure_name<'a>(
    name: &'a str,
    private_prefix: Option<&str>,
) -> std::borrow::Cow<'a, str> {
    if let Some(tail) = name.strip_prefix("__")
        && !name.ends_with("__")
        && !name.contains('.')
        && let Some(prefix) = private_prefix
    {
        return format!("{prefix}{tail}").into();
    }
    name.into()
}

const PYTHON_DICT_ITEMS_PROOF_NODE_LIMIT: usize = 8192;
const PYTHON_DICT_ITEMS_ALTERNATIVE_LIMIT: usize = 8192;

fn python_dict_cell(source: &str, expression: Node<'_>) -> Option<PythonDictCell> {
    if let Some(key) = python_exact_dictionary_string_key(expression, source) {
        return Some(PythonDictCell::Property(key.into()));
    }
    match python_dictionary_key_value(expression, source)? {
        PythonDictionaryKeyValue::Integer {
            negative: false,
            magnitude,
        } => magnitude.parse().ok().map(PythonDictCell::Index),
        PythonDictionaryKeyValue::Boolean(value) => {
            Some(PythonDictCell::Index(if value { 1 } else { 0 }))
        }
        PythonDictionaryKeyValue::String(_) | PythonDictionaryKeyValue::Integer { .. } => None,
        PythonDictionaryKeyValue::None => None,
    }
}

fn python_items_method_receiver<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if call.kind() != "call" || !call_arguments(call).is_empty() {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() != "attribute"
        || function
            .child_by_field_name("attribute")
            .and_then(|name| node_text(source, name))
            != Some("items")
    {
        return None;
    }
    function.child_by_field_name("object")
}

fn python_exact_dict_literal_keys<'tree>(
    literal: Node<'tree>,
    source: &str,
) -> Option<(Vec<PythonDictKey<'tree>>, bool)> {
    let mut keys: Vec<PythonDictKey<'tree>> = Vec::new();
    let mut has_unknown_key = false;
    for entry in named_children(literal) {
        if entry.kind() != "pair" {
            return None;
        }
        let key = entry.child_by_field_name("key")?;
        entry.child_by_field_name("value")?;
        if let Some(cell) = python_dict_cell(source, key) {
            if !keys.iter().any(|existing| existing.cell == cell) {
                keys.push(PythonDictKey {
                    cell,
                    expression: key,
                });
            }
        } else {
            has_unknown_key = true;
        }
    }
    Some((keys, has_unknown_key))
}

fn python_dict_in_control_flow(node: Node<'_>, callable: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent == callable {
            return false;
        }
        if matches!(
            parent.kind(),
            "if_statement"
                | "elif_clause"
                | "else_clause"
                | "while_statement"
                | "for_statement"
                | "try_statement"
                | "except_clause"
                | "finally_clause"
                | "with_statement"
                | "match_statement"
                | "case_clause"
        ) {
            return true;
        }
        current = parent.parent();
    }
    true
}

fn python_direct_local_name<'source, 'tree>(
    node: Node<'tree>,
    source: &'source str,
    bindings: &PythonLexicalScopeInventory<'tree>,
) -> Option<&'source str> {
    let name = node_text(source, node)?;
    (node.kind() == "identifier"
        && bindings.name_resolution_at(name, node) == PythonLexicalNameResolution::Local)
        .then_some(name)
}

fn python_add_dict_key<'tree>(
    root: &mut PythonDictRootProof<'tree>,
    expression: Node<'tree>,
    source: &str,
) {
    if let Some(cell) = python_dict_cell(source, expression) {
        if !root.keys.iter().any(|existing| existing.cell == cell) {
            root.keys.push(PythonDictKey { cell, expression });
        }
    } else {
        root.has_unknown_key = true;
    }
}

fn python_is_simple_identifier_assignment<'tree>(
    assignment: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if assignment.kind() != "assignment" {
        return None;
    }
    let left = assignment.child_by_field_name("left")?;
    let right = assignment.child_by_field_name("right")?;
    matches!(left.kind(), "identifier" | "keyword_identifier").then_some((left, right))
}

fn python_reference_is_supported_dict_use<'tree>(
    node: Node<'_>,
    callable: Node<'_>,
    source: &str,
    calls: &HashMap<usize, PythonDictItemsCallProof<'tree>>,
    loops: &HashMap<usize, PythonDictItemsLoopProof<'tree>>,
    writes: &HashSet<usize>,
    aliases: &HashSet<usize>,
) -> bool {
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if parent == callable {
            break;
        }
        if is_nested_scope_kind(parent.kind()) {
            return false;
        }
        ancestor = parent.parent();
    }
    if node
        .parent()
        .is_some_and(|parent| parent.kind() == "assignment" && field_matches(parent, "left", node))
    {
        return true;
    }
    if node.parent().is_some_and(|parent| {
        parent.kind() == "assignment"
            && field_matches(parent, "right", node)
            && aliases.contains(&parent.id())
            && parent
                .child_by_field_name("left")
                .is_some_and(|left| matches!(left.kind(), "identifier" | "keyword_identifier"))
    }) {
        return true;
    }
    if let Some(subscript) = node
        .parent()
        .filter(|parent| parent.kind() == "subscript" && field_matches(*parent, "value", node))
    {
        let mut target = subscript;
        let mut parent = target.parent();
        while let Some(wrapper) = parent.filter(|wrapper| {
            matches!(
                wrapper.kind(),
                "pattern_list"
                    | "tuple_pattern"
                    | "list_pattern"
                    | "tuple"
                    | "list"
                    | "expression_list"
                    | "parenthesized_expression"
                    | "as_pattern"
                    | "as_pattern_target"
            )
        }) {
            target = wrapper;
            parent = wrapper.parent();
        }
        return match parent {
            Some(parent)
                if parent.kind() == "assignment" && field_matches(parent, "left", target) =>
            {
                writes.contains(&parent.id())
            }
            Some(parent)
                if matches!(
                    parent.kind(),
                    "augmented_assignment" | "delete_statement" | "for_statement"
                ) && field_matches(parent, "left", target) =>
            {
                false
            }
            Some(parent)
                if matches!(parent.kind(), "with_item" | "with_clause" | "except_clause") =>
            {
                false
            }
            Some(parent) if parent.kind() == "delete_statement" => false,
            _ => true,
        };
    }
    if node.parent().is_some_and(|attribute| {
        attribute.kind() == "attribute"
            && field_matches(attribute, "object", node)
            && attribute
                .parent()
                .is_some_and(|call| call.kind() == "call" && calls.contains_key(&call.id()))
            && attribute
                .child_by_field_name("attribute")
                .and_then(|member| node_text(source, member))
                == Some("items")
    }) {
        return true;
    }
    if node.parent().is_some_and(|parent| {
        parent.kind() == "for_statement"
            && field_matches(parent, "right", node)
            && loops.contains_key(&parent.id())
    }) {
        return true;
    }
    false
}

fn collect_python_dict_items_proofs<'tree>(
    callable: Node<'tree>,
    source: &str,
    bindings: &PythonLexicalScopeInventory<'tree>,
    mutable_captures: &HashSet<Box<str>>,
    frame_imports: &PythonFrameAccessImports,
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
) -> Result<PythonDictItemsProofs<'tree>, PythonLoweringError> {
    if callable.kind() != "function_definition" {
        return Ok(PythonDictItemsProofs::default());
    }
    let proof_scope = callable
        .parent()
        .filter(|parent| parent.kind() == "decorated_definition")
        .unwrap_or(callable);
    if frame_imports.file_fails_closed
        || !python_constant_local_syntax(proof_scope, source).names_safe
    {
        return Ok(PythonDictItemsProofs::default());
    }
    let Some(body) = callable.child_by_field_name("body") else {
        return Ok(PythonDictItemsProofs::default());
    };

    let mut all_nodes = Vec::new();
    let mut statements = Vec::new();
    let mut stack = vec![(body, false)];
    while let Some((node, nested)) = stack.pop() {
        charge_python_binding_step(builder, cancellation)?;
        if all_nodes.len() == PYTHON_DICT_ITEMS_PROOF_NODE_LIMIT {
            return Ok(PythonDictItemsProofs::default());
        }
        all_nodes.push(node);
        if !nested && matches!(node.kind(), "assignment" | "for_statement") {
            statements.push(node);
        }
        if node != body && is_nested_scope_kind(node.kind()) {
            stack.extend(
                named_children(node)
                    .into_iter()
                    .rev()
                    .map(|child| (child, true)),
            );
            continue;
        }
        stack.extend(
            named_children(node)
                .into_iter()
                .rev()
                .map(|child| (child, nested)),
        );
    }
    if all_nodes
        .iter()
        .any(|node| calls_read_the_calling_frame(*node, source, frame_imports))
        || all_nodes.iter().any(|node| {
            node.kind() == "assignment"
                && node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "assignment")
        })
    {
        return Ok(PythonDictItemsProofs::default());
    }
    statements.sort_by_key(|node| (node.start_byte(), node.end_byte()));

    let mut roots: HashMap<usize, PythonDictRootProof<'tree>> = HashMap::default();
    let mut calls: HashMap<usize, PythonDictItemsCallProof<'tree>> = HashMap::default();
    let mut loops: HashMap<usize, PythonDictItemsLoopProof<'tree>> = HashMap::default();
    let mut write_roots: HashMap<usize, usize> = HashMap::default();
    let mut dict_names: HashMap<Box<str>, usize> = HashMap::default();
    let mut view_names_at: HashMap<Box<str>, usize> = HashMap::default();
    let mut names_for_root: HashMap<Box<str>, HashSet<usize>> = HashMap::default();
    let mut names_for_view: HashMap<Box<str>, HashSet<usize>> = HashMap::default();
    let mut alias_assignments = HashSet::default();
    let mut invalid_roots = HashSet::default();
    let mut generated_alternatives = 0usize;

    for statement in statements {
        if statement.kind() == "for_statement" {
            if python_dict_in_control_flow(statement, callable) {
                continue;
            }
            if statement
                .child_by_field_name("left")
                .and_then(python_dict_items_target_binders)
                .is_none()
            {
                continue;
            }
            let Some(iterable) = statement.child_by_field_name("right") else {
                continue;
            };
            let (call_proof, new_call) =
                if let Some(receiver) = python_items_method_receiver(iterable, source) {
                    let Some(name) = python_direct_local_name(receiver, source, bindings) else {
                        continue;
                    };
                    let Some(&root) = dict_names.get(name) else {
                        continue;
                    };
                    if !roots.contains_key(&root) {
                        continue;
                    }
                    if invalid_roots.contains(&root) {
                        continue;
                    }
                    (PythonDictItemsCallProof { root, receiver }, true)
                } else if iterable.kind() == "identifier" {
                    let Some(name) = python_direct_local_name(iterable, source, bindings) else {
                        continue;
                    };
                    let Some(&call_id) = view_names_at.get(name) else {
                        continue;
                    };
                    let Some(&proof) = calls.get(&call_id) else {
                        continue;
                    };
                    if invalid_roots.contains(&proof.root) {
                        continue;
                    }
                    (proof, false)
                } else {
                    continue;
                };
            let Some(root_proof) = roots.get(&call_proof.root) else {
                continue;
            };
            let alternatives = if root_proof.has_unknown_key {
                1
            } else {
                root_proof.keys.len()
            };
            if generated_alternatives
                .checked_add(alternatives)
                .is_none_or(|total| total > PYTHON_DICT_ITEMS_ALTERNATIVE_LIMIT)
            {
                // Do not retain a partial identity proof for a root whose
                // iteration alternatives exceed the bounded lowering budget.
                // Final filtering removes its calls and stores as well.
                invalid_roots.insert(call_proof.root);
                continue;
            }
            for _ in 0..alternatives {
                charge_python_binding_step(builder, cancellation)?;
            }
            generated_alternatives += alternatives;
            if new_call {
                calls.insert(iterable.id(), call_proof);
            }
            loops.insert(
                statement.id(),
                PythonDictItemsLoopProof {
                    call: call_proof,
                    key_count: root_proof.keys.len(),
                    has_unknown_key: root_proof.has_unknown_key,
                },
            );
            continue;
        }

        if python_dict_in_control_flow(statement, callable) {
            if let Some((left, _)) = python_is_simple_identifier_assignment(statement)
                && let Some(name) = node_text(source, left)
            {
                if let Some(root) = dict_names.get(name) {
                    invalid_roots.insert(*root);
                }
                if let Some(call) = view_names_at.get(name).and_then(|call| calls.get(call)) {
                    invalid_roots.insert(call.root);
                }
            }
            if let Some(left) = statement.child_by_field_name("left")
                && left.kind() == "subscript"
                && let Some(base) = left.child_by_field_name("value")
                && let Some(name) = python_direct_local_name(base, source, bindings)
                && let Some(root) = dict_names.get(name)
            {
                invalid_roots.insert(*root);
            }
            continue;
        }

        if let Some(left) = statement.child_by_field_name("left")
            && left.kind() == "subscript"
            && let Some(base) = left.child_by_field_name("value")
            && let Some(name) = python_direct_local_name(base, source, bindings)
            && let Some(&root) = dict_names.get(name)
        {
            if let Some(key) = left.child_by_field_name("subscript")
                && let Some(root_proof) = roots.get_mut(&root)
                && python_scalar_subscript_key(key).is_some()
                && python_dict_cell(source, key).is_some()
                && !root_proof.has_unknown_key
            {
                python_add_dict_key(root_proof, key, source);
                write_roots.insert(statement.id(), root);
            } else {
                // A dynamic key invokes user-defined hashing and equality
                // against an already reachable dictionary. Its effects can
                // mutate the mapping, so it is outside this local proof.
                invalid_roots.insert(root);
            }
            continue;
        }

        let Some((left, right)) = python_is_simple_identifier_assignment(statement) else {
            continue;
        };
        let Some(target) = python_direct_local_name(left, source, bindings) else {
            continue;
        };
        let target = Box::<str>::from(target);
        dict_names.remove(&target);
        view_names_at.remove(&target);

        if right.kind() == "dictionary" && !mutable_captures.contains(target.as_ref()) {
            let Some((keys, has_unknown_key)) = python_exact_dict_literal_keys(right, source)
            else {
                continue;
            };
            let root = right.id();
            roots.insert(
                root,
                PythonDictRootProof {
                    keys,
                    has_unknown_key,
                },
            );
            dict_names.insert(target.clone(), root);
            names_for_root.entry(target).or_default().insert(root);
            continue;
        }

        if right.kind() == "identifier"
            && let Some(name) = python_direct_local_name(right, source, bindings)
        {
            if let Some(&root) = dict_names.get(name) {
                dict_names.insert(target.clone(), root);
                names_for_root.entry(target).or_default().insert(root);
                alias_assignments.insert(statement.id());
                continue;
            }
            if let Some(&call) = view_names_at.get(name) {
                view_names_at.insert(target.clone(), call);
                if let Some(proof) = calls.get(&call) {
                    names_for_view.entry(target).or_default().insert(proof.root);
                }
                alias_assignments.insert(statement.id());
                continue;
            }
        }

        if let Some(receiver) = python_items_method_receiver(right, source)
            && let Some(name) = python_direct_local_name(receiver, source, bindings)
            && let Some(&root) = dict_names.get(name)
            && !invalid_roots.contains(&root)
        {
            let proof = PythonDictItemsCallProof { root, receiver };
            calls.insert(right.id(), proof);
            view_names_at.insert(target.clone(), right.id());
            names_for_view.entry(target).or_default().insert(root);
        }
    }

    // Exact allocation identity is only useful while every reference stays in
    // the bounded local shape: alias assignment, keyed access, the proven
    // items() call, or consuming a saved view in a for loop.
    let supported_writes = write_roots.keys().copied().collect::<HashSet<_>>();
    for binding in bindings.binding_nodes() {
        let Some(name) = node_text(source, binding) else {
            continue;
        };
        let affected = names_for_root
            .get(name)
            .into_iter()
            .chain(names_for_view.get(name))
            .flat_map(|roots| roots.iter().copied());
        if binding.parent().is_some_and(|parent| {
            parent.kind() == "assignment" && field_matches(parent, "left", binding)
        }) {
            continue;
        }
        invalid_roots.extend(affected);
    }
    for node in all_nodes {
        if matches!(node.kind(), "class_definition" | "function_definition")
            && let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| node_text(source, name))
        {
            if let Some(roots) = names_for_root.get(name) {
                invalid_roots.extend(roots.iter().copied());
            }
            if let Some(roots) = names_for_view.get(name) {
                invalid_roots.extend(roots.iter().copied());
            }
        }
        if !matches!(node.kind(), "identifier" | "keyword_identifier")
            || identifier_is_name_role(node)
        {
            continue;
        }
        let Some(name) = node_text(source, node) else {
            continue;
        };
        if let Some(roots) = names_for_root.get(name)
            && !python_reference_is_supported_dict_use(
                node,
                callable,
                source,
                &calls,
                &loops,
                &supported_writes,
                &alias_assignments,
            )
        {
            invalid_roots.extend(roots.iter().copied());
        }
        if let Some(roots) = names_for_view.get(name)
            && !python_reference_is_supported_dict_use(
                node,
                callable,
                source,
                &calls,
                &loops,
                &supported_writes,
                &alias_assignments,
            )
        {
            invalid_roots.extend(roots.iter().copied());
        }
    }

    roots.retain(|root, _| !invalid_roots.contains(root));
    calls.retain(|_, proof| roots.contains_key(&proof.root));
    loops.retain(|_, proof| roots.contains_key(&proof.call.root));
    write_roots.retain(|_, root| roots.contains_key(root));
    let iterated_roots = loops.values().map(|proof| proof.call.root).collect();
    Ok(PythonDictItemsProofs {
        roots,
        calls,
        loops,
        iterated_roots,
        writes: write_roots.into_keys().collect(),
    })
}

struct LoweringContext<'tree, 'targets> {
    prepared: &'tree PreparedSyntaxTree,
    callable: Node<'tree>,
    session: ProcedureLoweringSession<'targets>,
    operand_obligations: OperandObligationAccount,
    expression_values: HashMap<usize, ValueId>,
    constant_local_syntax: OnceCell<PythonConstantLocalSyntax>,
    constant_source_encoding_safe: OnceCell<bool>,
    /// Locals whose dict/list literal binding passes the syntactic guard.
    syntactically_fresh_literals: OnceCell<HashSet<Box<str>>>,
    fresh_dictionary_keys: HashMap<usize, String>,
    dictionary_key_additions: HashSet<usize>,
    constant_first_bindings: OnceCell<Option<HashMap<Box<str>, usize>>>,
    constant_guard_eligibility: HashMap<usize, bool>,
    constant_local_proof_work: Cell<usize>,
    proven_guard_arithmetic: HashSet<usize>,
    call_argument_materializations: HashMap<usize, ValueId>,
    constant_index_values: HashMap<u64, ValueId>,
    local_list_calls: HashMap<usize, LocalListProof>,
    local_list_allocations: HashMap<usize, AllocationId>,
    local_list_reads: HashSet<usize>,
    local_list_writes: HashMap<usize, LocalListWriteProof>,
    dict_items: PythonDictItemsProofs<'tree>,
    field_locators: HashMap<Box<str>, SemanticLocator>,
    module_global_locations: HashMap<Box<str>, MemoryLocationId>,
    known_list_bindings: HashSet<Box<str>>,
    known_sequence_bindings: HashSet<Box<str>>,
    failing_tuple_mutations: HashSet<SourceSpan>,
    known_instance_bindings: HashMap<Box<str>, Box<str>>,
    known_instance_fields: HashMap<Box<str>, HashSet<Box<str>>>,
    known_binding_available_after: HashMap<Box<str>, usize>,
    /// Start byte of the first whole-value consumption of each proven
    /// allocation root, projected onto every binding that names it. A callee
    /// that receives the object can rebind its attributes or install a
    /// descriptor, so only an access that ends before this byte is proven.
    known_binding_escapes_after: HashMap<Box<str>, usize>,
    proven_instance_fields: &'targets HashMap<Box<str>, HashSet<Box<str>>>,
    catch_binders: HashMap<ProgramPointId, ValueId>,
    unbound_local_handlers: HashMap<ProgramPointId, ProgramPointId>,
    local_exception_dispatchers: HashSet<ProgramPointId>,
    parameters: HashMap<Box<str>, ValueId>,
    locals: HashMap<Box<str>, ValueId>,
    comprehension_bindings: HashMap<usize, ComprehensionBindings<'tree>>,
    mutable_captures: &'targets HashSet<Box<str>>,
    redirected_names: HashSet<Box<str>>,
    private_prefix: Option<Box<str>>,
    receiver: Option<ValueId>,
    enclosing_class: Option<Box<str>>,
    module_bindings: &'targets HashMap<Box<str>, PythonModuleBinding<'tree>>,
    module_has_wildcard_import: bool,
    module_slots_unproved: bool,
    module_dynamic_hazards: &'targets HashSet<(usize, usize)>,
    class_names: &'targets HashSet<Box<str>>,
    class_constructors: &'targets HashMap<usize, ProcedureId>,
    local_lambda_targets: Option<&'targets HashMap<usize, ProcedureId>>,
    builtin_proofs: PythonBuiltinProofs,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    bindings: &'targets PythonLexicalScopeInventory<'tree>,
    binding_inventories: &'targets HashMap<usize, PythonLexicalScopeInventory<'tree>>,
    cleanups: Vec<CleanupRegion<'tree>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PythonDictCell {
    Property(Box<str>),
    Index(u128),
}

#[derive(Clone)]
struct PythonDictKey<'tree> {
    cell: PythonDictCell,
    expression: Node<'tree>,
}

#[derive(Clone)]
struct PythonDictRootProof<'tree> {
    keys: Vec<PythonDictKey<'tree>>,
    has_unknown_key: bool,
}

#[derive(Clone, Copy)]
struct PythonDictItemsCallProof<'tree> {
    root: usize,
    receiver: Node<'tree>,
}

#[derive(Clone)]
struct PythonDictItemsLoopProof<'tree> {
    call: PythonDictItemsCallProof<'tree>,
    key_count: usize,
    has_unknown_key: bool,
}

#[derive(Default)]
struct PythonDictItemsProofs<'tree> {
    roots: HashMap<usize, PythonDictRootProof<'tree>>,
    calls: HashMap<usize, PythonDictItemsCallProof<'tree>>,
    loops: HashMap<usize, PythonDictItemsLoopProof<'tree>>,
    /// Only an accepted items() loop may scope away a display's dynamic-key gap.
    iterated_roots: HashSet<usize>,
    writes: HashSet<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FreshContainerKind {
    Dictionary,
    List,
}

#[derive(Clone, Copy)]
struct FreshContainerCandidate<'tree> {
    binding: Node<'tree>,
    kind: FreshContainerKind,
    builtin_dictionary: bool,
}

enum FreshSubscriptKey {
    Literal,
    String {
        access: usize,
        key: dictionary_keys::ExactString,
    },
}

#[derive(Default)]
struct PythonSyntacticFreshLocals {
    names: HashSet<Box<str>>,
    has_dict_items_candidate: bool,
}

fn is_nested_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_definition"
            | "lambda"
            | "class_definition"
            | "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression"
    )
}

#[allow(clippy::too_many_arguments)]
fn lower_procedure<'tree, 'targets>(
    file: &'targets ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    spec: &mut ProcedureSpec<'tree>,
    module_bindings: &'targets HashMap<Box<str>, PythonModuleBinding<'tree>>,
    module_has_wildcard_import: bool,
    module_slots_unproved: bool,
    module_dynamic_hazards: &'targets HashSet<(usize, usize)>,
    class_names: &'targets HashSet<Box<str>>,
    class_constructors: &'targets HashMap<usize, ProcedureId>,
    local_lambda_targets: Option<&'targets HashMap<usize, ProcedureId>>,
    builtin_proofs: PythonBuiltinProofs,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    binding_inventories: &mut HashMap<usize, PythonLexicalScopeInventory<'tree>>,
    proven_instance_fields: &'targets OnceCell<HashMap<Box<str>, HashSet<Box<str>>>>,
    frame_access_imports: &'targets OnceCell<PythonFrameAccessImports>,
    cancellation: &'targets CancellationToken,
    budget: &SemanticBudget,
) -> Result<(ProcedureSemanticsParts, SemanticWork), PythonLoweringError> {
    let mut parts = ProcedureSemanticsParts::new(
        spec.id,
        spec.locator.clone(),
        spec.kind,
        SourceMappingId::new(0),
        EvidenceId::new(0),
        spec.properties,
    );
    parts.lexical_parent = spec.lexical_parent;
    parts.properties = spec.properties;
    parts.source_range_holes = std::mem::take(&mut spec.source_range_holes);
    let ProcedureLoweringStart {
        mut builder,
        session,
        entry,
        normal_exit,
        exceptional_exit,
        function_scope,
    } = ProcedureLoweringSession::start(parts, budget, cancellation)?;
    report_python_procedure_work(
        file,
        spec,
        "start",
        builder.prospective_work().nested_entries,
    );
    // Inventories contain syntax nodes from this prepared file. Own them for
    // this batch only, and charge the real walk once rather than rebuilding
    // an enclosing scope for every name in every nested callable.
    let mut current = Some(spec.callable);
    while let Some(node) = current {
        charge_python_binding_step(&mut builder, cancellation)?;
        if (matches!(node.kind(), "function_definition" | "lambda")
            || node == spec.callable && node.kind() == "module")
            && let std::collections::hash_map::Entry::Vacant(entry) =
                binding_inventories.entry(node.id())
        {
            let before = builder.prospective_work().nested_entries;
            entry.insert(collect_semantic_binding_inventory(
                node,
                prepared.source(),
                &mut builder,
                cancellation,
            )?);
            report_python_procedure_work(
                file,
                spec,
                "binding_collection",
                builder.prospective_work().nested_entries - before,
            );
        }
        current = node.parent();
    }
    report_python_procedure_work(
        file,
        spec,
        "bindings_end",
        builder.prospective_work().nested_entries,
    );
    let bindings = binding_inventories
        .get(&spec.callable.id())
        .expect("the callable inventory was prepared before lowering");
    let proven_instance_fields = proven_instance_fields.get_or_init(|| {
        let _scope = brokk_bifrost_core::profiling::scope("python.semantic.instance_field_proofs");
        instance_field_proofs(
            prepared,
            prepared.source(),
            builtin_proofs.exception,
            builtin_proofs.object,
        )
    });
    // The enclosing class context is constant for this procedure. The
    // ancestry was already charged by the inventory walk above.
    let probe = python_semantic_name_for("__probe", spec.callable, prepared.source());
    let private_prefix = (probe.as_ref() != "__probe")
        .then(|| Box::<str>::from(probe.strip_suffix("probe").unwrap()));
    let mut context = LoweringContext {
        operand_obligations: OperandObligationAccount::default(),
        prepared,
        callable: spec.callable,
        session,
        expression_values: HashMap::default(),
        constant_local_syntax: OnceCell::new(),
        constant_source_encoding_safe: OnceCell::new(),
        syntactically_fresh_literals: OnceCell::new(),
        fresh_dictionary_keys: HashMap::default(),
        dictionary_key_additions: HashSet::default(),
        constant_first_bindings: OnceCell::new(),
        constant_guard_eligibility: HashMap::default(),
        constant_local_proof_work: Cell::new(8192),
        proven_guard_arithmetic: HashSet::default(),
        call_argument_materializations: HashMap::default(),
        constant_index_values: HashMap::default(),
        local_list_calls: HashMap::default(),
        local_list_allocations: HashMap::default(),
        local_list_reads: HashSet::default(),
        local_list_writes: HashMap::default(),
        dict_items: PythonDictItemsProofs::default(),
        field_locators: HashMap::default(),
        module_global_locations: HashMap::default(),
        known_list_bindings: HashSet::default(),
        known_sequence_bindings: HashSet::default(),
        failing_tuple_mutations: HashSet::default(),
        known_instance_bindings: HashMap::default(),
        known_instance_fields: HashMap::default(),
        known_binding_available_after: HashMap::default(),
        known_binding_escapes_after: HashMap::default(),
        proven_instance_fields,
        catch_binders: HashMap::default(),
        unbound_local_handlers: HashMap::default(),
        local_exception_dispatchers: HashSet::default(),
        parameters: HashMap::default(),
        locals: HashMap::default(),
        comprehension_bindings: HashMap::default(),
        mutable_captures: &spec.mutable_captures,
        redirected_names: bindings
            .global_names()
            .chain(bindings.nonlocal_names())
            .map(|name| {
                python_procedure_name(name, private_prefix.as_deref())
                    .into_owned()
                    .into_boxed_str()
            })
            .collect(),
        private_prefix,
        receiver: None,
        enclosing_class: enclosing_class_name(prepared.source(), spec.callable).map(Into::into),
        module_bindings,
        module_has_wildcard_import,
        module_slots_unproved,
        module_dynamic_hazards,
        class_names,
        class_constructors,
        local_lambda_targets,
        builtin_proofs,
        structural_node_index,
        bindings,
        binding_inventories,
        cleanups: Vec::new(),
    };
    let HeapBindingProofs {
        known_lists,
        known_sequences,
        failing_tuple_mutations,
        known_instances,
        known_fields,
        available_after,
        escapes_after,
        ..
    } = heap_binding_proofs(
        spec.callable,
        prepared.source(),
        class_names,
        proven_instance_fields,
        || true,
    )
    .expect("an unmetered heap proof cannot stop");
    context.known_list_bindings = known_lists;
    context.known_sequence_bindings = known_sequences;
    context.failing_tuple_mutations = failing_tuple_mutations;
    context.known_instance_bindings = known_instances;
    context.known_instance_fields = known_fields;
    context.known_binding_available_after = available_after;
    context.known_binding_escapes_after = escapes_after;
    if frame_access_imports.get().is_none() {
        let computed = python_frame_access_imports(
            prepared.tree().root_node(),
            prepared.source(),
            cancellation,
        )?;
        assert!(
            frame_access_imports.set(computed).is_ok(),
            "the frame-access scan is computed once per prepared file"
        );
    }
    let frame_access_imports = frame_access_imports
        .get()
        .expect("the frame-access scan was just computed");
    let body_rebinds_dynamically =
        body_rebinds_locals_dynamically(prepared.source(), spec.callable, spec.body);
    if body_rebinds_dynamically || frame_access_imports.file_fails_closed {
        context.local_lambda_targets = None;
    }
    if !body_rebinds_dynamically {
        (
            context.local_list_calls,
            context.local_list_reads,
            context.local_list_writes,
        ) = direct_local_list_operations(
            spec.callable,
            prepared.source(),
            frame_access_imports,
            |node, name| {
                bindings.name_resolution_at(name, node) == PythonLexicalNameResolution::Local
                    && !spec.mutable_captures.contains(name)
            },
        );
    }
    context.emit_procedure_inputs(&mut builder, entry, spec)?;
    context.emit_local_bindings(&mut builder)?;
    let syntactically_fresh = context.collect_syntactically_fresh_locals(
        &mut builder,
        cancellation,
        frame_access_imports,
    )?;
    let has_dict_items_candidate = syntactically_fresh.has_dict_items_candidate;
    assert!(
        context
            .syntactically_fresh_literals
            .set(syntactically_fresh.names)
            .is_ok(),
        "the syntactic-fresh set is computed once per procedure"
    );
    if !body_rebinds_dynamically && has_dict_items_candidate {
        context.dict_items = collect_python_dict_items_proofs(
            spec.callable,
            prepared.source(),
            bindings,
            &spec.mutable_captures,
            frame_access_imports,
            &mut builder,
            cancellation,
        )?;
    }
    report_python_procedure_work(
        file,
        spec,
        "inputs_end",
        builder.prospective_work().nested_entries,
    );

    // An async body is lowered like any other: each `await` is the shared
    // suspend/resume scaffold, whose suspend publishes memory interference for
    // the tasks the event loop may run there. Callers see a coroutine
    // construction (`ProcedureInvocationKind::Deferred`), and only a direct
    // await activates the body (#18156). Forms whose suspension is not lowered
    // (`async for`, `async with`, async comprehensions) keep point gaps.
    if spec.properties.is_generator {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            "generator construction, suspension, and resumption are not fully modeled",
        )?;
    }
    if body_rebinds_dynamically {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::LocalFlow,
            SemanticGapKind::Unsupported,
            "breakpoint(), or eval, exec, locals(), vars() or dir() in a module or class body, can rebind a local without a projected binding event",
        )?;
    }
    if context.has_implicit_capture_scope(&mut builder)?
        || (spec.lexical_parent.is_some()
            && !context.proves_capture_free(&mut builder, spec.body)?)
    {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::Captures,
            SemanticGapKind::Unsupported,
            "lexical captures by nested Python callables are not yet modeled",
        )?;
    }

    let body_entry = context
        .session
        .add_node_point(&mut builder, spec.body, Vec::new())?;
    let mut fallthrough_return = None;
    let body_work = if spec.body.kind() == "module" {
        Work::Statement {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
        }
    } else if spec.body.kind() == "block" {
        // Only falling off the body returns this None. Explicit returns resolve
        // to normal_exit directly and must never acquire a default alternative.
        let fallthrough = context
            .session
            .add_node_point(&mut builder, spec.body, Vec::new())?;
        context.session.add_target_edge(
            &mut builder,
            fallthrough,
            EdgeTarget::normal(normal_exit),
        )?;
        fallthrough_return = Some(fallthrough);
        Work::Statement {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(fallthrough),
            scope: function_scope,
        }
    } else if !callable_returns_value(prepared.source(), spec) {
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
        }
    } else {
        let implicit_return =
            context
                .session
                .add_node_point(&mut builder, spec.body, Vec::new())?;
        let source = context.expression_value(
            &mut builder,
            spec.body,
            expression_value_kind(prepared.source(), spec.body),
        )?;
        context.publish_return(&mut builder, implicit_return, source)?;
        context.session.add_target_edge(
            &mut builder,
            implicit_return,
            EdgeTarget::normal(normal_exit),
        )?;
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(implicit_return),
            scope: function_scope,
        }
    };
    let mut pending = vec![body_work];
    context
        .session
        .add_target_edge(&mut builder, entry, EdgeTarget::normal(body_entry))?;

    drive_procedure_work(
        &mut builder,
        pending.drain(..).rev(),
        cancellation,
        |builder, work, stack| context.step(builder, work, stack),
    )?;
    assert!(
        context.call_argument_materializations.is_empty(),
        "every aggregate call argument is lowered through its literal expression"
    );
    report_python_procedure_work(
        file,
        spec,
        "body_end",
        builder.prospective_work().nested_entries,
    );
    let (parts, work) = finish_procedure_with(
        builder,
        entry,
        normal_exit,
        exceptional_exit,
        cancellation,
        |builder, reachable| {
            if let Some(fallthrough) = fallthrough_return
                && reachable[fallthrough.index()]
            {
                context.publish_none_return(builder, fallthrough)?;
            }
            #[cfg(test)]
            if OPERAND_OBLIGATION_TEST_FAULT.with(|fault| fault.get() & 1 != 0) {
                return Ok(());
            }
            context.operand_obligations.reconcile(
                builder,
                &mut context.session,
                reachable,
                |id| context.expression_values.get(&id).copied(),
            )?;
            Ok(())
        },
    )?;
    report_python_procedure_work(file, spec, "finish", work.nested_entries);
    Ok((parts, work))
}

fn report_python_procedure_work(
    file: &ProjectFile,
    spec: &ProcedureSpec<'_>,
    phase: &str,
    nested: usize,
) {
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "python.semantic.work file={:?} procedure={} kind={:?} phase={phase} nested={nested}",
            file.rel_path(),
            spec.id.index(),
            spec.kind,
        )
    });
}

struct HeapBindingProofs {
    closed_sequences: HashSet<Box<str>>,
    failing_tuple_mutations: HashSet<SourceSpan>,
    known_lists: HashSet<Box<str>>,
    known_sequences: HashSet<Box<str>>,
    known_instances: HashMap<Box<str>, Box<str>>,
    known_fields: HashMap<Box<str>, HashSet<Box<str>>>,
    available_after: HashMap<Box<str>, usize>,
    escapes_after: HashMap<Box<str>, usize>,
}

/// What one occurrence of a candidate allocation does to its proof.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeapOccurrence {
    /// A declaration, a direct alias, a matching attribute or index base, or a
    /// direct raise: the allocation stays fully proven.
    Structured,
    /// A whole value handed to a call. It names no attribute and no element,
    /// so the members that were already written keep their identity, but the
    /// callee holds the object from here on and can rebind an attribute or
    /// install a descriptor, so later accesses are no longer proven.
    Escapes,
    /// Anything else: the allocation root is not proven at all.
    Unproven,
}

#[derive(Clone)]
enum HeapCandidateKind {
    List,
    Tuple,
    Instance(Box<str>),
}

#[derive(Clone)]
struct HeapCandidate {
    root: Box<str>,
    kind: HeapCandidateKind,
    available_after: usize,
}

struct HeapOccurrenceContext<'tree, 'source> {
    body: Node<'tree>,
    source: &'source str,
    assignments: &'source HashMap<Box<str>, Vec<(Node<'tree>, usize)>>,
    candidate_names: &'source HashSet<Box<str>>,
    candidate_kinds: &'source HashMap<Box<str>, HeapCandidateKind>,
    proven_instance_fields: &'source HashMap<Box<str>, HashSet<Box<str>>>,
    direct_field_ends: &'source HashMap<Box<str>, HashMap<Box<str>, usize>>,
}

fn heap_binding_proofs<'tree>(
    callable: Node<'tree>,
    source: &str,
    class_names: &HashSet<Box<str>>,
    proven_instance_fields: &HashMap<Box<str>, HashSet<Box<str>>>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<HeapBindingProofs> {
    let body = callable.child_by_field_name("body").unwrap_or(callable);
    let mut assignments: HashMap<Box<str>, Vec<(Node<'tree>, usize)>> = HashMap::default();
    // Existing heap proofs use authored names, so leave potential private
    // slots open without scanning nested execution scopes for aliases.
    let probe = python_semantic_name_for("__probe", callable, source);
    let private_prefix =
        (probe.as_ref() != "__probe").then(|| probe.strip_suffix("probe").unwrap());
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if !scope_step() {
            return None;
        }
        if node != body && is_nested_execution_boundary(node) {
            continue;
        }
        if node.kind() == "assignment"
            && is_direct_callable_statement(node, body)
            && let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            )
            && left.kind() == "identifier"
            && let Some(name) = node_text(source, left)
        {
            assignments
                .entry(name.into())
                .or_default()
                .push((right, node.end_byte()));
        }
        stack.extend(named_children(node).into_iter().rev());
    }

    let is_private_slot = |name: &str| python_potential_private_slot(name, private_prefix);

    let mut candidates: HashMap<Box<str>, HeapCandidate> = HashMap::default();
    let mut expanded_roots = HashSet::default();
    for (name, values) in &assignments {
        if !scope_step() {
            return None;
        }
        if values.len() != 1 || is_private_slot(name) {
            continue;
        }
        let (value, available_after) = values[0];
        let kind = match value.kind() {
            "list" => Some(HeapCandidateKind::List),
            "tuple" | "expression_list" => Some(HeapCandidateKind::Tuple),
            _ => constructed_local_class(value, source, class_names, proven_instance_fields)
                .map(HeapCandidateKind::Instance),
        };
        if let Some(kind) = kind {
            if matches!(kind, HeapCandidateKind::List | HeapCandidateKind::Tuple)
                && sequence_initializer_is_expanded(value)
            {
                expanded_roots.insert(name.clone());
            }
            candidates.insert(
                name.clone(),
                HeapCandidate {
                    root: name.clone(),
                    kind,
                    available_after,
                },
            );
        }
    }

    // Resolve direct local aliases to one of the two proven roots. A fixed
    // point keeps this bounded and handles an alias chain without recursive
    // source-tree or binding walks.
    for _ in 0..=assignments.len() {
        if !scope_step() {
            return None;
        }
        let mut changed = false;
        for (name, values) in &assignments {
            if !scope_step() {
                return None;
            }
            if values.len() != 1 || candidates.contains_key(name) || is_private_slot(name) {
                continue;
            }
            let (value, available_after) = values[0];
            let Some(source_name) = (value.kind() == "identifier")
                .then(|| node_text(source, value))
                .flatten()
            else {
                continue;
            };
            let Some(source_candidate) = candidates.get(source_name) else {
                continue;
            };
            candidates.insert(
                name.clone(),
                HeapCandidate {
                    root: source_candidate.root.clone(),
                    kind: source_candidate.kind.clone(),
                    available_after,
                },
            );
            changed = true;
        }
        if !changed {
            break;
        }
    }

    // A local allocation remains proof-safe only while every occurrence is a
    // declaration, a direct alias, or the matching field/index base. Any
    // unknown use, rebind, dynamic index, or nested capture invalidates the
    // complete allocation root. This is intentionally conservative: a unique
    // constructor/list assignment alone is not a type or alias proof.
    //
    // A whole-value call argument, positional or keyword, is the exception,
    // and it is not a weakening: it names no attribute and no element, so it
    // cannot retract the identity of an access that already ran, and it
    // records an escape byte that bounds the accesses that follow it instead.
    let candidate_names: HashSet<Box<str>> = candidates.keys().cloned().collect();
    let candidate_kinds: HashMap<Box<str>, HeapCandidateKind> = candidates
        .iter()
        .map(|(name, candidate)| (name.clone(), candidate.kind.clone()))
        .collect();
    let direct_field_ends = direct_instance_field_ends(body, source, &candidates);
    let occurrence_context = HeapOccurrenceContext {
        body,
        source,
        assignments: &assignments,
        candidate_names: &candidate_names,
        candidate_kinds: &candidate_kinds,
        proven_instance_fields,
        direct_field_ends: &direct_field_ends,
    };
    let mut invalid_roots: HashSet<Box<str>> = HashSet::default();
    let mut deleted_roots = HashSet::default();
    let mut mutated_tuple_roots = HashSet::default();
    let mut tuple_mutations = Vec::new();
    let mut root_escapes: HashMap<Box<str>, usize> = HashMap::default();
    let mut occurrences = vec![body];
    while let Some(node) = occurrences.pop() {
        if !scope_step() {
            return None;
        }
        if node != body && is_nested_execution_boundary(node) {
            occurrences.extend(heap_occurrence_children(node));
            continue;
        }
        if node.kind() == "identifier"
            && let Some(name) = node_text(source, node)
            && let Some(candidate) = candidates.get(name)
        {
            // Deletion can shift a list's remaining elements. The ordinary
            // indexing proof only concerns dispatch; it does not certify
            // those value changes as modeled stores.
            let mut ancestor = node.parent();
            while let Some(parent) = ancestor {
                if !scope_step() {
                    return None;
                }
                if matches!(candidate.kind, HeapCandidateKind::Tuple)
                    && matches!(parent.kind(), "assignment" | "augmented_assignment")
                    && parent.child_by_field_name("left").is_some_and(|left| {
                        left.start_byte() <= node.start_byte() && node.end_byte() <= left.end_byte()
                    })
                    && node.parent().is_some_and(|access| {
                        access.kind() == "subscript" && field_matches(access, "value", node)
                    })
                {
                    let access = node.parent().expect("the mutation has a subscript parent");
                    mutated_tuple_roots.insert(candidate.root.clone());
                    if access.start_byte() > candidate.available_after {
                        tuple_mutations.push((
                            candidate.root.clone(),
                            brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(access),
                        ));
                    }
                }
                if parent.kind() == "delete_statement" {
                    if matches!(candidate.kind, HeapCandidateKind::Tuple)
                        && let Some(access) = node.parent()
                        && access.kind() == "subscript"
                        && field_matches(access, "value", node)
                    {
                        mutated_tuple_roots.insert(candidate.root.clone());
                        if access.start_byte() > candidate.available_after {
                            tuple_mutations.push((
                                candidate.root.clone(),
                                brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(access),
                            ));
                        }
                    }
                    deleted_roots.insert(candidate.root.clone());
                    break;
                }
                if is_statement_kind(parent.kind()) {
                    break;
                }
                ancestor = parent.parent();
            }
            match classify_heap_occurrence(node, &occurrence_context) {
                HeapOccurrence::Structured => {}
                HeapOccurrence::Escapes => {
                    let escape = root_escapes
                        .entry(candidate.root.clone())
                        .or_insert(node.start_byte());
                    *escape = (*escape).min(node.start_byte());
                }
                HeapOccurrence::Unproven => {
                    invalid_roots.insert(candidate.root.clone());
                }
            }
        }
        occurrences.extend(heap_occurrence_children(node));
    }

    // Scan nested execution boundaries separately. The ordinary traversal
    // above deliberately skips their local scopes, but a reference captured
    // by such a boundary invalidates the outer allocation root.
    let mut nested = vec![body];
    while let Some(node) = nested.pop() {
        if !scope_step() {
            return None;
        }
        if node != body && is_nested_execution_boundary(node) {
            let mut nested_nodes = vec![node];
            while let Some(nested_node) = nested_nodes.pop() {
                if !scope_step() {
                    return None;
                }
                if nested_node.kind() == "identifier"
                    && let Some(name) = node_text(source, nested_node)
                    && let Some(candidate) = candidates.get(name)
                {
                    invalid_roots.insert(candidate.root.clone());
                }
                nested_nodes.extend(heap_occurrence_children(nested_node));
            }
            continue;
        }
        nested.extend(heap_occurrence_children(node));
    }

    let mut known_lists = HashSet::default();
    let mut known_sequences = HashSet::default();
    let mut closed_sequences = HashSet::default();
    let mut known_instances = HashMap::default();
    let mut known_fields = HashMap::default();
    let mut available_after = HashMap::default();
    let mut escapes_after = HashMap::default();
    for (name, candidate) in candidates {
        if !scope_step() {
            return None;
        }
        if invalid_roots.contains(&candidate.root) {
            continue;
        }
        if let Some(escape) = root_escapes.get(&candidate.root).copied() {
            escapes_after.insert(name.clone(), escape);
        }
        if matches!(
            candidate.kind,
            HeapCandidateKind::List | HeapCandidateKind::Tuple
        ) {
            if !root_escapes.contains_key(&candidate.root)
                && !expanded_roots.contains(&candidate.root)
                && !deleted_roots.contains(&candidate.root)
                && !mutated_tuple_roots.contains(&candidate.root)
            {
                closed_sequences.insert(name.clone());
            }
            if matches!(candidate.kind, HeapCandidateKind::List) {
                known_lists.insert(name.clone());
            }
            known_sequences.insert(name.clone());
        } else if let HeapCandidateKind::Instance(class_name) = candidate.kind {
            known_instances.insert(name.clone(), class_name);
            let fields = direct_field_ends
                .get(&name)
                .map(|fields| fields.keys().cloned().collect::<HashSet<_>>())
                .or_else(|| {
                    known_instances
                        .get(&name)
                        .and_then(|class_name| proven_instance_fields.get(class_name).cloned())
                })
                .unwrap_or_default();
            known_fields.insert(name.clone(), fields);
        }
        available_after.insert(name, candidate.available_after);
    }
    let failing_tuple_mutations = tuple_mutations
        .into_iter()
        .filter_map(|(root, span)| {
            (!invalid_roots.contains(&root)
                && !expanded_roots.contains(&root)
                && root_escapes
                    .get(&root)
                    .is_none_or(|escape| span.end_byte() as usize <= *escape))
            .then_some(span)
        })
        .collect();
    Some(HeapBindingProofs {
        closed_sequences,
        failing_tuple_mutations,
        known_lists,
        known_sequences,
        known_instances,
        known_fields,
        available_after,
        escapes_after,
    })
}

/// A mangled slot can be written in either private or explicit spelling.
/// Python never mangles names ending in a double underscore.
fn python_potential_private_slot(name: &str, prefix: Option<&str>) -> bool {
    let Some(prefix) = prefix else { return false };
    !name.ends_with("__")
        && (name.starts_with("__")
            || name
                .strip_prefix(prefix)
                .is_some_and(|suffix| !suffix.is_empty()))
}

fn sequence_initializer_is_expanded(node: Node<'_>) -> bool {
    runtime_expression_children(node)
        .iter()
        .any(|child| matches!(child.kind(), "list_splat" | "parenthesized_list_splat"))
}

#[derive(Clone, Copy, Debug)]
enum LocalListCall {
    Append { index: u64 },
    Pop { index: u64, length: u64 },
}

#[derive(Clone, Copy, Debug)]
struct LocalListProof {
    call: LocalListCall,
    literal: usize,
}

#[derive(Clone, Copy, Debug)]
struct LocalListWriteProof {
    literal: usize,
    // Conditional-arm stores keep their ordinary lowering, even when the
    // entire list lifetime lies within the same arm.
    unconditional_index: Option<u32>,
}

#[derive(Clone)]
enum LocalListElement {
    Inert,
    Retained(Box<str>),
    Unknown,
}

impl LocalListElement {
    fn safe_to_release(&self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Cheaply reject procedures with no list lifetime this proof could use.
/// Only direct statements in the function body and conditional-arm blocks can
/// participate. Do not walk nested callable bodies, loops, expressions, or
/// exceptional regions until a candidate needs the conservative full scan.
fn has_local_list_candidate(
    body: Node<'_>,
    source: &str,
    max_nodes: usize,
    max_candidates: usize,
) -> bool {
    let mut pending = vec![body];
    let mut visited = 0usize;
    while let Some(node) = pending.pop() {
        visited += 1;
        if visited > max_nodes {
            return false;
        }
        let mut cursor = node.walk();
        if node.kind() == "block" {
            // This vector allocates only when the block contains a literal
            // list binding; most procedures never need the full proof.
            let mut candidate_names = Vec::new();
            for statement in node.named_children(&mut cursor) {
                if is_ignored_extra_kind(statement.kind()) {
                    continue;
                }
                visited += 1;
                if visited > max_nodes {
                    return false;
                }
                if statement.kind() == "if_statement" {
                    pending.push(statement);
                    continue;
                }
                if statement.kind() != "expression_statement" {
                    continue;
                }
                let mut expression_cursor = statement.walk();
                let mut expressions = statement
                    .named_children(&mut expression_cursor)
                    .filter(|child| !is_ignored_extra_kind(child.kind()));
                let Some(expression) = expressions.next() else {
                    continue;
                };
                if expressions.next().is_some() {
                    continue;
                }
                let (left, operation) = if expression.kind() == "assignment" {
                    (
                        expression.child_by_field_name("left"),
                        expression.child_by_field_name("right"),
                    )
                } else {
                    (None, Some(expression))
                };
                let matches_receiver = |receiver: Node<'_>| {
                    receiver.kind() == "identifier"
                        && node_text(source, receiver)
                            .is_some_and(|name| candidate_names.contains(&name))
                };
                if !candidate_names.is_empty() {
                    let target_receiver = left
                        .filter(|node| node.kind() == "subscript")
                        .and_then(|node| node.child_by_field_name("value"));
                    let operation_receiver = operation.and_then(|node| match node.kind() {
                        "subscript" => node.child_by_field_name("value"),
                        "call" => node
                            .child_by_field_name("function")
                            .filter(|function| function.kind() == "attribute")
                            .and_then(|function| function.child_by_field_name("object")),
                        _ => None,
                    });
                    let alias_source = operation
                        .filter(|_| left.is_some_and(|target| target.kind() == "identifier"));
                    if alias_source.is_some_and(matches_receiver)
                        || target_receiver.is_some_and(matches_receiver)
                        || operation_receiver.is_some_and(matches_receiver)
                    {
                        return true;
                    }
                }
                if let (Some(left), Some(operation)) = (left, operation)
                    && left.kind() == "identifier"
                    && operation.kind() == "list"
                    && let Some(name) = node_text(source, left)
                {
                    if candidate_names.len() == max_candidates {
                        return false;
                    }
                    candidate_names.push(name);
                }
            }
        } else {
            // An if statement and its elif/else clauses contain the only
            // nested blocks admitted by local_list_straight_block.
            for child in node.named_children(&mut cursor) {
                if matches!(child.kind(), "block" | "elif_clause" | "else_clause") {
                    pending.push(child);
                }
            }
        }
    }
    false
}

#[derive(Default)]
struct LocalListNameFacts {
    occurrences: usize,
    nested: bool,
    first_unsafe_target: Option<usize>,
}

/// Inventory identifiers once during the same bounded traversal used by the
/// whole-lifetime proof. The nesting bit has the same meaning as walking an
/// identifier's parents up to (but excluding) the enclosing callable.
fn local_list_inventory<'tree, 'source>(
    callable: Node<'tree>,
    source: &'source str,
    max_nodes: usize,
) -> Option<(Vec<Node<'tree>>, HashMap<&'source str, LocalListNameFacts>)> {
    let mut nodes = Vec::new();
    let mut names: HashMap<&str, LocalListNameFacts> = HashMap::default();
    let mut pending = vec![(callable, false)];
    while let Some((node, nested)) = pending.pop() {
        if nodes.len() == max_nodes {
            return None;
        }
        nodes.push(node);
        if node.kind() == "identifier"
            && let Some(name) = node_text(source, node)
        {
            let facts = names.entry(name).or_default();
            facts.occurrences += 1;
            facts.nested |= nested;
            let inert_assignment = node.parent().is_some_and(|assignment| {
                assignment.kind() == "assignment"
                    && assignment
                        .child_by_field_name("left")
                        .is_some_and(|left| left.id() == node.id())
                    && assignment
                        .child_by_field_name("right")
                        .is_some_and(|value| local_list_inert_value(value, source))
            });
            if !inert_assignment {
                facts.first_unsafe_target = Some(
                    facts
                        .first_unsafe_target
                        .map_or(node.start_byte(), |previous| {
                            previous.min(node.start_byte())
                        }),
                );
            }
        }
        let nested_child = nested || (node != callable && local_list_nested_scope(node));
        let mut cursor = node.walk();
        pending.extend(
            node.named_children(&mut cursor)
                .filter(|child| !is_ignored_extra_kind(child.kind()))
                .map(|child| (child, nested_child)),
        );
    }
    Some((nodes, names))
}

/// Certify a small straight-line lifetime as a whole. In particular, accepting
/// only a prefix would allow a later escape or a loop to invalidate its state.
fn direct_local_list_operations(
    callable: Node<'_>,
    source: &str,
    frame_imports: &PythonFrameAccessImports,
    is_local: impl Fn(Node<'_>, &str) -> bool,
) -> (
    HashMap<usize, LocalListProof>,
    HashSet<usize>,
    HashMap<usize, LocalListWriteProof>,
) {
    const MAX_STATEMENTS: usize = 128;
    const MAX_NODES: usize = 4096;
    const MAX_LIST: usize = 32;
    const MAX_CANDIDATES: usize = 32;
    if callable.kind() != "function_definition" {
        return (HashMap::default(), HashSet::default(), HashMap::default());
    }
    if frame_imports.file_fails_closed {
        return (HashMap::default(), HashSet::default(), HashMap::default());
    }
    let body = callable.child_by_field_name("body").unwrap_or(callable);
    if body.kind() != "block" {
        return (HashMap::default(), HashSet::default(), HashMap::default());
    }
    if !has_local_list_candidate(body, source, MAX_NODES, MAX_CANDIDATES) {
        return (HashMap::default(), HashSet::default(), HashMap::default());
    }
    let Some((nodes, names)) = local_list_inventory(callable, source, MAX_NODES) else {
        return (HashMap::default(), HashSet::default(), HashMap::default());
    };
    let proof_scope = callable
        .parent()
        .filter(|parent| parent.kind() == "decorated_definition")
        .unwrap_or(callable);
    let mut root = proof_scope;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    if !python_default_source_encoding(root, source)
        || !python_constant_local_syntax(proof_scope, source).names_safe
    {
        return (HashMap::default(), HashSet::default(), HashMap::default());
    }
    // Frame inspection exposes locals without naming them. This proof assumes
    // ordinary callees do not inspect or mutate their caller's frame; tracing,
    // debuggers and reflection through an indirect callee are outside the
    // certificate. Python 3.13's frame.f_locals is a write-through proxy, so
    // even an otherwise optimized function frame can be rebound by a debugger.
    if nodes
        .iter()
        .any(|node| calls_read_the_calling_frame(*node, source, frame_imports))
    {
        return (HashMap::default(), HashSet::default(), HashMap::default());
    }
    // A nested scope can retain and mutate a cell after escaping. The same
    // name index also serves target safety and whole-binding occurrence checks.
    let stable_operand = |node: Node<'_>, name: &str| {
        is_local(node, name) && !names.get(name).is_some_and(|facts| facts.nested)
    };
    let mut calls = HashMap::default();
    let mut reads = HashSet::default();
    let mut writes = HashMap::default();
    let mut candidates = 0;
    for block in nodes
        .iter()
        .copied()
        .filter(|node| node.kind() == "block" && local_list_straight_block(*node, body))
    {
        let statements = named_children(block);
        if statements.len() > MAX_STATEMENTS {
            continue;
        }
        for (position, statement) in statements.iter().enumerate() {
            let Some(assignment) =
                direct_list_statement(*statement).filter(|n| n.kind() == "assignment")
            else {
                continue;
            };
            let (Some(left), Some(literal)) = (
                assignment.child_by_field_name("left"),
                assignment.child_by_field_name("right"),
            ) else {
                continue;
            };
            if left.kind() != "identifier" || literal.kind() != "list" {
                continue;
            }
            candidates += 1;
            if candidates > MAX_CANDIDATES {
                return (HashMap::default(), HashSet::default(), HashMap::default());
            }
            let Some(name) = node_text(source, left) else {
                continue;
            };
            if !is_local(left, name) || !local_list_safe_target(left, &names, source, &is_local) {
                continue;
            }
            let initial = runtime_expression_children(literal);
            if initial.len() > MAX_LIST
                || initial
                    .iter()
                    .any(|node| !local_list_operand(*node, source, &stable_operand))
            {
                continue;
            }
            let mut elements = initial
                .iter()
                .map(|node| local_list_element(*node, source))
                .collect::<Vec<_>>();
            let mut occurrences = HashMap::default();
            occurrences.insert(name, 1usize);
            let mut candidate_calls = HashMap::default();
            let mut candidate_reads = HashSet::default();
            let mut candidate_writes = HashMap::default();
            for statement in statements.iter().skip(position + 1) {
                let Some(expression) = direct_list_statement(*statement) else {
                    break;
                };
                let (target, operation) = if expression.kind() == "assignment" {
                    let (Some(target), Some(value)) = (
                        expression.child_by_field_name("left"),
                        expression.child_by_field_name("right"),
                    ) else {
                        break;
                    };
                    (Some(target), value)
                } else {
                    (None, expression)
                };
                let receiver_name = |receiver: Node<'_>| {
                    (receiver.kind() == "identifier")
                        .then(|| node_text(source, receiver))
                        .flatten()
                };
                let indexed_read = |access| {
                    let (receiver, index) = local_list_subscript(access)?;
                    let index = is_structural_constant_index(source, index)?;
                    (index < elements.len() as u64).then_some(receiver_name(receiver)?)
                };
                if let Some(target) = target
                    && let Some(from) = receiver_name(operation)
                    && occurrences.contains_key(from)
                {
                    let Some(alias) = receiver_name(target) else {
                        break;
                    };
                    if occurrences.contains_key(alias)
                        || !local_list_safe_target(target, &names, source, &is_local)
                    {
                        break;
                    }
                    *occurrences.get_mut(from).expect("tracked list binding") += 1;
                    occurrences.insert(alias, 1);
                    continue;
                }
                if operation.kind() == "call" {
                    let Some(function) = operation.child_by_field_name("function") else {
                        break;
                    };
                    let arguments = call_arguments(operation);
                    if target.is_none()
                        && function.kind() == "identifier"
                        && let [argument] = arguments.as_slice()
                        && let Some(receiver) = indexed_read(*argument)
                        && let Some(uses) = occurrences.get_mut(receiver)
                    {
                        // The element is read before the call can act. End the
                        // proof here and let full occurrence coverage reject any
                        // later access through this list or one of its aliases.
                        *uses += 1;
                        candidate_reads.insert(argument.id());
                        break;
                    }
                    let (Some(receiver), Some(member)) = (
                        function.child_by_field_name("object"),
                        function.child_by_field_name("attribute"),
                    ) else {
                        break;
                    };
                    let Some(uses) = receiver_name(receiver)
                        .and_then(|receiver| occurrences.get_mut(receiver))
                        .filter(|_| function.kind() == "attribute")
                    else {
                        break;
                    };
                    if arguments.iter().any(|argument| {
                        matches!(
                            argument.kind(),
                            "keyword_argument" | "list_splat" | "dictionary_splat"
                        )
                    }) {
                        break;
                    }
                    let action = match node_text(source, member) {
                        Some("append")
                            if target.is_none()
                                && arguments.len() == 1
                                && (arguments[0].kind() == "call"
                                    || local_list_operand(
                                        arguments[0],
                                        source,
                                        &stable_operand,
                                    ))
                                && elements.len() < MAX_LIST =>
                        {
                            let index = elements.len() as u64;
                            elements.push(local_list_element(arguments[0], source));
                            LocalListCall::Append { index }
                        }
                        Some("pop") if arguments.len() <= 1 => {
                            let Some(index) = (if arguments.is_empty() {
                                elements.len().checked_sub(1).map(|i| i as u64)
                            } else {
                                is_structural_constant_index(source, arguments[0])
                            }) else {
                                break;
                            };
                            let Ok(index_usize) = usize::try_from(index) else {
                                break;
                            };
                            let Some(element) = elements.get(index_usize) else {
                                break;
                            };
                            if let Some(target) = target {
                                if !local_list_safe_target(target, &names, source, &is_local) {
                                    break;
                                }
                            } else if !element.safe_to_release() {
                                break;
                            }
                            let length = elements.len() as u64;
                            elements.remove(index_usize);
                            if let Some(target) = target {
                                local_list_forget_target(&mut elements, target, source);
                            }
                            LocalListCall::Pop { index, length }
                        }
                        _ => break,
                    };
                    *uses += 1;
                    candidate_calls.insert(
                        operation.id(),
                        LocalListProof {
                            call: action,
                            literal: literal.id(),
                        },
                    );
                    continue;
                }
                if let Some(target) = target {
                    if operation.kind() == "subscript"
                        && local_list_safe_target(target, &names, source, &is_local)
                    {
                        let Some(uses) = indexed_read(operation)
                            .and_then(|receiver| occurrences.get_mut(receiver))
                        else {
                            break;
                        };
                        *uses += 1;
                        candidate_reads.insert(operation.id());
                        local_list_forget_target(&mut elements, target, source);
                        continue;
                    }
                    if target.kind() == "subscript"
                        && local_list_operand(operation, source, &stable_operand)
                    {
                        let Some((receiver, index)) = local_list_subscript(target) else {
                            break;
                        };
                        let Some(index) = is_structural_constant_index(source, index)
                            .and_then(|i| usize::try_from(i).ok())
                        else {
                            break;
                        };
                        let Some(uses) = receiver_name(receiver)
                            .and_then(|receiver| occurrences.get_mut(receiver))
                            .filter(|_| {
                                elements
                                    .get(index)
                                    .is_some_and(LocalListElement::safe_to_release)
                            })
                        else {
                            break;
                        };
                        elements[index] = local_list_element(operation, source);
                        *uses += 1;
                        candidate_writes.insert(
                            expression.id(),
                            LocalListWriteProof {
                                literal: literal.id(),
                                unconditional_index: if block == body {
                                    u32::try_from(index).ok()
                                } else {
                                    None
                                },
                            },
                        );
                        continue;
                    }
                }
                break;
            }
            if (!candidate_calls.is_empty()
                || !candidate_reads.is_empty()
                || !candidate_writes.is_empty())
                // The indexed-store certificate still requires a single
                // binding for the whole lifetime, including after the store.
                && (occurrences.len() == 1 || candidate_writes.is_empty())
                // Count each distinct binding or receiver occurrence once.
                // Every alias must be single-assignment, with no use outside
                // the established order through which the list could escape.
                && occurrences.iter().all(|(binding, count)| {
                    names.get(binding).is_some_and(|facts| facts.occurrences == *count)
                })
            {
                calls.extend(candidate_calls);
                reads.extend(candidate_reads);
                writes.extend(candidate_writes);
            }
        }
    }
    (calls, reads, writes)
}

/// A list lifetime may be inside conditionals, but never in a repeating or
/// exceptional region. All uses are checked separately against this block.
fn local_list_straight_block(mut block: Node<'_>, body: Node<'_>) -> bool {
    while block != body {
        let Some(parent) = block.parent() else {
            return false;
        };
        if !matches!(
            parent.kind(),
            "block" | "if_statement" | "elif_clause" | "else_clause"
        ) {
            return false;
        }
        block = parent;
    }
    true
}

fn local_list_nested_scope(node: Node<'_>) -> bool {
    is_nested_execution_boundary(node)
        || matches!(
            node.kind(),
            "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
        )
}

/// Replacing an unknown previous local may run its finalizer. Admit only a
/// fresh local or prior assignments of inert literal values.
fn local_list_safe_target(
    target: Node<'_>,
    names: &HashMap<&str, LocalListNameFacts>,
    source: &str,
    is_local: &impl Fn(Node<'_>, &str) -> bool,
) -> bool {
    if target.kind() != "identifier" {
        return false;
    }
    let Some(name) = node_text(source, target) else {
        return false;
    };
    is_local(target, name)
        && names.get(name).is_none_or(|facts| {
            !facts.nested
                && facts
                    .first_unsafe_target
                    .is_none_or(|start| start >= target.start_byte())
        })
}

fn direct_list_statement(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "expression_statement" {
        return None;
    }
    let children = named_children(node);
    (children.len() == 1).then(|| children[0])
}

fn local_list_subscript(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    Some((
        node.child_by_field_name("value")?,
        scalar_subscript_index(node)?,
    ))
}

/// A comma makes Python's subscription argument a tuple, including `x[0,]`.
/// The grammar publishes every component under the same field, so checking
/// just its first child would incorrectly certify a scalar access.
fn scalar_subscript_index(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "subscript" {
        return None;
    }
    let mut cursor = node.walk();
    if node.children(&mut cursor).any(|child| child.kind() == ",") {
        return None;
    }
    let mut cursor = node.walk();
    let mut indices = node.children_by_field_name("subscript", &mut cursor);
    let index = indices.next()?;
    indices.next().is_none().then_some(index)
}

fn local_list_operand(
    node: Node<'_>,
    source: &str,
    is_local: &impl Fn(Node<'_>, &str) -> bool,
) -> bool {
    node.kind() == "identifier" && node_text(source, node).is_some_and(|name| is_local(node, name))
        || matches!(node.kind(), "integer" | "true" | "false" | "none")
        || node.kind() == "string"
            && !named_children(node)
                .iter()
                .any(|child| child.kind() == "interpolation")
}

fn local_list_inert_value(node: Node<'_>, source: &str) -> bool {
    matches!(node.kind(), "integer" | "true" | "false" | "none")
        || node.kind() == "string" && python_plain_string_literal(node, source).is_some()
}

/// An identifier operand keeps its value alive in a local binding across the
/// certified straight-line window. If the binding is replaced, the witness is
/// no longer available for any remaining slot.
fn local_list_element(node: Node<'_>, source: &str) -> LocalListElement {
    if local_list_inert_value(node, source) {
        LocalListElement::Inert
    } else if node.kind() == "identifier" {
        node_text(source, node)
            .map(|name| LocalListElement::Retained(name.into()))
            .unwrap_or(LocalListElement::Unknown)
    } else {
        LocalListElement::Unknown
    }
}

fn local_list_forget_target(elements: &mut [LocalListElement], target: Node<'_>, source: &str) {
    let Some(name) = node_text(source, target) else {
        return;
    };
    for element in elements {
        if matches!(element, LocalListElement::Retained(retained) if retained.as_ref() == name) {
            *element = LocalListElement::Unknown;
        }
    }
}

/// Plain local sequence loads whose full alias closure never escapes. This is
/// stronger than the source-order proof used to discharge indexing calls:
/// a later escape can run before this load on a loop's next iteration.
pub(crate) fn closed_sequence_load_spans(
    callable: Node<'_>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<HashSet<SourceSpan>> {
    let proofs = heap_binding_proofs(
        callable,
        source,
        &HashSet::default(),
        &HashMap::default(),
        &mut scope_step,
    )?;
    let body = callable.child_by_field_name("body").unwrap_or(callable);
    let mut pending = vec![body];
    let mut spans = HashSet::default();
    while let Some(node) = pending.pop() {
        if !scope_step() {
            return None;
        }
        if node != body && is_nested_execution_boundary(node) {
            continue;
        }
        if node.kind() == "subscript"
            && let Some(value) = node.child_by_field_name("value")
            && value.kind() == "identifier"
            && let Some(name) = node_text(source, value)
            && proofs.closed_sequences.contains(name)
            && proofs
                .available_after
                .get(name)
                .is_some_and(|end| node.start_byte() > *end)
            && node
                .child_by_field_name("subscript")
                .is_some_and(|index| is_structural_constant_index(source, index).is_some())
        {
            spans.insert(
                brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(node),
            );
        }
        pending.extend(named_children(node));
    }
    Some(spans)
}

fn direct_instance_field_ends<'tree>(
    body: Node<'tree>,
    source: &str,
    candidates: &HashMap<Box<str>, HeapCandidate>,
) -> HashMap<Box<str>, HashMap<Box<str>, usize>> {
    let mut fields: HashMap<Box<str>, HashMap<Box<str>, Vec<usize>>> = HashMap::default();
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node != body && is_nested_execution_boundary(node) {
            continue;
        }
        if node.kind() == "assignment"
            && let Some(left) = node.child_by_field_name("left")
            && left.kind() == "attribute"
            && let (Some(object), Some(attribute)) = (
                left.child_by_field_name("object"),
                left.child_by_field_name("attribute"),
            )
            && object.kind() == "identifier"
            && attribute.kind() == "identifier"
            && let (Some(object_name), Some(attribute_name)) =
                (node_text(source, object), node_text(source, attribute))
            && let Some(candidate) = candidates.get(object_name)
            && node.start_byte() > candidate.available_after
            && is_direct_dominated_heap_assignment(node, body)
        {
            fields
                .entry(object_name.into())
                .or_default()
                .entry(attribute_name.into())
                .or_default()
                .push(node.end_byte());
        }
        stack.extend(named_children(node).into_iter().rev());
    }
    fields
        .into_iter()
        .filter_map(|(name, fields)| {
            let unique = fields
                .into_iter()
                .filter_map(|(field, ends)| (ends.len() == 1).then_some((field, ends[0])))
                .collect::<HashMap<_, _>>();
            (!unique.is_empty()).then_some((name, unique))
        })
        .collect()
}

fn is_direct_dominated_heap_assignment(node: Node<'_>, body: Node<'_>) -> bool {
    is_direct_callable_statement(node, body) && is_dominated_heap_use(node, body)
}

fn node_is_descendant_of(node: Node<'_>, ancestor: Node<'_>) -> bool {
    brokk_bifrost_core::analyzer::tree_walk::find_node_or_ancestor(node, |candidate| {
        candidate.id() == ancestor.id()
    })
    .is_some()
}

fn is_dominated_heap_use(node: Node<'_>, body: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.id() == body.id() {
            return true;
        }
        if matches!(
            parent.kind(),
            "if_statement"
                | "for_statement"
                | "while_statement"
                | "with_statement"
                | "match_statement"
                | "lambda"
                | "function_definition"
                | "class_definition"
                | "comprehension"
        ) {
            return false;
        }
        if parent.kind() == "try_statement"
            && !parent
                .child_by_field_name("body")
                .is_some_and(|try_body| node_is_descendant_of(current, try_body))
        {
            return false;
        }
        current = parent;
    }
    false
}

/// The children of `node` that an allocation root can occur in. A
/// `keyword_argument`'s `name` is the formal the actual binds to, not a read
/// of a local that happens to share its spelling, so `f(holder=holder)` holds
/// exactly one occurrence of `holder`. The lowering already reads only the
/// `value` field of a keyword argument, and the allocation-proof scan must
/// agree with it.
fn heap_occurrence_children(node: Node<'_>) -> Vec<Node<'_>> {
    if node.kind() == "keyword_argument" {
        return children_by_field_name(node, "value");
    }
    named_children(node)
}

fn is_nested_execution_boundary(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_definition" | "lambda" | "class_definition"
    )
}

/// Classify one identifier occurrence of a candidate allocation.
///
/// A whole-value call argument is the one occurrence that is neither fully
/// structured nor unproven. It reads the object as a whole and names no
/// member, so it must not retract the member identity of the accesses that
/// already ran; it does hand the object to a callee, so it bounds the accesses
/// that come after it. Requiring it to be a top-level use of the body is what
/// makes "after" mean execution order: every access this adapter proves is
/// itself top-level or directly dominated, so no repetition construct can put
/// a proven access between the argument and its own next run.
fn classify_heap_occurrence<'tree, 'source>(
    node: Node<'tree>,
    context: &HeapOccurrenceContext<'tree, 'source>,
) -> HeapOccurrence {
    let body = context.body;
    let source = context.source;
    let assignments = context.assignments;
    let candidate_names = context.candidate_names;
    let candidate_kinds = context.candidate_kinds;
    let proven_instance_fields = context.proven_instance_fields;
    let direct_field_ends = context.direct_field_ends;
    let Some(name) = node_text(source, node) else {
        return HeapOccurrence::Unproven;
    };
    let Some(parent) = node.parent() else {
        return HeapOccurrence::Unproven;
    };
    if parent.kind() == "assignment"
        && parent
            .child_by_field_name("left")
            .is_some_and(|left| left.id() == node.id())
    {
        return structured_when(
            assignments
                .get(name)
                .is_some_and(|values| values.len() == 1 && values[0].1 == parent.end_byte()),
        );
    }
    if parent.kind() == "assignment"
        && parent
            .child_by_field_name("right")
            .is_some_and(|right| right.id() == node.id())
    {
        let Some(target) = parent.child_by_field_name("left") else {
            return HeapOccurrence::Unproven;
        };
        let Some(target_name) = (target.kind() == "identifier")
            .then(|| node_text(source, target))
            .flatten()
        else {
            return HeapOccurrence::Unproven;
        };
        return structured_when(
            assignments
                .get(target_name)
                .is_some_and(|values| values.len() == 1 && values[0].1 == parent.end_byte())
                && candidate_names.contains(target_name),
        );
    }
    if parent.kind() == "attribute"
        && parent
            .child_by_field_name("object")
            .is_some_and(|object| object.id() == node.id())
    {
        let Some(HeapCandidateKind::Instance(class_name)) = candidate_kinds.get(name) else {
            return HeapOccurrence::Unproven;
        };
        let Some(attribute) = parent.child_by_field_name("attribute") else {
            return HeapOccurrence::Unproven;
        };
        let Some(attribute_name) = node_text(source, attribute) else {
            return HeapOccurrence::Unproven;
        };
        let class_field_proven = proven_instance_fields
            .get(class_name)
            .is_some_and(|fields| fields.contains(attribute_name));
        let direct_field_end = direct_field_ends
            .get(name)
            .and_then(|fields| fields.get(attribute_name))
            .copied();
        if !class_field_proven && direct_field_end.is_none() {
            return HeapOccurrence::Unproven;
        }
        if direct_field_end.is_some() {
            if !is_direct_dominated_heap_assignment(parent.parent().unwrap_or(parent), body)
                && !is_dominated_heap_use(node, body)
            {
                return HeapOccurrence::Unproven;
            }
        } else if !is_top_level_heap_use(node, body) {
            return HeapOccurrence::Unproven;
        }
        return structured_when(!parent.parent().is_some_and(|grandparent| {
            grandparent.kind() == "call"
                && grandparent
                    .child_by_field_name("function")
                    .is_some_and(|function| function.id() == parent.id())
        }));
    }
    if parent.kind() == "raise_statement"
        && runtime_expression_children(parent)
            .first()
            .is_some_and(|value| value.id() == node.id())
        && runtime_expression_children(parent).len() == 1
    {
        if direct_field_ends
            .get(name)
            .is_some_and(|fields| fields.values().any(|end| *end >= parent.start_byte()))
        {
            return HeapOccurrence::Unproven;
        }
        return structured_when(is_dominated_heap_use(node, body));
    }
    if parent.kind() == "subscript"
        && parent
            .child_by_field_name("value")
            .is_some_and(|value| value.id() == node.id())
    {
        if !matches!(
            candidate_kinds.get(name),
            Some(HeapCandidateKind::List | HeapCandidateKind::Tuple)
        ) || !is_top_level_heap_use(node, body)
        {
            return HeapOccurrence::Unproven;
        }
        return structured_when(
            parent
                .child_by_field_name("subscript")
                .is_some_and(|index| is_structural_constant_index(source, index).is_some()),
        );
    }
    // The whole actual of a call, positional or keyword. `f(holder)` and
    // `f(holder=holder)` hand the same object to the same callee, so both
    // escape. A `*args` or `**kwargs` splat parents the identifier under
    // `list_splat` or `dictionary_splat`, where the container and not the
    // allocation is the actual, and a comprehension or generator argument
    // parents it under its own execution boundary; neither reaches here, and
    // both keep invalidating the root.
    if is_whole_call_actual(node, parent) && is_top_level_heap_use(node, body) {
        return HeapOccurrence::Escapes;
    }
    HeapOccurrence::Unproven
}

/// Whether `node` is the entire value of one actual argument of a call: a
/// direct named child of the `argument_list`, or the `value` of a
/// `keyword_argument` that is itself a direct named child of that list.
fn is_whole_call_actual(node: Node<'_>, parent: Node<'_>) -> bool {
    let (actual, argument_list) = if parent.kind() == "keyword_argument" {
        if !parent
            .child_by_field_name("value")
            .is_some_and(|value| value.id() == node.id())
        {
            return false;
        }
        let Some(argument_list) = parent.parent() else {
            return false;
        };
        (parent, argument_list)
    } else {
        (node, parent)
    };
    argument_list.kind() == "argument_list"
        && argument_list
            .parent()
            .is_some_and(|call| call.kind() == "call")
        && named_children(argument_list)
            .into_iter()
            .any(|argument| argument.id() == actual.id())
}

fn structured_when(structured: bool) -> HeapOccurrence {
    if structured {
        HeapOccurrence::Structured
    } else {
        HeapOccurrence::Unproven
    }
}

fn is_top_level_heap_use(node: Node<'_>, body: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.id() == body.id() {
            return true;
        }
        if matches!(
            parent.kind(),
            "if_statement"
                | "for_statement"
                | "while_statement"
                | "try_statement"
                | "with_statement"
                | "match_statement"
                | "lambda"
                | "function_definition"
                | "class_definition"
                | "comprehension"
        ) {
            return false;
        }
        current = parent;
    }
    false
}

fn is_direct_callable_statement(node: Node<'_>, body: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.id() == body.id() {
            return true;
        }
        if parent.kind() == "block"
            && parent.parent().is_some_and(|grandparent| {
                grandparent.kind() == "try_statement"
                    && grandparent
                        .child_by_field_name("body")
                        .is_some_and(|try_body| try_body.id() == parent.id())
            })
        {
            current = parent;
            continue;
        }
        if parent.kind() == "expression_statement"
            && parent.parent().is_some_and(|block| {
                block.kind() == "block"
                    && block.parent().is_some_and(|try_statement| {
                        try_statement.kind() == "try_statement"
                            && try_statement
                                .child_by_field_name("body")
                                .is_some_and(|try_body| try_body.id() == block.id())
                    })
            })
        {
            current = parent;
            continue;
        }
        if is_statement_kind(parent.kind()) {
            return parent
                .parent()
                .is_some_and(|grandparent| grandparent.id() == body.id());
        }
        current = parent;
    }
    false
}

fn constructed_local_class<'tree>(
    node: Node<'tree>,
    source: &str,
    class_names: &HashSet<Box<str>>,
    proven_instance_fields: &HashMap<Box<str>, HashSet<Box<str>>>,
) -> Option<Box<str>> {
    if node.kind() != "call" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "identifier" {
        return None;
    }
    let name = node_text(source, function)?;
    (class_names.contains(name) && proven_instance_fields.contains_key(name)).then(|| name.into())
}

fn instance_field_proofs(
    prepared: &PreparedSyntaxTree,
    source: &str,
    exception_builtin_proof: bool,
    object_builtin_proof: bool,
) -> HashMap<Box<str>, HashSet<Box<str>>> {
    let mut proofs = HashMap::<Box<str>, _>::default();
    let mut stack = vec![prepared.tree().root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "class_definition"
            && let Some(name) = node.child_by_field_name("name")
            && let Some(raw_name) = node_text(source, name)
        {
            let key = brokk_bifrost_core::text_utils::nfkc_normalize(raw_name)
                .into_owned()
                .into_boxed_str();
            match proofs.entry(key) {
                std::collections::hash_map::Entry::Occupied(mut occupied) => {
                    occupied.insert(None);
                }
                std::collections::hash_map::Entry::Vacant(vacant) => {
                    vacant.insert(class_field_proof(
                        node,
                        source,
                        exception_builtin_proof,
                        object_builtin_proof,
                    ));
                }
            }
        }
        stack.extend(named_children(node).into_iter().rev());
    }
    proofs.into_values().flatten().collect()
}

fn direct_builtin_exception_subclass(
    class_node: Node<'_>,
    source: &str,
    exception_builtin_proof: bool,
) -> bool {
    exception_builtin_proof
        && class_node
            .child_by_field_name("superclasses")
            .is_some_and(|superclasses| {
                let children = named_children(superclasses);
                let [superclass] = children.as_slice() else {
                    return false;
                };
                superclass.kind() == "identifier"
                    && node_text(source, *superclass) == Some("Exception")
            })
}

fn class_field_proof<'tree>(
    class_node: Node<'tree>,
    source: &str,
    exception_builtin_proof: bool,
    object_builtin_proof: bool,
) -> Option<(Box<str>, HashSet<Box<str>>)> {
    // Non-builtin bases and class decorators can replace construction,
    // attribute lookup, or assignment with arbitrary runtime behavior.
    let supported_exception_subclass =
        direct_builtin_exception_subclass(class_node, source, exception_builtin_proof);
    let supported_object_subclass =
        class_node
            .child_by_field_name("superclasses")
            .is_some_and(|superclasses| {
                let children = named_children(superclasses);
                let [superclass] = children.as_slice() else {
                    return false;
                };
                superclass.kind() == "identifier"
                    && node_text(source, *superclass) == Some("object")
                    && object_builtin_proof
                    && builtin_object_resolves_at_class_definition(class_node, source)
            });
    if (class_node.child_by_field_name("superclasses").is_some()
        && !supported_exception_subclass
        && !supported_object_subclass)
        || class_node
            .parent()
            .is_some_and(|parent| parent.kind() == "decorated_definition")
    {
        return None;
    }
    let class_name = node_text(source, class_node.child_by_field_name("name")?)?.into();
    let body = class_node.child_by_field_name("body")?;
    if supported_exception_subclass && !class_body_is_inert(body) {
        return None;
    }
    let direct_children = named_children(body);
    let mut initializer = None;
    let mut ambiguous = false;
    let mut class_assignments: HashSet<Box<str>> = HashSet::default();
    let mut method_names: HashSet<Box<str>> = HashSet::default();

    for child in direct_children {
        let method = if child.kind() == "function_definition" {
            Some(child)
        } else if child.kind() == "decorated_definition" {
            ambiguous = true;
            named_children(child)
                .into_iter()
                .find(|nested| nested.kind() == "function_definition")
        } else {
            None
        };
        if let Some(method) = method {
            let Some(name_node) = method.child_by_field_name("name") else {
                continue;
            };
            let Some(name) = node_text(source, name_node) else {
                continue;
            };
            method_names.insert(name.into());
            if name != "__init__"
                || name == "__getattribute__"
                || name == "__getattr__"
                || name == "__setattr__"
            {
                ambiguous = true;
            }
            if name == "__init__" {
                initializer = Some(method);
            }
            continue;
        }
        if child.kind() == "assignment"
            && let Some(left) = child.child_by_field_name("left")
            && left.kind() == "identifier"
            && let Some(name) = node_text(source, left)
        {
            class_assignments.insert(name.into());
        }
    }

    let Some(initializer) = initializer else {
        return (supported_exception_subclass
            && class_body_is_inert(body)
            && !ambiguous
            && class_assignments.is_empty())
        .then(|| (class_name, HashSet::default()));
    };
    let receiver = python_first_parameter_name(initializer, source)?;
    if !python_callable_receiver_binding_is_stable(initializer, source, &receiver) {
        return None;
    }
    let receiver_canonical = python_receiver_canonical_name_for(&receiver, initializer, source);
    let init_body = initializer.child_by_field_name("body")?;
    let mut fields = HashSet::default();
    // Only direct assignments in the initializer body establish a field on
    // every normal path. Conditional, loop, nested, and exceptional writes
    // remain unproven and retain the descriptor/exception gaps.
    for statement in named_children(init_body) {
        let assignments = if statement.kind() == "assignment" {
            vec![statement]
        } else {
            named_children(statement)
        };
        for node in assignments {
            if node.kind() == "assignment"
                && let Some(left) = node.child_by_field_name("left")
                && left.kind() == "attribute"
                && let (Some(object), Some(attribute)) = (
                    left.child_by_field_name("object"),
                    left.child_by_field_name("attribute"),
                )
                && object.kind() == "identifier"
                && attribute.kind() == "identifier"
                && python_receiver_canonical_name(object, source) == receiver_canonical
                && let Some(field) = node_text(source, attribute)
            {
                fields.insert(field.into());
            }
        }
    }

    if ambiguous {
        return None;
    }
    fields.retain(|field| !class_assignments.contains(field) && !method_names.contains(field));
    (!fields.is_empty()).then_some((class_name, fields))
}

fn builtin_object_resolves_at_class_definition(class_node: Node<'_>, source: &str) -> bool {
    let mut current = class_node.parent();
    while let Some(node) = current {
        match node.kind() {
            "class_definition" => {
                if python_module_or_class_scope_binds_name_bounded(node, "object", source, || true)
                    .expect("unbounded class binding lookup completes")
                {
                    return false;
                }
            }
            "module" => return true,
            "decorated_definition" | "block" | "if_statement" | "try_statement" => {}
            _ => return false,
        }
        current = node.parent();
    }
    false
}

fn class_body_is_inert(body: Node<'_>) -> bool {
    let mut saw_pass = false;
    let mut cursor = body.walk();
    for child in body.children(&mut cursor) {
        if !child.is_named() || child.kind() == "comment" {
            continue;
        }
        if child.kind() == "pass_statement" {
            saw_pass = true;
        } else {
            return false;
        }
    }
    saw_pass
}

fn python_first_parameter_name<'tree>(callable: Node<'tree>, source: &str) -> Option<Box<str>> {
    let parameters = callable.child_by_field_name("parameters")?;
    let first = named_children(parameters).into_iter().next()?;
    match first.kind() {
        "identifier" | "keyword_identifier" => node_text(source, first).map(Into::into),
        _ => first
            .child_by_field_name("name")
            .and_then(|name| node_text(source, name))
            .map(Into::into),
    }
}

fn collect_semantic_binding_inventory<'tree>(
    callable: Node<'tree>,
    source: &str,
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
) -> Result<PythonLexicalScopeInventory<'tree>, PythonLoweringError> {
    let mut stop = None;
    let inventory =
        python_lexical_scope_inventory_bounded(
            callable,
            source,
            || match charge_python_binding_step(builder, cancellation) {
                Ok(()) => true,
                Err(error) => {
                    stop = Some(error);
                    false
                }
            },
        );
    if let Some(error) = stop {
        return Err(error);
    }
    inventory.ok_or_else(|| {
        PythonLoweringError::UnsupportedCallableShape(
            "Python callable binding inventory was unavailable".into(),
        )
    })
}

fn callable_returns_value(_source: &str, spec: &ProcedureSpec<'_>) -> bool {
    spec.kind == ProcedureKind::Lambda
}

/// Whether `node` is a call's callee attribute or a receiver prefix of one,
/// such as `pkg.sub` in `pkg.sub.func(...)`.
fn attribute_is_callee_path(mut node: Node<'_>) -> bool {
    loop {
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.kind() == "attribute" && field_matches(parent, "object", node) {
            node = parent;
            continue;
        }
        return parent.kind() == "call" && field_matches(parent, "function", node);
    }
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    fn module_variable_declaration_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        declaration: Node<'tree>,
    ) -> Result<Option<MemoryLocationId>, PythonLoweringError> {
        if let Some(name) = node_text(self.prepared.source(), declaration)
            && (self.module_slots_unproved
                || (name.is_ascii() && python_capture_unstable_name(name)))
            && !matches!(
                self.module_bindings.get(name),
                Some(PythonModuleBinding::UnstableVariable | PythonModuleBinding::Variable(_))
            )
            && (self.callable.kind() == "module" || self.bindings.global_names().next().is_none())
        {
            return Ok(None);
        }
        self.module_variable_location(builder, point, declaration)
    }

    fn module_variable_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        reference: Node<'tree>,
    ) -> Result<Option<MemoryLocationId>, PythonLoweringError> {
        let Some(name) = node_text(self.prepared.source(), reference) else {
            return Ok(None);
        };
        if !self.module_slots_unproved
            && !(name.is_ascii() && python_capture_unstable_name(name))
            && !matches!(
                self.module_bindings.get(name),
                Some(PythonModuleBinding::Variable(_))
            )
        {
            return Ok(None);
        }
        if self.callable.kind() == "module"
            && !reference.parent().is_some_and(|parent| {
                parent.kind() == "named_expression" && field_matches(parent, "name", reference)
            })
        {
            let mut stop = None;
            let binds = python_comprehension_binds_name_at_bounded(
                name,
                reference,
                self.prepared.source(),
                || match charge_python_binding_step(builder, self.session.cancellation()) {
                    Ok(()) => true,
                    Err(error) => {
                        stop = Some(error);
                        false
                    }
                },
            );
            if let Some(error) = stop {
                return Err(error);
            }
            if binds.expect("comprehension lookup completed") {
                return Ok(None);
            }
        }
        if self.module_slots_unproved || (name.is_ascii() && python_capture_unstable_name(name)) {
            let module_candidate = if self.callable.kind() == "module" {
                true
            } else if self.bindings.global_names().next().is_some() {
                // An unstable spelling may name any declared global after
                // normalization or private-name mangling.
                true
            } else if self
                .scoped_binding_value(builder, reference, name)?
                .is_some()
            {
                false
            } else {
                match self.bounded_name_resolution(builder, self.bindings, name, reference)? {
                    PythonLexicalNameResolution::Global => true,
                    PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal => {
                        false
                    }
                    PythonLexicalNameResolution::Unbound => !matches!(
                        self.enclosing_name_resolution(builder, reference, name)?,
                        PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal
                    ),
                }
            };
            if module_candidate {
                self.session.record_gap(
                    builder,
                    point,
                    SemanticGapSubject::Point,
                    SemanticCapability::StaticMemory,
                    SemanticGapKind::Unsupported,
                    "module variable identity is unproved due to identifier spelling or namespace access",
                )?;
            }
            return Ok(None);
        }
        let Some(PythonModuleBinding::Variable(binding)) = self.module_bindings.get(name) else {
            return Ok(None);
        };
        if self.callable.kind() != "module"
            && !self.module_name_fallback_allowed(builder, reference, name)?
        {
            return Ok(None);
        }
        if self.module_has_wildcard_import {
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::StaticMemory,
                SemanticGapKind::Unknown,
                "wildcard imports can rebind module variables",
            )?;
        }
        if let Some(location) = self.module_global_locations.get(name) {
            return Ok(Some(*location));
        }
        let root = self.prepared.tree().root_node();
        let module_anchor = source_anchor(root, 0).map_err(PythonLoweringError::Invalid)?;
        let anchor = source_anchor(*binding, 0).map_err(PythonLoweringError::Invalid)?;
        let locator = self.session.locator();
        let file = locator.declaration().segments()[0].clone();
        let namespace = DeclarationSegment::named(
            DeclarationSegmentKind::Namespace,
            "<module>",
            module_anchor,
            0,
        )
        .expect("module name is nonempty");
        let owner = locator.memory_location_owner(
            DeclarationLocator::new(vec![file, namespace]).expect("file owner is nonempty"),
        );
        let member = locator.owned_memory_location(owner, anchor);
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Static { member },
        )?;
        self.module_global_locations.insert(name.into(), location);
        Ok(Some(location))
    }

    fn emit_procedure_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        spec: &ProcedureSpec<'tree>,
    ) -> Result<(), PythonLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(PythonLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        if self.bindings.global_names().next().is_some() {
            for binding in self.bindings.binding_nodes() {
                charge_python_binding_step(builder, self.session.cancellation())?;
                if node_text(self.prepared.source(), binding)
                    .is_some_and(python_capture_unstable_name)
                {
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::StaticMemory,
                        SemanticGapKind::Unsupported,
                        "module variable identifier requires normalization or private-name mangling",
                    )?;
                    break;
                }
            }
        }
        let (layout, slots) = if spec.properties.is_synthetic && spec.callable.kind() == "module" {
            (Some(Default::default()), Some(Vec::new()))
        } else {
            (
                formal_parameter_slots_for_owner(
                    Language::Python,
                    spec.callable,
                    self.prepared.source(),
                ),
                formal_parameter_slots_for_owner_with_nodes(
                    Language::Python,
                    spec.callable,
                    self.prepared.source(),
                ),
            )
        };
        if self.session.cancellation().is_cancelled() {
            return Err(PythonLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let (binding, slots) = match (layout, slots) {
            (Some(layout), Some(slots)) => {
                debug_assert!(layout.slots.iter().eq(slots.iter().map(|(slot, _)| slot)));
                (layout.python_binding, slots)
            }
            _ => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Procedure,
                    SemanticCapability::ParameterFlow,
                    SemanticGapKind::Unknown,
                    "Python callable formal parameter layout is unavailable",
                )?;
                (None, Vec::new())
            }
        };
        let first_slot_is_receiver = matches!(
            spec.kind,
            ProcedureKind::Method | ProcedureKind::Constructor
        ) && !matches!(binding, Some(PythonMethodBinding::Static));
        let mut ordinal = 0_u32;
        for (slot_index, (slot, declaration)) in slots.into_iter().enumerate() {
            if self.session.cancellation().is_cancelled() {
                return Err(PythonLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if self.bindings.global_names().next().is_some()
                && slot
                    .names
                    .iter()
                    .any(|name| python_capture_unstable_name(name))
            {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::StaticMemory,
                    SemanticGapKind::Unsupported,
                    "module variable identifier requires normalization or private-name mangling",
                )?;
            }
            let mapping_node = slot
                .names
                .iter()
                .find_map(|name| {
                    brokk_bifrost_analysis::analyzer::tree_walk::find_identifier_node(
                        declaration,
                        self.prepared.source(),
                        name,
                    )
                })
                .unwrap_or(declaration);
            let metadata = self.value_mapping(builder, mapping_node)?;
            let parameter_name = slot
                .unique_name()
                .map(|name| self.procedure_name(name).into_owned().into_boxed_str());
            let passing_mode = slot.passing_mode;
            let receiver = first_slot_is_receiver && slot_index == 0;
            let value = if receiver {
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Receiver {
                        dispatch: true,
                        mode: Default::default(),
                    },
                )?;
                self.receiver = Some(value);
                value
            } else {
                if !spec
                    .callable
                    .parent()
                    .is_some_and(|parent| parent.kind() == "decorated_definition")
                    && let Some(range) = slot.default_range
                {
                    let default = spec
                        .callable
                        .named_descendant_for_byte_range(range.start_byte, range.end_byte)
                        .expect("a formal default range names a retained syntax node");
                    let metadata = self.value_mapping(builder, default)?;
                    // This is the value saved when the callable was defined,
                    // not an expression evaluated in this procedure's CFG.
                    self.session.add_value_with_metadata(
                        builder,
                        metadata,
                        SemanticValueKind::DefaultArgument { ordinal },
                    )?;
                }
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Parameter {
                        ordinal,
                        multiplicity: formal_multiplicity(slot.variadic),
                        name: parameter_name,
                        passing_mode,
                    },
                )?;
                ordinal = ordinal.checked_add(1).ok_or_else(|| {
                    PythonLoweringError::Invalid("too many Python formal parameters".into())
                })?;
                value
            };
            for name in slot.names {
                self.parameters.insert(
                    self.procedure_name(&name).into_owned().into_boxed_str(),
                    value,
                );
            }
        }
        Ok(())
    }

    fn emit_local_bindings(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
    ) -> Result<(), PythonLoweringError> {
        let bindings = self
            .bindings
            .local_bindings()
            .map(|(_, declaration)| {
                (
                    self.procedure_node_name(declaration)
                        .into_owned()
                        .into_boxed_str(),
                    declaration,
                )
            })
            .collect::<Vec<_>>();
        for (name, declaration) in bindings {
            if self.session.cancellation().is_cancelled() {
                return Err(PythonLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if self.redirected_names.contains(name.as_ref())
                || self.parameters.contains_key(name.as_ref())
                || self.locals.contains_key(name.as_ref())
            {
                continue;
            }
            let metadata = self.value_mapping(builder, declaration)?;
            let value = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Local,
            )?;
            self.locals.insert(name, value);
        }
        Ok(())
    }

    fn procedure_name<'a>(&self, name: &'a str) -> std::borrow::Cow<'a, str> {
        python_procedure_name(name, self.private_prefix.as_deref())
    }

    fn procedure_node_name(&self, node: Node<'tree>) -> std::borrow::Cow<'tree, str> {
        self.procedure_name(&self.prepared.source()[node.byte_range()])
    }

    fn binding_value(&self, name: &str) -> Option<ValueId> {
        self.locals
            .get(name)
            .copied()
            .or_else(|| self.parameters.get(name).copied())
    }

    fn private_slot_name(&self, name: &str) -> bool {
        python_potential_private_slot(name, self.private_prefix.as_deref())
    }

    fn scoped_binding_value(
        &self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        _name: &str,
    ) -> Result<Option<(ValueId, ValueFlowKind)>, PythonLoweringError> {
        let semantic_name = self.procedure_node_name(node);
        let name = semantic_name.as_ref();
        // Walrus writes belong to the enclosing function, even when their
        // value expression reads comprehension-local names.
        let walrus_target = node.parent().is_some_and(|parent| {
            parent.kind() == "named_expression" && field_matches(parent, "name", node)
        });
        if !walrus_target && !self.comprehension_bindings.is_empty() {
            let mut current = node;
            while let Some(parent) = current.parent() {
                charge_python_binding_step(builder, self.session.cancellation())?;
                if let Some(bindings) = self.comprehension_bindings.get(&parent.id())
                    && !bindings.outer_iterables.iter().any(|iterable| {
                        iterable.start_byte() <= node.start_byte()
                            && node.end_byte() <= iterable.end_byte()
                    })
                    && let Some(value) = bindings.values.get(name)
                {
                    return Ok(Some((*value, ValueFlowKind::Local)));
                }
                if matches!(
                    parent.kind(),
                    "function_definition" | "lambda" | "class_definition" | "module"
                ) {
                    break;
                }
                current = parent;
            }
        }
        if self.redirected_names.contains(name) {
            return Ok(None);
        }
        Ok(self.binding_value(name).map(|value| {
            let kind = if Some(value) == self.receiver {
                ValueFlowKind::Receiver
            } else if self.locals.get(name) == Some(&value) {
                ValueFlowKind::Local
            } else {
                ValueFlowKind::Parameter
            };
            (value, kind)
        }))
    }

    /// The module-global storage a callable reads when `reference` names a
    /// module namespace import binding of this file.
    ///
    /// Python looks such a name up in the module namespace on every read, so
    /// the read is a load of that module-global slot, identified by the import
    /// binding's declaration. Field accesses on the loaded module then share a
    /// structured root. A name the callable binds itself, a name no import
    /// binds, and any name in a module with a wildcard import, which can
    /// rebind it, have no such slot and keep their previous lowering.
    fn imported_module_global_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        reference: Node<'tree>,
    ) -> Result<Option<MemoryLocationId>, PythonLoweringError> {
        if self.module_has_wildcard_import {
            return Ok(None);
        }
        let Some(name) = node_text(self.prepared.source(), reference) else {
            return Ok(None);
        };
        if self
            .scoped_binding_value(builder, reference, name)?
            .is_some()
            || !self.module_name_fallback_allowed(builder, reference, name)?
        {
            return Ok(None);
        }
        if let Some(location) = self.module_global_locations.get(name) {
            return Ok(Some(*location));
        }
        let Some(PythonModuleBinding::Import(binding)) = self.module_bindings.get(name) else {
            return Ok(None);
        };
        if binding.namespace_path.is_none() {
            return Ok(None);
        }
        let anchor = source_anchor(binding.declaration, 0).map_err(PythonLoweringError::Invalid)?;
        let member = self.session.locator().memory_location_at(anchor);
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Static { member },
        )?;
        self.module_global_locations.insert(name.into(), location);
        Ok(Some(location))
    }

    /// Whether this expression names an imported module namespace.
    ///
    /// A namespace import qualifies an attribute call but is not the call's
    /// runtime receiver. Attribute paths are read from tree-sitter nodes and
    /// matched against the structured import path retained during inventory.
    fn imported_module_namespace(
        &self,
        builder: &mut ProcedureCfgBuilder,
        reference: Node<'tree>,
    ) -> Result<bool, PythonLoweringError> {
        if self.module_has_wildcard_import {
            return Ok(false);
        }
        let Some(path) = python_static_attribute_path(reference) else {
            return Ok(false);
        };
        let Some(local) = path
            .first()
            .and_then(|segment| node_text(self.prepared.source(), *segment))
        else {
            return Ok(false);
        };
        let imported_path = self.imported_module_path(builder, reference)?;
        if imported_path.is_some() {
            return Ok(true);
        }
        if self.module_name_fallback_allowed(builder, path[0], local)?
            && let Some(PythonModuleBinding::Import(binding)) = self.module_bindings.get(local)
            && let Some(namespace_path) = binding.namespace_path.as_ref()
            && let Some(receiver_path) = path
                .iter()
                .map(|segment| node_text(self.prepared.source(), *segment))
                .collect::<Option<Vec<_>>>()
            && receiver_path.len() == namespace_path.len()
            && receiver_path
                .iter()
                .zip(namespace_path.iter())
                .all(|(actual, expected)| *actual == expected.as_ref())
        {
            return Ok(true);
        }
        let alias_path = self.local_module_alias_path_before(reference, local, builder)?;
        Ok(alias_path.is_some())
    }

    fn imported_module_path(
        &self,
        builder: &mut ProcedureCfgBuilder,
        reference: Node<'tree>,
    ) -> Result<Option<Box<[Box<str>]>>, PythonLoweringError> {
        let Some(path) = python_static_attribute_path(reference) else {
            return Ok(None);
        };
        let Some(local) = path
            .first()
            .and_then(|segment| node_text(self.prepared.source(), *segment))
        else {
            return Ok(None);
        };
        if !self.module_name_fallback_allowed(builder, path[0], local)? {
            return Ok(None);
        }
        let Some(PythonModuleBinding::Import(binding)) = self.module_bindings.get(local) else {
            return Ok(None);
        };
        let Some(namespace_path) = binding.namespace_path.as_ref() else {
            return Ok(None);
        };
        let Some(receiver_path): Option<Vec<&str>> = path
            .iter()
            .map(|segment| node_text(self.prepared.source(), *segment))
            .collect()
        else {
            return Ok(None);
        };
        if receiver_path.len() < namespace_path.len()
            || !receiver_path
                .iter()
                .zip(namespace_path.iter())
                .all(|(actual, expected)| *actual == expected.as_ref())
        {
            return Ok(None);
        }
        let mut distinct_paths: Vec<Vec<Box<str>>> = Vec::new();
        for candidate in binding.candidates.iter() {
            let candidate_path = if receiver_path.len() == namespace_path.len() {
                if candidate.unaliased_namespace_import {
                    candidate
                        .written_path
                        .get(..namespace_path.len())
                        .map(<[_]>::to_vec)
                } else {
                    Some(candidate.written_path.to_vec())
                }
            } else if candidate.unaliased_namespace_import
                && receiver_path.len() <= candidate.written_path.len()
                && receiver_path
                    .iter()
                    .zip(candidate.written_path.iter())
                    .all(|(actual, expected)| *actual == expected.as_ref())
            {
                candidate
                    .written_path
                    .get(..receiver_path.len())
                    .map(<[_]>::to_vec)
            } else {
                None
            };
            let Some(candidate_path) = candidate_path else {
                continue;
            };
            if !distinct_paths.contains(&candidate_path) {
                distinct_paths.push(candidate_path);
            }
        }
        if distinct_paths.len() == 1 {
            return Ok(distinct_paths.pop().map(Vec::into_boxed_slice));
        }
        Ok(None)
    }

    fn local_module_alias_path_before(
        &self,
        reference: Node<'tree>,
        local_name: &str,
        builder: &mut ProcedureCfgBuilder,
    ) -> Result<Option<Box<[Box<str>]>>, PythonLoweringError> {
        python_local_module_alias_path_before_filtered(
            reference,
            local_name,
            self.prepared.source(),
            builder,
            |expression, builder| self.imported_module_path(builder, expression),
            self.private_prefix.as_ref().map(|_| {
                |node| {
                    !self.private_slot_name(
                        node_text(self.prepared.source(), node).unwrap_or_default(),
                    )
                }
            }),
            |builder| charge_python_binding_step(builder, self.session.cancellation()),
        )
    }

    fn module_class_fallback_allowed(
        &self,
        builder: &mut ProcedureCfgBuilder,
        reference: Node<'tree>,
    ) -> Result<bool, PythonLoweringError> {
        let Some(name) = node_text(self.prepared.source(), reference) else {
            return Ok(false);
        };
        if self.binding_value(name).is_some() || !self.class_names.contains(name) {
            return Ok(false);
        }
        self.module_name_fallback_allowed(builder, reference, name)
    }

    fn module_name_fallback_allowed(
        &self,
        builder: &mut ProcedureCfgBuilder,
        reference: Node<'tree>,
        name: &str,
    ) -> Result<bool, PythonLoweringError> {
        let semantic = self.procedure_name(name);
        if self.private_slot_name(semantic.as_ref()) {
            return Ok(false);
        }
        match self.bindings.name_resolution_at(name, reference) {
            PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal => {
                return Ok(false);
            }
            PythonLexicalNameResolution::Global => return Ok(true),
            PythonLexicalNameResolution::Unbound => {}
        }

        Ok(!matches!(
            self.enclosing_name_resolution(builder, reference, name)?,
            PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal
        ))
    }

    fn enclosing_name_resolution(
        &self,
        builder: &mut ProcedureCfgBuilder,
        reference: Node<'tree>,
        name: &str,
    ) -> Result<PythonLexicalNameResolution, PythonLoweringError> {
        // Scopes nested inside this procedure are resolved by its own
        // inventory and lowering. Start at its body so only scopes outside
        // it, including its own type parameters, can supply a binding, and
        // the walk does not depend on how deep the reference is nested.
        let start = self
            .callable
            .child_by_field_name("body")
            .filter(|body| {
                body.start_byte() <= reference.start_byte()
                    && reference.end_byte() <= body.end_byte()
            })
            .unwrap_or(self.callable);
        let mut current = start;
        let mut anchor = start;
        // One comprehension lookup covers every comprehension up to the next
        // callable or class boundary, where the anchor moves.
        let mut anchor_comprehensions_checked = false;
        while let Some(parent) = current.parent() {
            charge_python_binding_step(builder, self.session.cancellation())?;
            if is_comprehension(parent.kind()) && !anchor_comprehensions_checked {
                anchor_comprehensions_checked = true;
                let mut stop = None;
                let binds = python_comprehension_binds_name_at_bounded(
                    name,
                    anchor,
                    self.prepared.source(),
                    || match charge_python_binding_step(builder, self.session.cancellation()) {
                        Ok(()) => true,
                        Err(error) => {
                            stop = Some(error);
                            false
                        }
                    },
                );
                if let Some(error) = stop {
                    return Err(error);
                }
                if binds.expect("comprehension lookup completed") {
                    return Ok(PythonLexicalNameResolution::Local);
                }
            }
            if matches!(parent.kind(), "function_definition" | "lambda")
                && parent.id() != self.callable.id()
                && parent.child_by_field_name("body").is_some_and(|body| {
                    body.start_byte() <= reference.start_byte()
                        && reference.end_byte() <= body.end_byte()
                })
            {
                let inventory = self
                    .binding_inventories
                    .get(&parent.id())
                    .expect("enclosing callable inventory was prepared before lowering");
                let resolution =
                    self.bounded_name_resolution(builder, inventory, name, reference)?;
                if resolution != PythonLexicalNameResolution::Unbound {
                    return Ok(resolution);
                }
            }
            if matches!(
                parent.kind(),
                "function_definition" | "class_definition" | "type_alias_statement"
            ) && let Some(type_parameters) = python_type_parameters(parent)
            {
                // Defaults evaluate in the enclosing scope. Only a reference
                // inside this function's own parameter list can be in one.
                let mut in_default = false;
                if parent.kind() == "function_definition"
                    && let Some(parameters) = parent.child_by_field_name("parameters")
                    && parameters.id() == current.id()
                {
                    for parameter in named_children(parameters) {
                        charge_python_binding_step(builder, self.session.cancellation())?;
                        if matches!(
                            parameter.kind(),
                            "default_parameter" | "typed_default_parameter"
                        ) && parameter.child_by_field_name("value").is_some_and(|value| {
                            value.start_byte() <= reference.start_byte()
                                && reference.end_byte() <= value.end_byte()
                        }) {
                            in_default = true;
                            break;
                        }
                    }
                }
                if !in_default {
                    // Prepared enclosing inventories already settle directive
                    // precedence. Type-parameter bounds and constraints are
                    // lazily evaluated inside the same scope, so they see it.
                    let mut stop = None;
                    let binds = python_type_parameters_bind_name_bounded(
                        type_parameters,
                        name,
                        self.prepared.source(),
                        || match charge_python_binding_step(builder, self.session.cancellation()) {
                            Ok(()) => true,
                            Err(error) => {
                                stop = Some(error);
                                false
                            }
                        },
                    );
                    if let Some(error) = stop {
                        return Err(error);
                    }
                    if binds.expect("type parameter lookup completed") {
                        return Ok(PythonLexicalNameResolution::Local);
                    }
                }
            }
            if matches!(
                parent.kind(),
                "function_definition" | "lambda" | "class_definition"
            ) {
                anchor = parent;
                anchor_comprehensions_checked = false;
            }
            current = parent;
        }
        Ok(PythonLexicalNameResolution::Unbound)
    }

    fn bounded_name_resolution(
        &self,
        builder: &mut ProcedureCfgBuilder,
        inventory: &PythonLexicalScopeInventory<'tree>,
        name: &str,
        reference: Node<'tree>,
    ) -> Result<PythonLexicalNameResolution, PythonLoweringError> {
        let mut stop = None;
        let resolution = inventory.name_resolution_at_bounded(name, reference, || {
            match charge_python_binding_step(builder, self.session.cancellation()) {
                Ok(()) => true,
                Err(error) => {
                    stop = Some(error);
                    false
                }
            }
        });
        if let Some(error) = stop {
            return Err(error);
        }
        Ok(resolution.expect("name resolution completes when every step is charged"))
    }

    fn has_implicit_capture_scope(
        &self,
        builder: &mut ProcedureCfgBuilder,
    ) -> Result<bool, PythonLoweringError> {
        let mut ancestor = Some(self.callable);
        while let Some(node) = ancestor {
            charge_python_binding_step(builder, self.session.cancellation())?;
            if is_comprehension(node.kind())
                || (matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "type_alias_statement"
                ) && python_type_parameters(node).is_some())
            {
                return Ok(true);
            }
            ancestor = node.parent();
        }
        Ok(false)
    }

    fn proves_capture_free(
        &self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
    ) -> Result<bool, PythonLoweringError> {
        let mut ancestor = Some(self.callable);
        while let Some(node) = ancestor {
            charge_python_binding_step(builder, self.session.cancellation())?;
            if matches!(node.kind(), "function_definition" | "lambda") {
                if node.has_error() {
                    return Ok(false);
                }
                if node.id() == self.callable.id()
                    || node.child_by_field_name("body").is_some_and(|body| {
                        body.start_byte() <= self.callable.start_byte()
                            && self.callable.end_byte() <= body.end_byte()
                    })
                {
                    let inventory = self
                        .binding_inventories
                        .get(&node.id())
                        .expect("callable inventory was prepared before lowering");
                    if inventory.capture_name_guard() {
                        return Ok(false);
                    }
                }
            }
            ancestor = node.parent();
        }
        let mut stack = vec![body];
        while let Some(node) = stack.pop() {
            charge_python_binding_step(builder, self.session.cancellation())?;
            if matches!(node.kind(), "import_statement" | "import_from_statement") {
                continue;
            }
            if matches!(node.kind(), "identifier" | "keyword_identifier") {
                if is_attribute_identifier(node)
                    && node_text(self.prepared.source(), node).is_some_and(|name| {
                        reads_calling_frame(name)
                            || matches!(
                                name,
                                "breakpoint" | "_getframe" | "currentframe" | "f_locals"
                            )
                    })
                {
                    return Ok(false);
                }
                let parent = node.parent();
                let declaration = parent.is_some_and(|p| {
                    matches!(
                        p.kind(),
                        "function_definition"
                            | "class_definition"
                            | "parameters"
                            | "lambda_parameters"
                            | "list_splat_pattern"
                            | "dictionary_splat_pattern"
                            | "default_parameter"
                            | "typed_parameter"
                            | "typed_default_parameter"
                    ) && diagnostic_declaration_identifier(node)
                });
                let keyword = parent.is_some_and(|p| {
                    p.kind() == "keyword_argument"
                        && p.child_by_field_name("name")
                            .is_some_and(|n| n.id() == node.id())
                });
                if !declaration && !keyword && !is_attribute_identifier(node) {
                    let Some(name) = node_text(self.prepared.source(), node) else {
                        return Ok(false);
                    };
                    if python_capture_unstable_name(name)
                        || reads_calling_frame(name)
                        || name == "breakpoint"
                        || name.starts_with("__")
                        || name == "super"
                    {
                        return Ok(false);
                    }
                    match self.bounded_name_resolution(builder, self.bindings, name, node)? {
                        PythonLexicalNameResolution::Local
                        | PythonLexicalNameResolution::Global => {}
                        PythonLexicalNameResolution::Nonlocal => return Ok(false),
                        PythonLexicalNameResolution::Unbound => {
                            if matches!(
                                self.enclosing_name_resolution(builder, node, name)?,
                                PythonLexicalNameResolution::Local
                                    | PythonLexicalNameResolution::Nonlocal
                            ) {
                                return Ok(false);
                            }
                        }
                    }
                }
            }
            let excluded = if matches!(node.kind(), "function_definition" | "lambda") {
                node.child_by_field_name("body")
            } else {
                None
            };
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if excluded.is_none_or(|body| body.id() != child.id()) {
                    charge_python_binding_step(builder, self.session.cancellation())?;
                    stack.push(child);
                }
            }
        }
        Ok(true)
    }

    fn expression_value_kind(&self, node: Node<'tree>) -> SemanticValueKind {
        expression_value_kind(self.prepared.source(), node)
    }

    fn expression_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, PythonLoweringError> {
        let structural_node_index = self.structural_node_index;
        self.session.cached_node_value(
            builder,
            &mut self.expression_values,
            node,
            kind,
            |session, builder, node| {
                let anchor = source_anchor(node, 0).map_err(PythonLoweringError::Invalid)?;
                let ast_identity = Self::value_structural_identity(structural_node_index, node);
                session.add_mapping_with_ast_identity(
                    builder,
                    anchor,
                    SourceMappingKind::Exact,
                    ast_identity,
                )
            },
        )
    }

    fn memory_member_locator(
        &mut self,
        node: Node<'tree>,
    ) -> Result<Option<SemanticLocator>, PythonLoweringError> {
        if node.kind() != "identifier" {
            return Ok(None);
        }
        let name = self.procedure_node_name(node);
        if let Some(locator) = self.field_locators.get(name.as_ref()) {
            return Ok(Some(locator.clone()));
        }
        let anchor = source_anchor(node, 0).map_err(PythonLoweringError::Invalid)?;
        let procedure = self.session.locator();
        let locator = procedure.memory_location_at(anchor);
        self.field_locators
            .insert(name.into_owned().into_boxed_str(), locator.clone());
        Ok(Some(locator))
    }

    fn proven_instance_attribute(
        &self,
        access: Node<'tree>,
        object: Node<'tree>,
        attribute: Node<'tree>,
    ) -> bool {
        let Some(object_name) = node_text(self.prepared.source(), object) else {
            return false;
        };
        let Some(attribute_name) = node_text(self.prepared.source(), attribute) else {
            return false;
        };
        if self.private_slot_name(self.procedure_node_name(object).as_ref())
            || self.private_slot_name(self.procedure_node_name(attribute).as_ref())
        {
            return false;
        }
        // `class_field_proof` admits a class only when direct initializer
        // stores cannot invoke a base-class, decorator, or dynamic attribute
        // hook. Reuse that structured proof for the store through the
        // constructor receiver itself. Ordinary instance proofs require the
        // constructor to have completed, so they cannot establish the stores
        // that create those fields in the first place.
        if access.kind() == "assignment"
            && self.binding_value(object_name) == self.receiver
            && self.enclosing_class.as_deref().is_some_and(|class_name| {
                self.proven_instance_fields
                    .get(class_name)
                    .is_some_and(|fields| fields.contains(attribute_name))
            })
        {
            return true;
        }
        let Some(class_name) = self.known_instance_bindings.get(object_name) else {
            return false;
        };
        let established_after = self
            .known_binding_available_after
            .get(object_name)
            .copied()
            .is_some_and(|end| access.start_byte() > end);
        let before_escape = self
            .known_binding_escapes_after
            .get(object_name)
            .copied()
            .is_none_or(|escape| access.end_byte() <= escape);
        established_after
            && before_escape
            && (self
                .known_instance_fields
                .get(object_name)
                .is_some_and(|fields| fields.contains(attribute_name))
                || self
                    .proven_instance_fields
                    .get(class_name)
                    .is_some_and(|fields| fields.contains(attribute_name)))
    }

    fn proven_tuple_mutation(&self, target: Node<'tree>) -> bool {
        target.kind() == "subscript"
            && (target
                .child_by_field_name("value")
                .is_some_and(|value| matches!(value.kind(), "tuple" | "expression_list"))
                || self.failing_tuple_mutations.contains(
                    &brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(
                        target,
                    ),
                ))
    }

    fn tuple_mutation_failure(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let exception = self.value(builder, point, SemanticValueKind::Exception)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::Throw {
                value: Some(exception),
            },
        )?;
        self.abrupt_throw(builder, point, scope, exception, stack)
    }

    fn proven_list_index(
        &self,
        access: Node<'tree>,
        value: Node<'tree>,
        index: Node<'tree>,
    ) -> bool {
        self.local_list_writes.contains_key(&access.id())
            || node_text(self.prepared.source(), value)
                .is_some_and(|name| self.known_list_bindings.contains(name))
                && self.proven_sequence_index_read(access, value, index)
    }

    fn proven_sequence_index_read(
        &self,
        access: Node<'tree>,
        value: Node<'tree>,
        index: Node<'tree>,
    ) -> bool {
        if self.local_list_reads.contains(&access.id()) {
            return true;
        }
        let Some(value_name) = node_text(self.prepared.source(), value) else {
            return false;
        };
        self.known_sequence_bindings.contains(value_name)
            && self
                .known_binding_available_after
                .get(value_name)
                .copied()
                .is_some_and(|end| access.start_byte() > end)
            && self
                .known_binding_escapes_after
                .get(value_name)
                .copied()
                .is_none_or(|escape| access.end_byte() <= escape)
            && is_structural_constant_index(self.prepared.source(), index).is_some()
    }

    fn constant_index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<(ValueId, u128)>, PythonLoweringError> {
        let Some(index) = is_structural_constant_index(self.prepared.source(), node) else {
            return Ok(None);
        };
        if let Some(value) = brokk_bifrost_analysis::analyzer::common::reuse_cached_expression_value(
            &self.constant_index_values,
            &mut self.expression_values,
            &index,
            node.id(),
        ) {
            return Ok(Some((value, u128::from(index))));
        }
        let value = self.expression_value(builder, node, self.expression_value_kind(node))?;
        self.constant_index_values.insert(index, value);
        Ok(Some((value, u128::from(index))))
    }

    /// The memory location one Python subscript names.
    ///
    /// A literal string key names exactly one entry of the container, which is
    /// the same static identity an attribute access names, so it gets a keyed
    /// property location. A non-negative integer literal keeps its arithmetic
    /// key identity through the canonical decimal value, and a bool is that
    /// integer (Python's `True == 1`). The same classifier reads literal and
    /// subscript keys, so `{'a': x}`/`d['a']`, `{0x10: x}`/`d[16]` and
    /// `{True: x}`/`d[1]` each name one cell. Every other subscript stays a
    /// dynamic index.
    fn subscript_location_kind(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        base: ValueId,
        subscript: Node<'tree>,
    ) -> Result<(MemoryLocationKind, Option<ValueId>), PythonLoweringError> {
        // A subscript field with more than one named child, or a trailing
        // comma, is a tuple key. It is not a scalar cell: lower it as a
        // dynamic index and let the key-use handling record the operand.
        let scalar_key = if subscript.parent().is_some_and(|parent| {
            parent.kind() == "subscript" && field_matches(parent, "subscript", subscript)
        }) {
            python_scalar_subscript_key(subscript)
        } else {
            Some(subscript)
        };
        let Some(scalar_key) = scalar_key else {
            let value =
                self.expression_value(builder, subscript, self.expression_value_kind(subscript))?;
            return Ok((
                MemoryLocationKind::Index {
                    base,
                    index: None,
                    constant_index: None,
                    identity:
                        brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                },
                Some(value),
            ));
        };
        if let Some(key) = subscript
            .parent()
            .and_then(|access| self.fresh_dictionary_keys.get(&access.id()))
            .cloned()
        {
            self.expression_value(builder, subscript, self.expression_value_kind(subscript))?;
            return Ok((MemoryLocationKind::Property { base, key }, None));
        }
        // Without a local dictionary proof, only the original plain literal
        // form names an exact Property.
        let string_like = matches!(scalar_key.kind(), "string" | "concatenated_string")
            || python_dictionary_key_value(scalar_key, self.prepared.source())
                .is_some_and(|key| matches!(key, PythonDictionaryKeyValue::String(_)));
        if string_like {
            if let Some(key) =
                python_exact_dictionary_string_key(scalar_key, self.prepared.source())
            {
                // The key expression is still an operand of the access, so its
                // own value stays scheduled exactly as the index form's does.
                self.expression_value(builder, subscript, SemanticValueKind::Constant)?;
                return Ok((
                    MemoryLocationKind::Property {
                        base,
                        key: key.to_owned(),
                    },
                    None,
                ));
            }
            let value =
                self.expression_value(builder, subscript, self.expression_value_kind(subscript))?;
            return Ok((
                MemoryLocationKind::Index {
                    base,
                    index: None,
                    constant_index: None,
                    identity:
                        brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                },
                Some(value),
            ));
        }
        match python_dictionary_key_value(scalar_key, self.prepared.source()) {
            Some(PythonDictionaryKeyValue::String(_)) => {
                unreachable!("a string key is handled by the exact-string branch above")
            }
            Some(PythonDictionaryKeyValue::Integer {
                negative: false,
                magnitude,
            }) => {
                // ConstantIndex represents a non-negative integer as u128. A
                // larger literal cannot name an exact cell: lower it as a
                // wildcard index, exactly like any other non-exact key, so a
                // matching write and read still share the relation.
                let Some(magnitude) = magnitude.parse::<u128>().ok() else {
                    let value = self.expression_value(
                        builder,
                        subscript,
                        SemanticValueKind::Constant,
                    )?;
                    return Ok((
                        MemoryLocationKind::Index {
                            base,
                            index: None,
                            constant_index: None,
                            identity:
                                brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                        },
                        Some(value),
                    ));
                };
                // The classifier only accepts a constant integer here, so the
                // operand must carry the matching typed constant even when the
                // source spells it with parentheses or a unary plus.
                let value = self.expression_value(
                    builder,
                    subscript,
                    SemanticValueKind::UnsignedInteger(magnitude),
                )?;
                Ok((
                    MemoryLocationKind::Index {
                        base,
                        index: Some(value),
                        constant_index: Some(magnitude),
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                    None,
                ))
            }
            Some(PythonDictionaryKeyValue::Boolean(boolean)) => {
                let value = self.expression_value(
                    builder,
                    subscript,
                    SemanticValueKind::Boolean(boolean),
                )?;
                Ok((
                    MemoryLocationKind::Index {
                        base,
                        index: Some(value),
                        constant_index: Some(if boolean { 1 } else { 0 }),
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                    None,
                ))
            }
            _ => match self.constant_index_value(builder, subscript)? {
                Some((value, magnitude)) => Ok((
                    MemoryLocationKind::Index {
                        base,
                        index: Some(value),
                        constant_index: Some(magnitude),
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                    None,
                )),
                None => {
                    // A dynamic key is an operand of the container's keyed
                    // access: user `__getitem__`/`__setitem__`/`__delitem__`
                    // code can keep or change it. Keep the wildcard location
                    // identity the index had before, and report the key so
                    // the caller records its use as a value gap.
                    let value = self.expression_value(
                        builder,
                        subscript,
                        self.expression_value_kind(subscript),
                    )?;
                    Ok((
                        MemoryLocationKind::Index {
                            base,
                            index: None,
                            constant_index: None,
                            identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                        },
                        Some(value),
                    ))
                }
            },
        }
    }

    /// A dynamic subscript key is an operand of the container's keyed access.
    /// User `__getitem__`/`__setitem__`/`__delitem__` code can keep or change
    /// it, so the key is a use that the fresh-container proof must see. The
    /// location keeps its wildcard index identity; this gap carries the use.
    fn record_dynamic_subscript_key_use(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        key: Option<ValueId>,
        method: &str,
    ) -> Result<(), PythonLoweringError> {
        let Some(key) = key else {
            return Ok(());
        };
        let detail = format!(
            "dynamic subscript key is passed to the container's {method}; its user code may keep or change it"
        );
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::Value(key),
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            &detail,
        )
    }

    /// The keyed entry is structured, but the container's own `__getitem__`
    /// or `__setitem__` can still interpret it. An activated runtime model
    /// that publishes this container discharges the claim; nothing else does.
    fn add_keyed_property_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
    ) -> Result<(), PythonLoweringError> {
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(location),
            SemanticCapability::FieldMemory,
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unknown,
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::RuntimeReadBehavior,
            "subscript key is structured, but the container's keyed-access behavior is not proven",
        )?;
        Ok(())
    }

    fn add_dynamic_index_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
    ) -> Result<(), PythonLoweringError> {
        self.session.add_unprojected_index_gap(
            builder,
            point,
            location,
            "Python dynamic index identity is not proven",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn enroll_string_obligations(
        &mut self,
        builder: &ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        terminal: ProgramPointId,
        result: ValueId,
        next: ProgramPointId,
        concat_eligible: bool,
        conversion: Option<ProgramPointId>,
        raw_requires_conversion: bool,
    ) -> Result<(), PythonLoweringError> {
        self.operand_obligations.begin_owner(
            builder,
            OperandOwner {
                owner_entry: entry,
                consumer_point: terminal,
                expected_result: Some(result),
                continuation: Some(next),
                segments: [None, None],
                required_aborts: [None, None],
                missing_abort: (conversion.is_none() && raw_requires_conversion).then_some(entry),
                binding_update: None,
            },
        )?;
        if node.kind() == "string" || node.kind() == "concatenated_string" {
            for child in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node) {
                if self.session.cancellation().is_cancelled() {
                    return Err(PythonLoweringError::Cancelled(Box::default()));
                }
                if (node.kind() == "string" && child.kind() == "interpolation")
                    || (concat_eligible && child.kind() == "string")
                {
                    self.operand_obligations.push_slot(
                        builder,
                        OperandSlot {
                            node_id: child.id(),
                            derives_result: true,
                            requires_lexical_classification: false,
                        },
                    )?;
                }
            }
        } else {
            let mut cursor = node.walk();
            for child in node.children_by_field_name("expression", &mut cursor) {
                if self.session.cancellation().is_cancelled() {
                    return Err(PythonLoweringError::Cancelled(Box::default()));
                }
                self.operand_obligations.push_slot(
                    builder,
                    OperandSlot {
                        node_id: child.id(),
                        derives_result: true,
                        requires_lexical_classification: child.kind() == "identifier",
                    },
                )?;
            }
        }
        if let Some(conversion) = conversion {
            self.operand_obligations.end_segment(entry, conversion);
        }
        for spec in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node) {
            if self.session.cancellation().is_cancelled() {
                return Err(PythonLoweringError::Cancelled(Box::default()));
            }
            if spec.kind() == "format_specifier" {
                for child in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(spec) {
                    if self.session.cancellation().is_cancelled() {
                        return Err(PythonLoweringError::Cancelled(Box::default()));
                    }
                    if child.kind() == "format_expression" {
                        self.operand_obligations.push_slot(
                            builder,
                            OperandSlot {
                                node_id: child.id(),
                                derives_result: true,
                                requires_lexical_classification: false,
                            },
                        )?;
                    }
                }
            }
        }
        self.operand_obligations
            .end_segment(conversion.unwrap_or(entry), terminal);
        if let Some(point) = conversion {
            self.operand_obligations.push_required_abort(RequiredAbort {
                point,
                require_unproven: true,
            });
        }
        if matches!(node.kind(), "interpolation" | "format_expression") {
            self.operand_obligations.push_required_abort(RequiredAbort {
                point: terminal,
                require_unproven: false,
            });
        }
        Ok(())
    }

    fn classify_lexical_input_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        target: ValueId,
    ) -> Result<LexicalInputFlow, PythonLoweringError> {
        let name = self.procedure_node_name(node);
        let name = name.as_ref();
        let Some((source, kind)) = self.scoped_binding_value(builder, node, name)? else {
            return Ok(
                if self.redirected_names.contains(name) && self.private_slot_name(name) {
                    LexicalInputFlow::UnsupportedCapture
                } else {
                    LexicalInputFlow::None
                },
            );
        };
        Ok(
            if self.mutable_captures.contains(name) && self.binding_value(name) == Some(source) {
                LexicalInputFlow::MutableCapture
            } else if source != target {
                LexicalInputFlow::Flow(source, kind)
            } else {
                LexicalInputFlow::None
            },
        )
    }

    fn apply_lexical_input_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        target: ValueId,
        classification: LexicalInputFlow,
    ) -> Result<(), PythonLoweringError> {
        if matches!(classification, LexicalInputFlow::UnsupportedCapture) {
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Value(target),
                SemanticCapability::Captures,
                SemanticGapKind::Unsupported,
                "lexical captures by nested Python callables are not yet modeled",
            )?;
        } else if matches!(classification, LexicalInputFlow::MutableCapture) {
            let unknown =
                self.unknown_target_value(builder, node, "python.unknown_capture_write")?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::Assignment {
                    target,
                    value: unknown,
                },
            )?;
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Value(target),
                SemanticCapability::Captures,
                SemanticGapKind::Unknown,
                "a nested nonlocal declaration can rebind this captured value",
            )?;
        } else if let LexicalInputFlow::Flow(source, kind) = classification {
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                },
            )?;
        }
        Ok(())
    }

    fn step(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        work: Work<'tree>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(PythonLoweringError::Cancelled(Box::default()));
        }
        match work {
            Work::Statement {
                node,
                entry,
                next,
                scope,
            } => {
                self.session.record_statement_entry(builder, node, entry)?;
                self.statement(builder, node, entry, next, scope, None, stack)
            }
            Work::Expression {
                node,
                entry,
                next,
                scope,
            } => {
                self.operand_obligations.observe_expression_work(
                    builder,
                    node.id(),
                    entry,
                    next.point,
                )?;
                self.expression(builder, node, entry, next, scope, stack)
            }
            Work::Condition {
                node,
                entry,
                when_true,
                when_false,
                scope,
            } => self.condition(builder, node, entry, when_true, when_false, scope, stack),
            Work::ValueCondition {
                node,
                entry,
                when_true,
                when_false,
                scope,
            } => self.value_condition(builder, node, entry, when_true, when_false, scope, stack),
            Work::ComprehensionClause {
                node,
                index,
                entry,
                next,
                scope,
            } => self.comprehension_clause(builder, node, index, entry, next, scope, stack),
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        if let Some(value) = literal_truth_condition(node) {
            self.session
                .fold_constant_condition(builder, entry, value, when_true, when_false)?;
            return Ok(());
        }
        match (node.kind(), boolean_operator_kind(node)) {
            ("boolean_operator", Some(operator @ ("and" | "or"))) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                let kind = match operator {
                    "and" => ShortCircuitKind::And,
                    "or" => ShortCircuitKind::Or,
                    _ => unreachable!("the match arm selects Python boolean operators"),
                };
                schedule_short_circuit_condition(
                    stack,
                    kind,
                    (left, entry),
                    (right, right_entry),
                    when_true,
                    when_false,
                    scope,
                    |node, entry, when_true, when_false, scope| Work::Condition {
                        node,
                        entry,
                        when_true,
                        when_false,
                        scope,
                    },
                );
                Ok(())
            }
            ("not_operator", _) => {
                let argument = required_field(node, "argument")?;
                stack.push(Work::Condition {
                    node: argument,
                    entry,
                    when_true: when_false,
                    when_false: when_true,
                    scope,
                });
                Ok(())
            }
            ("conditional_expression", _) => {
                let (consequence, condition, alternative) = brokk_bifrost_python::syntax::python_conditional_expression_operands(node)
                    .map(|[consequence, condition, alternative]| (consequence, condition, alternative))
                    .ok_or_else(|| PythonLoweringError::Invalid(format!(
                        "conditional_expression at bytes {}..{} has invalid runtime operands",
                        node.start_byte(), node.end_byte()
                    )))?;
                let consequence_entry =
                    self.session
                        .add_node_point(builder, consequence, Vec::new())?;
                let alternative_entry =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                stack.push(Work::Condition {
                    node: alternative,
                    entry: alternative_entry,
                    when_true,
                    when_false,
                    scope,
                });
                stack.push(Work::Condition {
                    node: consequence,
                    entry: consequence_entry,
                    when_true,
                    when_false,
                    scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                });
                Ok(())
            }
            ("comparison_operator", _) => {
                self.comparison_control(builder, node, entry, when_true, when_false, scope, stack)
            }
            ("parenthesized_expression", _) => {
                let value =
                    first_runtime_named_child(node).ok_or_else(|| missing_field(node, "value"))?;
                stack.push(Work::Condition {
                    node: value,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            _ => self.atomic_condition(builder, node, entry, when_true, when_false, scope, stack),
        }
    }

    // A condition evaluated as part of a value expression retains each
    // selected operand before continuing along its truth edge.
    #[allow(clippy::too_many_arguments)]
    fn value_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let result = self.expression_value(builder, node, self.expression_value_kind(node))?;
        if let Some(value) = literal_truth_condition(node) {
            self.session
                .fold_constant_condition(builder, entry, value, when_true, when_false)?;
            return Ok(());
        }
        match (node.kind(), boolean_operator_kind(node)) {
            ("boolean_operator", Some("and")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                let right_true =
                    self.expression_result_continuation(builder, right, result, when_true)?;
                let right_false =
                    self.expression_result_continuation(builder, right, result, when_false)?;
                let left_selected =
                    self.expression_result_continuation(builder, left, result, when_false)?;
                stack.push(Work::ValueCondition {
                    node: right,
                    entry: right_entry,
                    when_true: EdgeTarget {
                        point: right_true.point,
                        ..when_true
                    },
                    when_false: EdgeTarget {
                        point: right_false.point,
                        ..when_false
                    },
                    scope,
                });
                stack.push(Work::ValueCondition {
                    node: left,
                    entry,
                    when_true: EdgeTarget::conditional_true(right_entry),
                    when_false: EdgeTarget {
                        point: left_selected.point,
                        ..when_false
                    },
                    scope,
                });
                Ok(())
            }
            ("boolean_operator", Some("or")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                let right_true =
                    self.expression_result_continuation(builder, right, result, when_true)?;
                let right_false =
                    self.expression_result_continuation(builder, right, result, when_false)?;
                let left_selected =
                    self.expression_result_continuation(builder, left, result, when_true)?;
                stack.push(Work::ValueCondition {
                    node: right,
                    entry: right_entry,
                    when_true: EdgeTarget {
                        point: right_true.point,
                        ..when_true
                    },
                    when_false: EdgeTarget {
                        point: right_false.point,
                        ..when_false
                    },
                    scope,
                });
                stack.push(Work::ValueCondition {
                    node: left,
                    entry,
                    when_true: EdgeTarget {
                        point: left_selected.point,
                        ..when_true
                    },
                    when_false: EdgeTarget::conditional_false(right_entry),
                    scope,
                });
                Ok(())
            }
            ("not_operator", _) => {
                let argument = required_field(node, "argument")?;
                let source =
                    self.expression_value(builder, argument, self.expression_value_kind(argument))?;
                let true_result = self.session.add_node_point(builder, node, Vec::new())?;
                let false_result = self.session.add_node_point(builder, node, Vec::new())?;
                for (terminal, next) in [(true_result, when_true), (false_result, when_false)] {
                    self.session.append_language_defined_value_flows(
                        builder,
                        terminal,
                        [source],
                        result,
                    )?;
                    self.session.add_target_edge(builder, terminal, next)?;
                }
                stack.push(Work::ValueCondition {
                    node: argument,
                    entry,
                    when_true: EdgeTarget {
                        point: false_result,
                        ..when_false
                    },
                    when_false: EdgeTarget {
                        point: true_result,
                        ..when_true
                    },
                    scope,
                });
                Ok(())
            }
            ("conditional_expression", _) => {
                let (consequence, condition, alternative) = brokk_bifrost_python::syntax::python_conditional_expression_operands(node)
                    .map(|[consequence, condition, alternative]| (consequence, condition, alternative))
                    .ok_or_else(|| PythonLoweringError::Invalid(format!(
                        "conditional_expression at bytes {}..{} has invalid runtime operands",
                        node.start_byte(), node.end_byte()
                    )))?;
                let consequence_entry =
                    self.session
                        .add_node_point(builder, consequence, Vec::new())?;
                let alternative_entry =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                let alternative_true =
                    self.expression_result_continuation(builder, alternative, result, when_true)?;
                let alternative_false =
                    self.expression_result_continuation(builder, alternative, result, when_false)?;
                stack.push(Work::ValueCondition {
                    node: alternative,
                    entry: alternative_entry,
                    when_true: EdgeTarget {
                        point: alternative_true.point,
                        ..when_true
                    },
                    when_false: EdgeTarget {
                        point: alternative_false.point,
                        ..when_false
                    },
                    scope,
                });
                let consequence_true =
                    self.expression_result_continuation(builder, consequence, result, when_true)?;
                let consequence_false =
                    self.expression_result_continuation(builder, consequence, result, when_false)?;
                stack.push(Work::ValueCondition {
                    node: consequence,
                    entry: consequence_entry,
                    when_true: EdgeTarget {
                        point: consequence_true.point,
                        ..when_true
                    },
                    when_false: EdgeTarget {
                        point: consequence_false.point,
                        ..when_false
                    },
                    scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                });
                Ok(())
            }
            ("comparison_operator", _) => {
                self.comparison_control(builder, node, entry, when_true, when_false, scope, stack)
            }
            ("parenthesized_expression", _) => {
                let value =
                    first_runtime_named_child(node).ok_or_else(|| missing_field(node, "value"))?;
                let true_result =
                    self.expression_result_continuation(builder, value, result, when_true)?;
                let false_result =
                    self.expression_result_continuation(builder, value, result, when_false)?;
                stack.push(Work::ValueCondition {
                    node: value,
                    entry,
                    when_true: EdgeTarget {
                        point: true_result.point,
                        ..when_true
                    },
                    when_false: EdgeTarget {
                        point: false_result.point,
                        ..when_false
                    },
                    scope,
                });
                Ok(())
            }
            _ => self.atomic_condition(builder, node, entry, when_true, when_false, scope, stack),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn atomic_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let decision = self.session.add_node_point(builder, node, Vec::new())?;
        self.session.record_gap(
            builder,
            decision,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            "truth testing may invoke __bool__ or __len__ and requires runtime refinement",
        )?;
        self.implicit_abort_route(builder, node, decision, scope, stack)?;
        self.session.add_target_edge(builder, decision, when_true)?;
        self.session
            .add_target_edge(builder, decision, when_false)?;
        let (predicate, subject) = self.normalize_guard(builder, node)?;
        self.session.add_guard_fact(
            builder,
            decision,
            predicate,
            subject,
            Some(GuardArm {
                target_point: when_true.point,
                kind: when_true.kind,
            }),
            Some(GuardArm {
                target_point: when_false.point,
                kind: when_false.kind,
            }),
        )?;
        stack.push(Work::Expression {
            node,
            entry,
            next: EdgeTarget::normal(decision),
            scope,
        });
        Ok(())
    }

    /// The binding a condition reads when the condition is a walrus assignment.
    ///
    /// `if (origin := detect()):` and `if (m := match()) is None:` state a fact
    /// about the bound name. The walrus lowers the name and the expression's
    /// own result as two assignments from one source, so the result temporary
    /// has no path back to the binding and narrowing finds no binding to
    /// constrain. Name the binding instead.
    fn walrus_binding_value(&self, node: Node<'tree>) -> Option<ValueId> {
        let mut node = node;
        while node.kind() == "parenthesized_expression" {
            node = first_runtime_named_child(node)?;
        }
        if node.kind() != "named_expression" {
            return None;
        }
        let name = node.child_by_field_name("name")?;
        if name.kind() != "identifier" {
            return None;
        }
        self.binding_value(self.procedure_node_name(name).as_ref())
    }

    fn normalize_guard(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<(GuardPredicate, Option<ValueId>), PythonLoweringError> {
        let arguments = call_arguments(node);
        if arguments.len() == 2
            && self.proven_builtin_call(node, "isinstance", self.builtin_proofs.isinstance)
        {
            let value_node = python_argument_value_node(arguments[0]);
            let classes_node = python_argument_value_node(arguments[1]);
            let value =
                self.expression_value(builder, value_node, self.expression_value_kind(value_node))?;
            let classes = self.expression_value(
                builder,
                classes_node,
                self.expression_value_kind(classes_node),
            )?;
            let subject = self.expression_value(builder, node, self.expression_value_kind(node))?;
            return Ok((GuardPredicate::InstanceOf { value, classes }, Some(subject)));
        }
        if arguments.len() == 2
            && self.proven_builtin_call(node, "hasattr", self.builtin_proofs.hasattr)
        {
            let value_node = python_argument_value_node(arguments[0]);
            let member_node = python_argument_value_node(arguments[1]);
            let value =
                self.expression_value(builder, value_node, self.expression_value_kind(value_node))?;
            let member = self.expression_value(
                builder,
                member_node,
                self.expression_value_kind(member_node),
            )?;
            let subject = self.expression_value(builder, node, self.expression_value_kind(node))?;
            return Ok((GuardPredicate::HasMember { value, member }, Some(subject)));
        }
        if let Some(binding) = self.walrus_binding_value(node) {
            return Ok((GuardPredicate::Truthy { value: binding }, Some(binding)));
        }
        let subject = self.expression_value(builder, node, self.expression_value_kind(node))?;
        // A condition that is a reference is read for its truth, and the
        // subject value is that reference. A call or an operator names its own
        // temporary, whose truth says nothing about any operand.
        if matches!(node.kind(), "identifier" | "attribute") {
            return Ok((GuardPredicate::Truthy { value: subject }, Some(subject)));
        }
        Ok((
            GuardPredicate::Opaque {
                digest: GuardConditionDigest::from_syntax_kind(node.kind()),
            },
            Some(subject),
        ))
    }

    /// The subject and classes operands of a `type(value) is C` or
    /// `type(value) in (A, B)` condition.
    ///
    /// Only these two operators name the runtime class. The grammar spells
    /// `is not` as one operator token, and it means the opposite arm, which
    /// this predicate does not carry. `==` runs a metaclass `__eq__` that can
    /// answer anything. A comparison chain carries more than one operator
    /// token and states more than one relation, so it is not this shape.
    fn exact_class_comparison(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, Node<'tree>, bool)> {
        if node.kind() != "comparison_operator" {
            return None;
        }
        let mut cursor = node.walk();
        let operators = node
            .children_by_field_name("operators", &mut cursor)
            .map(|operator| operator.kind())
            .collect::<Vec<_>>();
        let exact_on_true = match operators.as_slice() {
            ["is"] | ["in"] => true,
            ["is not"] | ["not in"] => false,
            _ => return None,
        };
        // The grammar gives a comparison no operand fields: its named children
        // are the operands in source order.
        let operands = named_children(node);
        let [left, right] = operands.as_slice() else {
            return None;
        };
        if !self.proven_builtin_call(*left, "type", self.builtin_proofs.r#type) {
            return None;
        }
        let arguments = call_arguments(*left);
        let [argument] = arguments.as_slice() else {
            return None;
        };
        if matches!(
            argument.kind(),
            "keyword_argument" | "list_splat" | "dictionary_splat"
        ) {
            return None;
        }
        Some((*argument, *right, exact_on_true))
    }

    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        _attached_label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        if self
            .module_dynamic_hazards
            .contains(&(node.start_byte(), node.end_byte()))
        {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::StaticMemory,
                SemanticGapKind::Unsupported,
                "dynamic module namespace mutation is not lowered",
            )?;
        }
        match node.kind() {
            "block" | "module" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| is_statement_kind(child.kind()))
                    .collect::<Vec<_>>();
                self.schedule_statements(builder, entry, &children, next, scope, stack)
            }
            "expression_statement" => {
                let expressions = named_children(node);
                self.schedule_expressions(builder, entry, &expressions, next, scope, stack)
            }
            "return_statement" => {
                let values = runtime_expression_children(node);
                let route = builder
                    .resolve_completion(
                        scope,
                        &CompletionRequest::new(CompletionKind::Return, None),
                    )?
                    .ok_or_else(|| {
                        PythonLoweringError::Invalid(
                            "return completion has no matching structured continuation".into(),
                        )
                    })?;
                let has_cleanup = builder.cleanup_regions(&route).next().is_some();
                let terminal = if values.is_empty() {
                    entry
                } else if has_cleanup {
                    self.session.add_node_point(builder, node, Vec::new())?
                } else {
                    source_point(
                        &mut self.session,
                        builder,
                        node,
                        Vec::new(),
                        self.structural_node_index,
                    )?
                };
                // Cleanup can replace this return before its saved value is published.
                let completion = if has_cleanup {
                    source_point(
                        &mut self.session,
                        builder,
                        node,
                        Vec::new(),
                        self.structural_node_index,
                    )?
                } else {
                    if values.is_empty() {
                        record_source_point(
                            &mut self.session,
                            builder,
                            node,
                            entry,
                            self.structural_node_index,
                        )?;
                    }
                    terminal
                };
                match values.as_slice() {
                    [] => self.publish_none_return(builder, completion)?,
                    [source_node] => {
                        let source = self.expression_value(
                            builder,
                            *source_node,
                            self.expression_value_kind(*source_node),
                        )?;
                        self.publish_return(builder, completion, source)?;
                    }
                    _ => {
                        let value = self.value(builder, completion, SemanticValueKind::Return)?;
                        self.session.record_gap(
                            builder,
                            terminal,
                            SemanticGapSubject::Point,
                            SemanticCapability::ReturnFlow,
                            SemanticGapKind::Unsupported,
                            "Python tuple return identity is not decomposed into independent values",
                        )?;
                        self.append_effect(
                            builder,
                            completion,
                            SemanticEffect::ProcedureReturn { value: Some(value) },
                        )?;
                    }
                }
                if completion == terminal {
                    self.route(builder, terminal, &route, stack)?;
                } else {
                    self.session.add_target_edge(
                        builder,
                        completion,
                        EdgeTarget {
                            point: route.destination().target(),
                            kind: route.destination().edge_kind(),
                        },
                    )?;
                    let route = builder.redirect_completion(route, completion);
                    self.route(builder, terminal, &route, stack)?;
                }
                if values.is_empty() {
                    Ok(())
                } else {
                    self.schedule_expressions(
                        builder,
                        entry,
                        &values,
                        EdgeTarget::normal(terminal),
                        scope,
                        stack,
                    )
                }
            }
            "raise_statement" => {
                let values = runtime_expression_children(node);
                let terminal = if values.is_empty() {
                    record_source_point(
                        &mut self.session,
                        builder,
                        node,
                        entry,
                        self.structural_node_index,
                    )?;
                    entry
                } else {
                    source_point(
                        &mut self.session,
                        builder,
                        node,
                        Vec::new(),
                        self.structural_node_index,
                    )?
                };
                let value = if let [source_node] = values.as_slice() {
                    let source = self.expression_value(
                        builder,
                        *source_node,
                        self.expression_value_kind(*source_node),
                    )?;
                    let value = self.value(builder, terminal, SemanticValueKind::Exception)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source,
                            target: value,
                        },
                    )?;
                    Some(value)
                } else {
                    let detail = if values.is_empty() {
                        "bare Python re-raise has no represented active exception payload"
                    } else {
                        "Python raise forms with multiple expressions are not lowered"
                    };
                    self.session.record_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                        SemanticGapKind::Unsupported,
                        detail,
                    )?;
                    None
                };
                self.append_effect(builder, terminal, SemanticEffect::Throw { value })?;
                if let Some(value) = value {
                    self.abrupt_throw(builder, terminal, scope, value, stack)?;
                } else {
                    self.abrupt(builder, terminal, scope, CompletionKind::Throw, None, stack)?;
                }
                if values.is_empty() {
                    Ok(())
                } else {
                    self.schedule_expressions(
                        builder,
                        entry,
                        &values,
                        EdgeTarget::normal(terminal),
                        scope,
                        stack,
                    )
                }
            }
            "break_statement" | "continue_statement" => {
                let kind = if node.kind() == "break_statement" {
                    CompletionKind::Break
                } else {
                    CompletionKind::Continue
                };
                self.abrupt(builder, entry, scope, kind, None, stack)
            }
            "if_statement" => self.if_statement(builder, node, entry, next, scope, stack),
            "while_statement" => self.while_statement(builder, node, entry, next, scope, stack),
            "for_statement" => self.for_statement(builder, node, entry, next, scope, stack),
            "try_statement" => self.try_statement(builder, node, entry, next, scope, stack),
            "with_statement" => self.with_statement(builder, node, entry, next, scope, stack),
            "match_statement" => self.match_statement(builder, node, entry, next, scope, stack),
            "assert_statement" => self.assert_statement(builder, node, entry, next, scope, stack),
            "delete_statement" => {
                let mut pending = runtime_expression_children(node);
                pending.reverse();
                let mut previous = entry;
                while let Some(target) = pending.pop() {
                    if matches!(
                        target.kind(),
                        "tuple" | "list" | "expression_list" | "parenthesized_expression"
                    ) {
                        pending.extend(runtime_expression_children(target).into_iter().rev());
                        continue;
                    }
                    let terminal = self.session.add_node_point(builder, target, Vec::new())?;
                    if matches!(target.kind(), "identifier" | "keyword_identifier")
                        && self
                            .module_variable_location(builder, terminal, target)?
                            .is_some()
                    {
                        self.session.record_gap(
                            builder,
                            terminal,
                            SemanticGapSubject::Point,
                            SemanticCapability::StaticMemory,
                            SemanticGapKind::Unsupported,
                            "deletion of a module variable is not represented",
                        )?;
                    }
                    if self.proven_tuple_mutation(target) {
                        let runtime = assignment_target_runtime_nodes(target);
                        self.schedule_expressions(
                            builder,
                            previous,
                            &runtime,
                            EdgeTarget::normal(terminal),
                            scope,
                            stack,
                        )?;
                        return self.tuple_mutation_failure(builder, terminal, scope, stack);
                    }
                    if !matches!(target.kind(), "identifier" | "keyword_identifier") {
                        self.session.record_gap(
                            builder,
                            terminal,
                            SemanticGapSubject::Point,
                            SemanticCapability::ExceptionalControlFlow,
                            SemanticGapKind::Unsupported,
                            "attribute and item deletion failures are not lowered",
                        )?;
                    }
                    self.schedule_expressions(
                        builder,
                        previous,
                        &[target],
                        EdgeTarget::normal(terminal),
                        scope,
                        stack,
                    )?;
                    let scoped_target =
                        if matches!(target.kind(), "identifier" | "keyword_identifier") {
                            node_text(self.prepared.source(), target)
                                .map(|name| self.scoped_binding_value(builder, target, name))
                                .transpose()?
                                .flatten()
                        } else {
                            None
                        };
                    if let Some((binding, _)) = scoped_target {
                        self.append_effect(
                            builder,
                            terminal,
                            SemanticEffect::ValueUse {
                                kind: ValueUseKind::Unbind,
                                value: binding,
                            },
                        )?;
                    } else if matches!(target.kind(), "identifier" | "keyword_identifier") {
                        self.session.record_gap(
                            builder,
                            terminal,
                            SemanticGapSubject::Point,
                            SemanticCapability::ExceptionalControlFlow,
                            SemanticGapKind::Unsupported,
                            "deletion of a nonlocal name and its lookup failures are not lowered",
                        )?;
                    }
                    previous = terminal;
                }
                self.session.add_target_edge(builder, previous, next)
            }
            "import_statement" | "import_from_statement" | "future_import_statement" => {
                let mut stop = None;
                let bindings =
                    python_direct_scope_bindings_bounded(node, self.prepared.source(), || {
                        match charge_python_binding_step(builder, self.session.cancellation()) {
                            Ok(()) => true,
                            Err(error) => {
                                stop = Some(error);
                                false
                            }
                        }
                    });
                if let Some(error) = stop {
                    return Err(error);
                }
                for binding in bindings.expect("import binding scan completed") {
                    if self
                        .module_variable_declaration_location(builder, entry, binding.declaration)?
                        .is_some()
                    {
                        self.session.record_gap(
                            builder,
                            entry,
                            SemanticGapSubject::Point,
                            SemanticCapability::StaticMemory,
                            SemanticGapKind::Unsupported,
                            "import binding to a module variable is not lowered",
                        )?;
                    }
                }
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "module loading and import hooks are not represented as call sites",
                )?;
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported,
                    "module loading and import failures are not lowered",
                )?;
                self.session.add_target_edge(builder, entry, next)
            }
            "type_alias_statement" => {
                let mut stop = None;
                let bindings =
                    python_direct_scope_bindings_bounded(node, self.prepared.source(), || {
                        match charge_python_binding_step(builder, self.session.cancellation()) {
                            Ok(()) => true,
                            Err(error) => {
                                stop = Some(error);
                                false
                            }
                        }
                    });
                if let Some(error) = stop {
                    return Err(error);
                }
                for binding in bindings.expect("type alias binding scan completed") {
                    if self
                        .module_variable_location(builder, entry, binding.declaration)?
                        .is_some()
                    {
                        self.session.record_gap(
                            builder,
                            entry,
                            SemanticGapSubject::Point,
                            SemanticCapability::StaticMemory,
                            SemanticGapKind::Unsupported,
                            "type alias rebinding of a module variable is not lowered",
                        )?;
                    }
                }
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::DeferredExecution,
                    SemanticGapKind::Unsupported,
                    "type-alias evaluation and lazy type-parameter behavior are not lowered",
                )?;
                self.session.add_target_edge(builder, entry, next)
            }
            "pass_statement" | "global_statement" | "nonlocal_statement" => {
                self.session.add_target_edge(builder, entry, next)
            }
            "function_definition" => self.definition_statement(builder, node, entry, next, false),
            "class_definition" => self.definition_statement(builder, node, entry, next, true),
            "decorated_definition" => {
                let defines_class = named_children(node)
                    .into_iter()
                    .any(|child| child.kind() == "class_definition");
                self.definition_statement(builder, node, entry, next, defines_class)
            }
            "print_statement" | "exec_statement" => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "legacy statement runtime calls are not represented as call sites",
                )?;
                let values = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &values, next, scope, stack)
            }
            _ => self.unhandled_control_syntax(builder, node, entry, next),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn assert_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let expressions = named_children(node);
        let condition = expressions
            .first()
            .copied()
            .ok_or_else(|| missing_field(node, "condition"))?;
        let messages = &expressions[1..];

        self.session.record_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unknown,
            "optimized-mode configuration may remove the assertion and all of its expression evaluation",
        )?;

        let failure = self.session.add_node_point(builder, node, Vec::new())?;
        let exception = self.value(builder, failure, SemanticValueKind::Exception)?;
        self.append_effect(
            builder,
            failure,
            SemanticEffect::Throw {
                value: Some(exception),
            },
        )?;
        self.abrupt(builder, failure, scope, CompletionKind::Throw, None, stack)?;

        let false_target = if messages.is_empty() {
            failure
        } else {
            let message_entry = self.session.add_node_point(builder, node, Vec::new())?;
            self.schedule_expressions(
                builder,
                message_entry,
                messages,
                EdgeTarget::normal(failure),
                scope,
                stack,
            )?;
            message_entry
        };
        stack.push(Work::Condition {
            node: condition,
            entry,
            when_true: EdgeTarget::conditional_true(next.point),
            when_false: EdgeTarget::conditional_false(false_target),
            scope,
        });
        Ok(())
    }

    fn definition_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        defines_class: bool,
    ) -> Result<(), PythonLoweringError> {
        let definition = if node.kind() == "decorated_definition" {
            named_children(node)
                .into_iter()
                .find(|child| matches!(child.kind(), "function_definition" | "class_definition"))
        } else {
            Some(node)
        };
        if let Some(name) = definition.and_then(|definition| definition.child_by_field_name("name"))
            && self
                .module_variable_declaration_location(builder, entry, name)?
                .is_some()
        {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::StaticMemory,
                SemanticGapKind::Unsupported,
                "definition binding to a module variable is not lowered",
            )?;
        }
        if definition_has_runtime_evaluation(node, defines_class) {
            if self.callable.kind() != "module" {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::LocalFlow,
                    SemanticGapKind::Unsupported,
                    "definition-time expressions are not lowered",
                )?;
            }
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "definition-time decorator, default, annotation, base, and metaclass calls are not represented as call sites",
            )?;
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unsupported,
                "definition-time evaluation and callable or class construction failures are not lowered",
            )?;
        }
        if defines_class {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unsupported,
                "class-body execution, namespace preparation, and metaclass construction are not lowered",
            )?;
        }
        self.session.add_target_edge(builder, entry, next)
    }

    /// Copy only the selected operand after it completes normally. Exceptional
    /// exits bypass this point, and the caller schedules each operand once.
    fn expression_result_continuation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        operand: Node<'tree>,
        result: ValueId,
        next: EdgeTarget,
    ) -> Result<EdgeTarget, PythonLoweringError> {
        let terminal = self.session.add_node_point(builder, operand, Vec::new())?;
        let source =
            self.expression_value(builder, operand, self.expression_value_kind(operand))?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target: result,
                value: source,
            },
        )?;
        self.session.add_target_edge(builder, terminal, next)?;
        Ok(EdgeTarget::normal(terminal))
    }

    #[allow(clippy::too_many_arguments)]
    fn expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let result = self.expression_value(builder, node, self.expression_value_kind(node))?;
        if self
            .module_dynamic_hazards
            .contains(&(node.start_byte(), node.end_byte()))
        {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::StaticMemory,
                SemanticGapKind::Unsupported,
                "dynamic module namespace mutation is not lowered",
            )?;
        }
        if node.kind() == "identifier" {
            let variable = self.module_variable_location(builder, entry, node)?;
            let classification = if variable.is_none() {
                Some(self.classify_lexical_input_flow(builder, node, result)?)
            } else {
                None
            };
            let expected_binding = match classification {
                Some(LexicalInputFlow::Flow(
                    source,
                    ValueFlowKind::Local | ValueFlowKind::Parameter | ValueFlowKind::Receiver,
                )) => Some(source),
                _ => None,
            };
            self.operand_obligations.observe_lexical_classification(
                builder,
                node.id(),
                entry,
                expected_binding,
            )?;
            if let Some(classification) = classification {
                #[cfg(test)]
                let emit = !OPERAND_OBLIGATION_TEST_FAULT.with(|fault| fault.get() & 4 != 0);
                #[cfg(not(test))]
                let emit = true;
                if emit {
                    self.apply_lexical_input_flow(builder, node, entry, result, classification)?;
                }
                #[cfg(test)]
                if OPERAND_OBLIGATION_BYPASS_CONVERSION.with(|flag| flag.get())
                    && node_text(self.prepared.source(), node) == Some("t")
                    && let Some(parent) = node
                        .parent()
                        .filter(|parent| parent.kind() == "interpolation")
                {
                    use brokk_bifrost_semantic::analyzer::semantic::binding_initialization::BindingInitializationIr;
                    let target =
                        self.expression_value(builder, parent, self.expression_value_kind(parent))?;
                    let terminal = builder.binding_initialization_ir(entry, &[], &[]).point_events()
                        .find_map(|(point, events)| events.iter().any(|event| matches!(event.effect,
                            SemanticEffect::ValueFlow { kind: ValueFlowKind::LanguageDefined, target: value, .. } if value == target)).then_some(point))
                        .expect("interpolation consumer exists");
                    self.session
                        .add_target_edge(builder, entry, EdgeTarget::normal(terminal))?;
                    return Ok(());
                }
                #[cfg(test)]
                if OPERAND_OBLIGATION_DROP_IDENTIFIER_NEXT.with(|fault| fault.get())
                    && matches!(node_text(self.prepared.source(), node), Some("t" | "a"))
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "interpolation")
                {
                    return Ok(());
                }
            }
            let location = match variable {
                Some(location) => Some(location),
                None if self.module_slots_unproved => None,
                None => self.imported_module_global_location(builder, entry, node)?,
            };
            if let Some(location) = location {
                self.append_effect(
                    builder,
                    entry,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Static,
                        location,
                        result,
                    },
                )?;
            }
            if let Some(name) = node_text(self.prepared.source(), node)
                && self
                    .scoped_binding_value(builder, node, name)?
                    .is_some_and(|(_, kind)| {
                        matches!(
                            kind,
                            ValueFlowKind::Local
                                | ValueFlowKind::Parameter
                                | ValueFlowKind::Receiver
                        )
                    })
            {
                let certified_operand = node.parent().is_some_and(|parent| {
                    (parent.kind() == "assignment"
                        && field_matches(parent, "right", node)
                        && self.local_list_writes.contains_key(&parent.id()))
                        || (parent.kind() == "argument_list"
                            && parent.parent().is_some_and(|call| {
                                call.kind() == "call"
                                    && self.local_list_calls.contains_key(&call.id())
                            }))
                        || (parent.kind() == "attribute"
                            && field_matches(parent, "object", node)
                            && parent.parent().is_some_and(|call| {
                                call.kind() == "call"
                                    && self.local_list_calls.contains_key(&call.id())
                            }))
                });
                self.unbound_local_abort_route(
                    builder,
                    node,
                    entry,
                    scope,
                    stack,
                    certified_operand,
                )?;
            }
        }
        match node.kind() {
            "call" if !self.lowers_to_call_site(node) => {
                self.builtin_str_expression(builder, node, entry, next, scope, stack)
            }
            "call" => self.call_expression(builder, node, entry, next, scope, stack),
            "lambda" => self.callable_expression(builder, node, entry, next),
            "await" => self.await_expression(builder, node, entry, next, scope, stack),
            "yield" => self.yield_expression(builder, node, entry, next, scope, stack),
            "conditional_expression" => {
                let (consequence, condition, alternative) = brokk_bifrost_python::syntax::python_conditional_expression_operands(node)
                    .map(|[consequence, condition, alternative]| (consequence, condition, alternative))
                    .ok_or_else(|| PythonLoweringError::Invalid(format!(
                        "conditional_expression at bytes {}..{} has invalid runtime operands",
                        node.start_byte(), node.end_byte()
                    )))?;
                let consequence_entry =
                    self.session
                        .add_node_point(builder, consequence, Vec::new())?;
                let alternative_entry =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                for (arm, arm_entry) in [
                    (alternative, alternative_entry),
                    (consequence, consequence_entry),
                ] {
                    let completion =
                        self.expression_result_continuation(builder, arm, result, next)?;
                    stack.push(Work::Expression {
                        node: arm,
                        entry: arm_entry,
                        next: completion,
                        scope,
                    });
                }
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                });
                Ok(())
            }
            "boolean_operator" if matches!(boolean_operator_kind(node), Some("and" | "or")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                let left_completion =
                    self.expression_result_continuation(builder, left, result, next)?;
                let right_completion =
                    self.expression_result_continuation(builder, right, result, next)?;
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next: right_completion,
                    scope,
                });
                let (when_true, when_false) = match boolean_operator_kind(node) {
                    Some("and") => (
                        EdgeTarget::conditional_true(right_entry),
                        EdgeTarget::conditional_false(left_completion.point),
                    ),
                    Some("or") => (
                        EdgeTarget::conditional_true(left_completion.point),
                        EdgeTarget::conditional_false(right_entry),
                    ),
                    _ => unreachable!("guarded by boolean operator"),
                };
                stack.push(Work::ValueCondition {
                    node: left,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            "parenthesized_expression" => {
                if let Some(value) = first_runtime_named_child(node) {
                    let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                    let source =
                        self.expression_value(builder, value, self.expression_value_kind(value))?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::Assignment {
                            target: result,
                            value: source,
                        },
                    )?;
                    self.session.add_target_edge(builder, terminal, next)?;
                    stack.push(Work::Expression {
                        node: value,
                        entry,
                        next: EdgeTarget::normal(terminal),
                        scope,
                    });
                    Ok(())
                } else {
                    self.session.add_target_edge(builder, entry, next)
                }
            }
            "comparison_operator" => {
                self.comparison_expression(builder, node, entry, next, scope, stack)
            }
            "attribute" => {
                let object = required_field(node, "object")?;
                let attribute = required_field(node, "attribute")?;
                // A proven imported module namespace used only as a call
                // callee or receiver prefix is covered by that call's
                // dispatch/external-model proof. As a standalone value it can
                // still be replaced by another file, so the cross-module value
                // gap stays open.
                let namespace_claim = self.imported_module_namespace(builder, node)?;
                // The alias branch of imported_module_namespace resolves only
                // the root name, so an attribute chain rooted at a local alias
                // (`alias.g`) is not itself a proven namespace.
                // imported_module_path requires the whole path to match an
                // import's written namespace path.
                let namespace_value =
                    namespace_claim && self.imported_module_path(builder, node)?.is_some();
                let cross_module_value = self.imported_module_namespace(builder, object)?
                    && !node.parent().is_some_and(|parent| {
                        parent.kind() == "call" && field_matches(parent, "function", node)
                    })
                    && !(namespace_value && attribute_is_callee_path(node));
                let proven =
                    self.proven_instance_attribute(node, object, attribute) || namespace_claim;
                let Some(member) = self.memory_member_locator(attribute)? else {
                    if cross_module_value {
                        // With no structured member there is no loaded value a
                        // model proof could name, so the procedure-level gap
                        // stands on its own.
                        self.session.record_gap(
                            builder,
                            entry,
                            SemanticGapSubject::Point,
                            SemanticCapability::StaticMemory,
                            SemanticGapKind::Unsupported,
                            "cross-module attribute values lack a shared module slot",
                        )?;
                    }
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::FieldMemory,
                        SemanticGapKind::Unknown,
                        "Python attribute name is not a structured identifier",
                    )?;
                    let continuation = if proven {
                        next
                    } else {
                        let claims = self
                            .unresolved_member_read_claims(builder, node, result, scope, stack)?;
                        self.session.add_target_edge(builder, claims, next)?;
                        EdgeTarget::normal(claims)
                    };
                    return self.schedule_expressions(
                        builder,
                        entry,
                        &[object],
                        continuation,
                        scope,
                        stack,
                    );
                };
                let claims = if proven {
                    None
                } else {
                    Some(self.loaded_member_read_claims(builder, node, result, scope, stack)?)
                };
                let load = source_point(
                    &mut self.session,
                    builder,
                    node,
                    Vec::new(),
                    self.structural_node_index,
                )?;
                let reached_load = match claims {
                    Some(claims) => {
                        self.session
                            .add_target_edge(builder, claims, EdgeTarget::normal(load))?;
                        EdgeTarget::normal(claims)
                    }
                    None => EdgeTarget::normal(load),
                };
                let base =
                    self.expression_value(builder, object, self.expression_value_kind(object))?;
                let location = self.session.add_memory_location(
                    builder,
                    load,
                    MemoryLocationKind::Field { base, member },
                )?;
                self.append_effect(
                    builder,
                    load,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Field,
                        location,
                        result,
                    },
                )?;
                if cross_module_value {
                    // The value may be a workspace module's file-owned slot
                    // this file cannot see, or an external module field with
                    // no activated proof. An activated declaration or runtime
                    // model that proves the module field retires this
                    // per-value claim; nothing else does.
                    self.session.add_gap_with_impacts_and_discharge(
                        builder,
                        load,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Calls,
                        SemanticGapImpacts::VALUE
                            .with(SemanticGapImpact::HeapRead)
                            .with(SemanticGapImpact::HeapWrite),
                        SemanticGapKind::Unsupported,
                        brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::RuntimeReadBehavior,
                        "cross-module attribute values lack a shared module slot",
                    )?;
                }
                self.session.add_target_edge(builder, load, next)?;
                self.schedule_expressions(builder, entry, &[object], reached_load, scope, stack)
            }
            "subscript" => {
                let value = required_field(node, "value")?;
                let subscript = required_field(node, "subscript")?;
                let proven = self.proven_sequence_index_read(node, value, subscript);
                // The same two claims as the attribute arm above.
                let claims = if proven {
                    None
                } else {
                    Some(self.loaded_member_read_claims(builder, node, result, scope, stack)?)
                };
                let access = self.session.add_node_point(builder, node, Vec::new())?;
                let reached_access = match claims {
                    Some(claims) => {
                        self.session.add_target_edge(
                            builder,
                            claims,
                            EdgeTarget::normal(access),
                        )?;
                        EdgeTarget::normal(claims)
                    }
                    None => EdgeTarget::normal(access),
                };
                let base =
                    self.expression_value(builder, value, self.expression_value_kind(value))?;
                let (location_kind, dynamic_key) =
                    self.subscript_location_kind(builder, base, subscript)?;
                let keyed_property = matches!(location_kind, MemoryLocationKind::Property { .. });
                let dynamic_index = matches!(
                    location_kind,
                    MemoryLocationKind::Index {
                        constant_index: None,
                        ..
                    }
                );
                let location = self
                    .session
                    .add_memory_location(builder, access, location_kind)?;
                self.record_dynamic_subscript_key_use(builder, access, dynamic_key, "__getitem__")?;
                if keyed_property && !self.fresh_dictionary_keys.contains_key(&node.id()) {
                    self.add_keyed_property_identity_gap(builder, access, location)?;
                } else if dynamic_index {
                    self.add_dynamic_index_gap(builder, access, location)?;
                }
                self.append_effect(
                    builder,
                    access,
                    SemanticEffect::MemoryLoad {
                        kind: if keyed_property {
                            MemoryAccessKind::Property
                        } else {
                            MemoryAccessKind::Index
                        },
                        location,
                        result,
                    },
                )?;
                self.session.add_target_edge(builder, access, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &[value, subscript],
                    reached_access,
                    scope,
                    stack,
                )
            }
            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" => {
                self.add_structurally_rejected_container_allocation(
                    builder,
                    entry,
                    result,
                    AllocationKind::Object,
                )?;
                self.eager_comprehension_expression(builder, node, entry, next, scope, stack)
            }
            "generator_expression" => {
                self.add_structurally_rejected_container_allocation(
                    builder,
                    entry,
                    result,
                    AllocationKind::Object,
                )?;
                self.generator_expression(builder, node, entry, next, scope, stack)
            }
            "assignment" | "named_expression" => {
                self.assignment_expression(builder, node, entry, next, scope, stack)
            }
            "augmented_assignment" => {
                self.augmented_assignment_expression(builder, node, entry, next, scope, stack)
            }
            "set" | "dictionary" => {
                self.object_literal_expression(builder, node, entry, next, scope, stack)
            }
            "list" | "tuple" | "expression_list" => {
                self.sequence_literal_expression(builder, node, entry, next, scope, stack)
            }
            // Negating an `int` or `float` literal runs the builtin `__neg__`,
            // which user code cannot replace and which cannot raise. The
            // result already carries the negated constant, like a literal leaf.
            "unary_operator"
                if python_numeric_literal_kind(self.prepared.source(), node).is_some() =>
            {
                self.session.add_target_edge(builder, entry, next)
            }
            "binary_operator" | "unary_operator" | "not_operator" => {
                let proven_builtin = self.proven_guard_arithmetic.contains(&node.id());
                if !proven_builtin
                    && !self.dictionary_key_additions.contains(&node.id())
                    && may_invoke_user_code(node)
                {
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "operator, conversion, formatting, or unpacking calls require type refinement",
                    )?;
                }
                let children = runtime_expression_children(node);
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                if !proven_builtin && operation_can_throw_implicitly(node) {
                    self.implicit_abort_route(builder, node, terminal, scope, stack)?;
                }
                let operands = children
                    .iter()
                    .map(|child| {
                        self.expression_value(builder, *child, self.expression_value_kind(*child))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if let Some((name, offset)) = python_integer_offset(self.prepared.source(), node) {
                    let source =
                        self.expression_value(builder, name, self.expression_value_kind(name))?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::IntegerOffset { offset },
                            source,
                            target: result,
                        },
                    )?;
                } else {
                    self.session
                        .append_language_defined_value_flows(builder, terminal, operands, result)?;
                }
                self.session.add_target_edge(builder, terminal, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "interpolation" | "format_expression" | "concatenated_string" | "string" => {
                let is_interpolation = matches!(node.kind(), "interpolation" | "format_expression");
                let mut concat_eligible = false;
                if node.kind() == "concatenated_string" {
                    for child in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node)
                    {
                        if self.session.cancellation().is_cancelled() {
                            return Err(PythonLoweringError::Cancelled(Box::default()));
                        }
                        if child.kind() == "string" {
                            for part in
                                brokk_bifrost_core::analyzer::tree_walk::named_children_iter(child)
                            {
                                if self.session.cancellation().is_cancelled() {
                                    return Err(PythonLoweringError::Cancelled(Box::default()));
                                }
                                concat_eligible |= part.kind() == "interpolation";
                            }
                        }
                    }
                }
                let mut raw_format_present = false;
                for spec in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node) {
                    if self.session.cancellation().is_cancelled() {
                        return Err(PythonLoweringError::Cancelled(Box::default()));
                    }
                    if spec.kind() == "format_specifier" {
                        for part in
                            brokk_bifrost_core::analyzer::tree_walk::named_children_iter(spec)
                        {
                            if self.session.cancellation().is_cancelled() {
                                return Err(PythonLoweringError::Cancelled(Box::default()));
                            }
                            raw_format_present |= part.kind() == "format_expression";
                        }
                    }
                }
                let mut has_expression = false;
                if node.kind() == "string" {
                    for child in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node)
                    {
                        if self.session.cancellation().is_cancelled() {
                            return Err(PythonLoweringError::Cancelled(Box::default()));
                        }
                        has_expression |= child.kind() == "interpolation";
                    }
                }
                let enrolled = is_interpolation || concat_eligible || has_expression;
                let raw_requires_conversion =
                    node.child_by_field_name("type_conversion").is_some() && raw_format_present;
                let format_expressions =
                    if matches!(node.kind(), "interpolation" | "format_expression") {
                        interpolation_format_expressions(node)
                    } else {
                        Vec::new()
                    };
                #[cfg(test)]
                let format_expressions =
                    if OPERAND_OBLIGATION_TEST_FAULT.with(|fault| fault.get() & 16 != 0) {
                        Vec::new()
                    } else {
                        format_expressions
                    };
                let conversion = node
                    .child_by_field_name("type_conversion")
                    .filter(|_| !format_expressions.is_empty());
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                if may_invoke_user_code(node) {
                    self.session.record_gap(
                        builder,
                        if conversion.is_some() { terminal } else { entry },
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "operator, conversion, formatting, or unpacking calls require type refinement",
                    )?;
                }
                // A formatted string depends on its expression and each format
                // operand. Formatting and conversion calls remain unrefined.
                let children = runtime_expression_children(node);
                #[cfg(test)]
                let children = children
                    .into_iter()
                    .filter(|child| {
                        !OPERAND_OBLIGATION_TEST_FAULT.with(|fault| {
                            fault.get() & 2 != 0
                                && node.kind() == "string"
                                && child.kind() == "interpolation"
                                || fault.get() & 16 != 0 && child.kind() == "format_expression"
                        })
                    })
                    .collect::<Vec<_>>();
                if operation_can_throw_implicitly(node) {
                    self.implicit_abort_route(builder, node, terminal, scope, stack)?;
                }
                let operands = children
                    .iter()
                    .map(|child| {
                        self.expression_value(builder, *child, self.expression_value_kind(*child))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                #[cfg(test)]
                let operands = if node.kind() == "interpolation"
                    && OPERAND_OBLIGATION_TEST_FAULT.with(|fault| fault.get() & 8 != 0)
                {
                    Vec::new()
                } else {
                    operands
                };
                self.session
                    .append_language_defined_value_flows(builder, terminal, operands, result)?;
                #[cfg(test)]
                let disconnect = OPERAND_OBLIGATION_TEST_FAULT.with(|fault| fault.get() & 128 != 0)
                    && node.kind() == "interpolation";
                #[cfg(not(test))]
                let disconnect = false;
                if !disconnect {
                    self.session.add_target_edge(builder, terminal, next)?;
                }
                if let Some(conversion) = conversion {
                    // CPython 3.13+ executes explicit conversion (!r/!s/!a)
                    // before nested format-specifier operands, while CPython
                    // 3.12 and earlier evaluate the format specifier first.
                    // Without a tracked target Python version, keep the early
                    // conversion abort as an unproven candidate edge and keep
                    // the terminal post-spec formatting abort proven.
                    let conversion_point =
                        self.session
                            .add_node_point(builder, conversion, Vec::new())?;
                    if enrolled {
                        self.enroll_string_obligations(
                            builder,
                            node,
                            entry,
                            terminal,
                            result,
                            next.point,
                            concat_eligible,
                            Some(conversion_point),
                            raw_requires_conversion,
                        )?;
                    }
                    self.session.record_gap(
                        builder,
                        conversion_point,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "explicit formatting conversion may invoke user code",
                    )?;
                    #[cfg(test)]
                    let abort_fault =
                        OPERAND_OBLIGATION_TEST_FAULT.with(|fault| fault.get() & (32 | 64));
                    #[cfg(not(test))]
                    let abort_fault = 0;
                    if abort_fault == 64 {
                        self.implicit_abort_route(
                            builder,
                            conversion,
                            conversion_point,
                            scope,
                            stack,
                        )?;
                    } else if abort_fault == 0 {
                        self.unproven_implicit_abort_route(
                        builder,
                        conversion,
                        conversion_point,
                        scope,
                        "f-string conversion runs before format-specifier operands on Python 3.13+ and after them on Python 3.12 and earlier",
                        stack,
                    )?;
                    }
                    self.schedule_expressions(
                        builder,
                        conversion_point,
                        &format_expressions,
                        EdgeTarget::normal(terminal),
                        scope,
                        stack,
                    )?;
                    self.schedule_expressions(
                        builder,
                        entry,
                        &children_by_field_name(node, "expression"),
                        EdgeTarget::normal(conversion_point),
                        scope,
                        stack,
                    )
                } else {
                    if enrolled {
                        self.enroll_string_obligations(
                            builder,
                            node,
                            entry,
                            terminal,
                            result,
                            next.point,
                            concat_eligible,
                            None,
                            raw_requires_conversion,
                        )?;
                    }
                    self.schedule_expressions(
                        builder,
                        entry,
                        &children,
                        EdgeTarget::normal(terminal),
                        scope,
                        stack,
                    )
                }
            }
            "pair"
            | "slice"
            | "argument_list"
            | "keyword_argument"
            | "list_splat"
            | "dictionary_splat"
            | "parenthesized_list_splat" => {
                if may_invoke_user_code(node) {
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "operator, conversion, formatting, or unpacking calls require type refinement",
                    )?;
                }
                let children = runtime_expression_children(node);
                // The abort leaves the point that performs the conversion, so
                // the operands this node unpacks or formats are already
                // evaluated on the abort path.
                let next = if operation_can_throw_implicitly(node) {
                    let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                    self.implicit_abort_route(builder, node, terminal, scope, stack)?;
                    self.session.add_target_edge(builder, terminal, next)?;
                    EdgeTarget::normal(terminal)
                } else {
                    next
                };
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            kind if is_runtime_leaf(kind) => self.session.add_target_edge(builder, entry, next),
            _ => self.unhandled_control_syntax(builder, node, entry, next),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let (bindings, source_node) = if node.kind() == "named_expression" {
            (
                node.child_by_field_name("name").into_iter().collect(),
                node.child_by_field_name("value"),
            )
        } else {
            let (bindings, source) = python_assignment_chain(node);
            (bindings, source)
        };
        let suppresses_implicit_exception = bindings.len() == 1
            && source_node.is_some_and(|source| {
                let binding = bindings[0];
                match binding.kind() {
                    "attribute" => binding
                        .child_by_field_name("object")
                        .zip(binding.child_by_field_name("attribute"))
                        .is_some_and(|(object, attribute)| {
                            self.proven_instance_attribute(node, object, attribute)
                        }),
                    "subscript" => binding
                        .child_by_field_name("value")
                        .zip(binding.child_by_field_name("subscript"))
                        .is_some_and(|(value, index)| self.proven_list_index(node, value, index)),
                    // Binding a simple name cannot raise. The boundary abort
                    // stands in only for RHS failures the RHS lowering does
                    // not publish, such as NameError on a bare name read.
                    "identifier" => {
                        self.proven_local_instance_initialization(binding, source)
                            || rhs_failure_is_lowered_or_impossible(self.prepared.source(), source)
                    }
                    _ => false,
                }
            });
        // An assignment identity is meaningful only at its single binding write.
        // Chained and destructuring assignments have multiple write points.
        let single_binding = node.kind() == "assignment"
            && bindings.len() == 1
            && bindings[0].kind() == "identifier";
        let boundary = self.session.add_node_point(builder, node, Vec::new())?;
        let completion = if let Some(source_node) = source_node
            && !bindings.is_empty()
            && bindings
                .iter()
                .all(|binding| is_assignment_target(*binding))
        {
            let mut completion = Some(boundary);
            for binding in bindings {
                let Some(previous) = completion else {
                    break;
                };
                completion = self.append_target_source_assignments(
                    builder,
                    previous,
                    node,
                    binding,
                    Some(source_node),
                    PYTHON_UNKNOWN_UNPACK_ELEMENT,
                    scope,
                    stack,
                )?;
            }
            if single_binding
                && let Some(point) = completion
                && builder
                    .assignment_points_since(point)
                    .any(|(_, write)| write == point)
            {
                record_source_point(
                    &mut self.session,
                    builder,
                    node,
                    point,
                    self.structural_node_index,
                )?;
            }
            if node.kind() == "named_expression"
                && let Some(completion) = completion
            {
                let source = self.expression_value(
                    builder,
                    source_node,
                    self.expression_value_kind(source_node),
                )?;
                let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
                self.append_effect(
                    builder,
                    completion,
                    SemanticEffect::Assignment {
                        target: result,
                        value: source,
                    },
                )?;
            }
            completion
        } else {
            self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "Python assignment is missing a structured writable target or value",
            )?;
            Some(boundary)
        };
        if operation_can_throw_implicitly(node) && !suppresses_implicit_exception {
            self.implicit_abort_route(builder, node, boundary, scope, stack)?;
        }
        if let Some(completion) = completion {
            self.session.add_target_edge(builder, completion, next)?;
        }
        // The entire RHS executes before unpacking or target evaluation.
        // Its own lowering publishes any call, allocation, or exceptional edge.
        let sources = source_node.into_iter().collect::<Vec<_>>();
        self.schedule_expressions(
            builder,
            entry,
            &sources,
            EdgeTarget::normal(boundary),
            scope,
            stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn augmented_assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let target = required_field(node, "left")?;
        let rhs = required_field(node, "right")?;
        if !matches!(
            target.kind(),
            "identifier" | "keyword_identifier" | "attribute" | "subscript"
        ) {
            return self.unhandled_control_syntax(builder, node, entry, next);
        }

        let operation = self.session.add_node_point(builder, node, Vec::new())?;
        self.implicit_abort_route(builder, node, operation, scope, stack)?;
        self.session.record_gap(
            builder,
            operation,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            "augmented-assignment operator dispatch requires type refinement",
        )?;
        // `x += y` stores a value that derives from the current target and the
        // operand, whatever the refined operator semantics turn out to be:
        // `__iadd__` mutates the target with the operand, `__add__` produces a
        // new value from both. The result stays language-defined unknown, but
        // both operands flow into it the way they do for `x = x + y`.
        let target_value =
            self.expression_value(builder, target, self.expression_value_kind(target))?;
        let rhs_value = self.expression_value(builder, rhs, self.expression_value_kind(rhs))?;
        let result =
            self.unknown_target_value(builder, node, PYTHON_UNKNOWN_AUGMENTED_ASSIGNMENT)?;
        self.session.append_language_defined_value_flows(
            builder,
            operation,
            [target_value, rhs_value],
            result,
        )?;
        let store = self.session.add_node_point(builder, target, Vec::new())?;
        if self.proven_tuple_mutation(target) {
            self.tuple_mutation_failure(builder, store, scope, stack)?;
        } else {
            self.append_target_assignment(builder, store, node, target, result)?;
            self.session.add_target_edge(builder, store, next)?;
        }
        self.session
            .add_target_edge(builder, operation, EdgeTarget::normal(store))?;
        self.schedule_expressions(
            builder,
            entry,
            &[target, rhs],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )
    }

    fn proven_local_instance_initialization(
        &self,
        binding: Node<'tree>,
        source: Node<'tree>,
    ) -> bool {
        let Some(name) = (binding.kind() == "identifier")
            .then(|| node_text(self.prepared.source(), binding))
            .flatten()
        else {
            return false;
        };
        let Some(expected_class) = self.known_instance_bindings.get(name) else {
            return false;
        };
        constructed_local_class(
            source,
            self.prepared.source(),
            self.class_names,
            self.proven_instance_fields,
        )
        .is_some_and(|class_name| class_name.as_ref() == expected_class.as_ref())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_target_source_assignments(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
        target: Node<'tree>,
        source: Option<Node<'tree>>,
        unknown_kind: &str,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<Option<ProgramPointId>, PythonLoweringError> {
        let steps = assignment_target_steps(builder, self.session.cancellation(), target, source)?;
        if steps.is_empty()
            || !steps
                .iter()
                .any(|step| matches!(step, DecompositionStep::Leaf { .. }))
        {
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "Python assignment target has no structured writable leaves",
            )?;
            return Ok(Some(point));
        }
        let mut previous = point;
        let mut produced_sources = HashMap::default();
        for step in steps {
            match step {
                DecompositionStep::Boundary(UnpackBoundary {
                    target,
                    source,
                    outputs,
                    may_fail,
                }) => {
                    let unpack_point = self.session.add_node_point(builder, target, Vec::new())?;
                    self.session.add_target_edge(
                        builder,
                        previous,
                        EdgeTarget::normal(unpack_point),
                    )?;
                    if may_fail {
                        self.implicit_abort_route(builder, target, unpack_point, scope, stack)?;
                    }
                    if !outputs.is_empty() {
                        let base = match source {
                            AssignmentSource::Expression(source) => self.expression_value(
                                builder,
                                source,
                                self.expression_value_kind(source),
                            )?,
                            AssignmentSource::Produced(source) => *produced_sources
                                .get(&source)
                                .expect("an unpack element is produced before nested unpacking"),
                            AssignmentSource::Unknown => {
                                unreachable!("an unknown unpack source has no modeled outputs")
                            }
                        };
                        for output in outputs {
                            let index = self.value(
                                builder,
                                unpack_point,
                                SemanticValueKind::UnsignedInteger(output.ordinal as u128),
                            )?;
                            let result =
                                self.value(builder, unpack_point, SemanticValueKind::Temporary)?;
                            let location = self.session.add_memory_location(
                                builder,
                                unpack_point,
                                MemoryLocationKind::Index {
                                    base,
                                    index: Some(index),
                                    constant_index: Some(output.ordinal as u128),
                                    identity:
                                        brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                                },
                            )?;
                            self.append_effect(
                                builder,
                                unpack_point,
                                SemanticEffect::MemoryLoad {
                                    kind: MemoryAccessKind::Index,
                                    location,
                                    result,
                                },
                            )?;
                            produced_sources.insert(output.id, result);
                        }
                    }
                    previous = unpack_point;
                }
                DecompositionStep::Leaf { target, source } => {
                    let target_point = self.session.add_node_point(builder, target, Vec::new())?;
                    if self.proven_tuple_mutation(target) {
                        let runtime = assignment_target_runtime_nodes(target);
                        self.schedule_expressions(
                            builder,
                            previous,
                            &runtime,
                            EdgeTarget::normal(target_point),
                            scope,
                            stack,
                        )?;
                        self.tuple_mutation_failure(builder, target_point, scope, stack)?;
                        return Ok(None);
                    }
                    let value = match source {
                        AssignmentSource::Expression(source) => self.expression_value(
                            builder,
                            source,
                            self.expression_value_kind(source),
                        )?,
                        AssignmentSource::Produced(source) => *produced_sources
                            .get(&source)
                            .expect("an unpack leaf is produced before it is assigned"),
                        AssignmentSource::Unknown => {
                            self.unknown_target_value(builder, target, unknown_kind)?
                        }
                    };
                    self.append_target_assignment(builder, target_point, access, target, value)?;
                    match target.kind() {
                        "attribute"
                            if !self.proven_instance_attribute(
                                access,
                                required_field(target, "object")?,
                                required_field(target, "attribute")?,
                            ) =>
                        {
                            self.implicit_abort_route(builder, target, target_point, scope, stack)?;
                        }
                        "subscript"
                            if !self.proven_list_index(
                                access,
                                required_field(target, "value")?,
                                required_field(target, "subscript")?,
                            ) && !self.dict_items.writes.contains(&access.id()) =>
                        {
                            self.implicit_abort_route(builder, target, target_point, scope, stack)?;
                        }
                        _ => {}
                    }
                    let runtime = assignment_target_runtime_nodes(target);
                    self.schedule_expressions(
                        builder,
                        previous,
                        &runtime,
                        EdgeTarget::normal(target_point),
                        scope,
                        stack,
                    )?;
                    previous = target_point;
                }
            }
        }
        Ok(Some(previous))
    }

    fn unknown_target_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        target: Node<'tree>,
        kind: &str,
    ) -> Result<ValueId, PythonLoweringError> {
        let metadata = self.value_mapping(builder, target)?;
        self.session.add_value_with_metadata(
            builder,
            metadata,
            SemanticValueKind::LanguageDefined(kind.into()),
        )
    }

    fn append_target_assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
        target: Node<'tree>,
        value: ValueId,
    ) -> Result<(), PythonLoweringError> {
        match target.kind() {
            "identifier" | "keyword_identifier" => {
                if let Some(location) = self.module_variable_location(builder, point, target)? {
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::MemoryStore {
                            kind: MemoryAccessKind::Static,
                            location,
                            value,
                        },
                    )?;
                    return Ok(());
                }
                let name = node_text(self.prepared.source(), target).ok_or_else(|| {
                    PythonLoweringError::Invalid(
                        "Python assignment has an invalid identifier range".into(),
                    )
                })?;
                let Some((target_value, kind)) =
                    self.scoped_binding_value(builder, target, name)?
                else {
                    let semantic = self.procedure_node_name(target);
                    if self.redirected_names.contains(semantic.as_ref())
                        && self.private_slot_name(semantic.as_ref())
                    {
                        self.session.record_gap(
                            builder,
                            point,
                            SemanticGapSubject::Point,
                            SemanticCapability::Captures,
                            SemanticGapKind::Unsupported,
                            "lexical captures by nested Python callables are not yet modeled",
                        )?;
                    }
                    return Ok(());
                };
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::Assignment {
                        target: target_value,
                        value,
                    },
                )?;
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::ValueFlow {
                        kind,
                        source: value,
                        target: target_value,
                    },
                )?;
            }
            "attribute" => {
                let object = required_field(target, "object")?;
                let attribute = required_field(target, "attribute")?;
                if self.imported_module_namespace(builder, object)? {
                    self.session.record_gap(
                        builder,
                        point,
                        SemanticGapSubject::Point,
                        SemanticCapability::StaticMemory,
                        SemanticGapKind::Unsupported,
                        "cross-module attribute stores lack a shared module slot",
                    )?;
                }
                let Some(member) = self.memory_member_locator(attribute)? else {
                    self.session.record_gap(
                        builder,
                        point,
                        SemanticGapSubject::Point,
                        SemanticCapability::Assignments,
                        SemanticGapKind::Unsupported,
                        "Python attribute assignment requires a structured identifier member",
                    )?;
                    return Ok(());
                };
                let base =
                    self.expression_value(builder, object, self.expression_value_kind(object))?;
                let location = self.session.add_memory_location(
                    builder,
                    point,
                    MemoryLocationKind::Field { base, member },
                )?;
                if !self.proven_instance_attribute(access, object, attribute) {
                    self.session.record_gap(
                        builder,
                        point,
                        SemanticGapSubject::MemoryLocation(location),
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "descriptor or special-method invocation requires type refinement",
                    )?;
                }
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Field,
                        location,
                        value,
                    },
                )?;
            }
            "subscript" => {
                let value_node = required_field(target, "value")?;
                let subscript = required_field(target, "subscript")?;
                let base = self.expression_value(
                    builder,
                    value_node,
                    self.expression_value_kind(value_node),
                )?;
                let (location_kind, dynamic_key) =
                    self.subscript_location_kind(builder, base, subscript)?;
                let keyed_property = matches!(location_kind, MemoryLocationKind::Property { .. });
                let dynamic_index = matches!(
                    location_kind,
                    MemoryLocationKind::Index {
                        constant_index: None,
                        ..
                    }
                );
                let proven_dict_store = self.dict_items.writes.contains(&access.id());
                let location = self
                    .session
                    .add_memory_location(builder, point, location_kind)?;
                self.record_dynamic_subscript_key_use(builder, point, dynamic_key, "__setitem__")?;
                if !self.proven_list_index(access, value_node, subscript)
                    && !proven_dict_store
                    && !self.fresh_dictionary_keys.contains_key(&target.id())
                {
                    self.session.record_gap(
                        builder,
                        point,
                        SemanticGapSubject::MemoryLocation(location),
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "subscription special-method invocation requires type refinement",
                    )?;
                }
                if !keyed_property && dynamic_index && !proven_dict_store {
                    self.add_dynamic_index_gap(builder, point, location)?;
                }
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::MemoryStore {
                        kind: if keyed_property {
                            MemoryAccessKind::Property
                        } else {
                            MemoryAccessKind::Index
                        },
                        location,
                        value,
                    },
                )?;
                if let Some(proof) = self.local_list_writes.get(&access.id())
                    && let Some(index) = proof.unconditional_index
                    && let Some(&allocation) = self.local_list_allocations.get(&proof.literal)
                {
                    self.session
                        .certify_indexed_write(builder, location, allocation, index)?;
                }
            }
            _ => {
                self.session.record_gap(
                    builder,
                    point,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unsupported,
                    "Python assignment target is not a structured writable target",
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn comparison_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let merge = self.session.add_node_point(builder, node, Vec::new())?;
        self.session.add_target_edge(builder, merge, next)?;
        self.comparison_control(
            builder,
            node,
            entry,
            EdgeTarget::conditional_true(merge),
            EdgeTarget::conditional_false(merge),
            scope,
            stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn comparison_control(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let operands = named_children(node);
        let operators = children_by_field_name(node, "operators");
        if operators.is_empty() || operands.len() != operators.len().saturating_add(1) {
            return Err(PythonLoweringError::Invalid(format!(
                "comparison_operator at bytes {}..{} has {} operand(s) and {} operator(s)",
                node.start_byte(),
                node.end_byte(),
                operands.len(),
                operators.len()
            )));
        }

        let operand_entries = operands
            .iter()
            .map(|operand| self.session.add_node_point(builder, *operand, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let decisions = operators
            .iter()
            .map(|operator| self.session.add_node_point(builder, *operator, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;

        for (index, (operator, decision)) in operators.iter().zip(&decisions).enumerate() {
            let constant = if operators.len() == 1 && self.comparison_is_if_or_ternary_guard(node) {
                self.proven_constant_comparison(
                    node,
                    *operator,
                    operands[index],
                    operands[index + 1],
                )
            } else {
                None
            };
            if constant.is_some() {
                python_record_proven_guard_arithmetic(
                    operands[index],
                    &mut self.proven_guard_arithmetic,
                );
                python_record_proven_guard_arithmetic(
                    operands[index + 1],
                    &mut self.proven_guard_arithmetic,
                );
            }
            if constant.is_none() && comparison_may_invoke_user_code(operator.kind()) {
                self.session.record_gap(
                    builder,
                    *decision,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unknown,
                    "comparison special-method or containment dispatch requires runtime refinement",
                )?;
                self.implicit_abort_route(builder, *operator, *decision, scope, stack)?;
            }

            let true_target = operand_entries
                .get(index + 2)
                .copied()
                .map(EdgeTarget::conditional_true)
                .unwrap_or(when_true);
            if constant != Some(false) {
                self.session
                    .add_target_edge(builder, *decision, true_target)?;
            }
            if constant != Some(true) {
                self.session
                    .add_target_edge(builder, *decision, when_false)?;
            }
            let (predicate, subject) = if let Some(value) = constant {
                (GuardPredicate::ConstantBoolean { value }, None)
            } else {
                match (
                    operator.kind(),
                    operands[index].kind(),
                    operands[index + 1].kind(),
                ) {
                    ("is" | "is not", "none", right) if right != "none" => {
                        let subject = match self.walrus_binding_value(operands[index + 1]) {
                            Some(binding) => binding,
                            None => self.expression_value(
                                builder,
                                operands[index + 1],
                                self.expression_value_kind(operands[index + 1]),
                            )?,
                        };
                        (
                            GuardPredicate::NullComparison {
                                null_on_true: operator.kind() == "is",
                            },
                            Some(subject),
                        )
                    }
                    ("is" | "is not", left, "none") if left != "none" => {
                        let subject = match self.walrus_binding_value(operands[index]) {
                            Some(binding) => binding,
                            None => self.expression_value(
                                builder,
                                operands[index],
                                self.expression_value_kind(operands[index]),
                            )?,
                        };
                        (
                            GuardPredicate::NullComparison {
                                null_on_true: operator.kind() == "is",
                            },
                            Some(subject),
                        )
                    }
                    _ => {
                        if let Some(guard) = self.numeric_comparison_guard(
                            builder,
                            *operator,
                            operands[index],
                            operands[index + 1],
                        )? {
                            guard
                        } else if let Some((value_node, classes_node, exact_on_true)) =
                            self.exact_class_comparison(node)
                        {
                            let value_node = python_argument_value_node(value_node);
                            let value = self.expression_value(
                                builder,
                                value_node,
                                self.expression_value_kind(value_node),
                            )?;
                            let classes = self.expression_value(
                                builder,
                                classes_node,
                                self.expression_value_kind(classes_node),
                            )?;
                            let subject = self.expression_value(
                                builder,
                                node,
                                self.expression_value_kind(node),
                            )?;
                            (
                                GuardPredicate::ExactClass {
                                    value,
                                    classes,
                                    exact_on_true,
                                },
                                Some(subject),
                            )
                        } else {
                            let subject = self.expression_value(
                                builder,
                                node,
                                self.expression_value_kind(node),
                            )?;
                            (
                                GuardPredicate::Opaque {
                                    digest: GuardConditionDigest::from_syntax_kind(node.kind()),
                                },
                                Some(subject),
                            )
                        }
                    }
                }
            };
            self.session.add_guard_fact(
                builder,
                *decision,
                predicate,
                subject,
                (constant != Some(false)).then_some(GuardArm {
                    target_point: true_target.point,
                    kind: true_target.kind,
                }),
                (constant != Some(true)).then_some(GuardArm {
                    target_point: when_false.point,
                    kind: when_false.kind,
                }),
            )?;
            // A comparison that may dispatch to an operand's dunder passes
            // both operands to that code, so the comparison result derives
            // from them the way it does for `a + b`. Recording the flow keeps
            // the operands visible as uses; the dispatch itself stays behind
            // the refinement gap above.
            if comparison_may_invoke_user_code(operator.kind()) {
                // Target the comparison's own result, not the guard subject:
                // a numeric guard's subject is one operand, so targeting it
                // would add `0 -> x` and `x -> x` and leave the comparison
                // result without an operand dependence.
                let result =
                    self.expression_value(builder, node, self.expression_value_kind(node))?;
                for operand in [operands[index], operands[index + 1]] {
                    let value = self.expression_value(
                        builder,
                        operand,
                        self.expression_value_kind(operand),
                    )?;
                    self.append_effect(
                        builder,
                        *decision,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source: value,
                            target: result,
                        },
                    )?;
                }
            }
        }

        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(operand_entries[0]))?;
        for index in (0..operands.len()).rev() {
            let target = if index == 0 {
                operand_entries[1]
            } else {
                decisions[index - 1]
            };
            stack.push(Work::Expression {
                node: operands[index],
                entry: operand_entries[index],
                next: EdgeTarget::normal(target),
                scope,
            });
        }
        Ok(())
    }

    /// Share ancestor results across comparisons in the same Boolean tree.
    /// Each wrapper is classified once, including wrappers in excluded loops.
    fn comparison_is_if_or_ternary_guard(&mut self, mut node: Node<'tree>) -> bool {
        let mut path = Vec::new();
        let answer = loop {
            if let Some(answer) = self.constant_guard_eligibility.get(&node.id()) {
                break *answer;
            }
            path.push(node.id());
            let Some(parent) = node.parent() else {
                break false;
            };
            match parent.kind() {
                "parenthesized_expression" | "not_operator" | "boolean_operator" => node = parent,
                "if_statement" | "elif_clause" => break field_matches(parent, "condition", node),
                "conditional_expression" => {
                    break brokk_bifrost_python::syntax::python_conditional_expression_operands(
                        parent,
                    )
                    .is_some_and(|[_, condition, _]| condition.id() == node.id());
                }
                _ => break false,
            }
        };
        for id in path {
            self.constant_guard_eligibility.insert(id, answer);
        }
        answer
    }

    /// Optional precision shares one deterministic work limit across the
    /// procedure. Exhaustion leaves subsequent local comparisons unknown.
    fn charge_constant_local_proof(&self) -> bool {
        let remaining = self.constant_local_proof_work.get();
        if remaining == 0 {
            return false;
        }
        self.constant_local_proof_work.set(remaining - 1);
        true
    }

    /// Literal-only operands are independent of enclosing evaluation. For
    /// local reads, follow only straight-line statements and pure if entries.
    fn proven_constant_comparison(
        &self,
        comparison: Node<'tree>,
        operator: Node<'tree>,
        left: Node<'tree>,
        right: Node<'tree>,
    ) -> Option<bool> {
        let source = self.prepared.source();
        if !*self.constant_source_encoding_safe.get_or_init(|| {
            python_default_source_encoding(self.prepared.tree().root_node(), source)
        }) {
            return None;
        }
        let empty = HashMap::default();
        if let (Some(left), Some(right)) = (
            python_proven_constant(left, source, &empty, 0),
            python_proven_constant(right, source, &empty, 0),
        ) {
            return python_compare_constants(left, right, operator.kind());
        }
        if !self.charge_constant_local_proof() || self.callable.kind() != "function_definition" {
            return None;
        }
        let syntax = *self
            .constant_local_syntax
            .get_or_init(|| python_constant_local_syntax(self.callable, source));
        if !syntax.names_safe {
            return None;
        }
        let body = self.callable.child_by_field_name("body")?;
        let mut current = comparison;
        let mut remaining_ancestors = 128usize;
        loop {
            let parent = python_constant_proof_parent(current, &mut remaining_ancestors)?;
            match parent.kind() {
                "parenthesized_expression" | "not_operator" => current = parent,
                "if_statement" if field_matches(parent, "condition", current) => {
                    current = parent;
                    break;
                }
                "conditional_expression" => {
                    let [_, condition, _] =
                        brokk_bifrost_python::syntax::python_conditional_expression_operands(
                            parent,
                        )?;
                    if condition.id() != current.id() {
                        return None;
                    }
                    let mut expression = parent;
                    while expression
                        .parent()
                        .is_some_and(|p| p.kind() == "parenthesized_expression")
                    {
                        expression =
                            python_constant_proof_parent(expression, &mut remaining_ancestors)?;
                    }
                    let container =
                        python_constant_proof_parent(expression, &mut remaining_ancestors)?;
                    current = match container.kind() {
                        "assignment" if field_matches(container, "right", expression) => {
                            let statement =
                                python_constant_proof_parent(container, &mut remaining_ancestors)?;
                            if statement.kind() != "expression_statement" {
                                return None;
                            }
                            statement
                        }
                        "return_statement" => container,
                        _ => return None,
                    };
                    break;
                }
                _ => return None,
            }
        }
        let mut path = Vec::new();
        loop {
            let block = python_constant_proof_parent(current, &mut remaining_ancestors)?;
            if block.kind() != "block" {
                return None;
            }
            path.push((block, current));
            if block.id() == body.id() {
                break;
            }
            let branch = python_constant_proof_parent(block, &mut remaining_ancestors)?;
            if branch.kind() != "if_statement"
                || !field_matches(branch, "consequence", block)
                || literal_truth_condition(branch.child_by_field_name("condition")?).is_none()
            {
                return None;
            }
            current = branch;
        }
        let mut values: HashMap<Box<str>, PythonProvenConstant> = HashMap::default();
        // Parameters are queried in place: cloning their map per proof would
        // make even an empty prefix expensive for a wide callable.
        let mut possibly_bound: HashSet<&str> = HashSet::default();
        let mut unknown_writes = false;
        let mut count = 0usize;
        for (block, current) in path.into_iter().rev() {
            let mut cursor = block.walk();
            for statement in block.named_children(&mut cursor) {
                // Charge all visits, including comments and the final node.
                if !self.charge_constant_local_proof() {
                    return None;
                }
                if statement.id() == current.id() {
                    break;
                }
                if statement.kind() == "comment" {
                    continue;
                }
                count += 1;
                if count > 512 {
                    return None;
                }
                let assignment = if statement.kind() == "expression_statement" {
                    let mut cursor = statement.walk();
                    let mut children = statement.named_children(&mut cursor);
                    let first = children.next();
                    if children.next().is_none() {
                        first.filter(|child| child.kind() == "assignment")
                    } else {
                        None
                    }
                } else {
                    None
                };
                let Some(assignment) = assignment else {
                    values.clear();
                    unknown_writes = true;
                    continue;
                };
                let Some(target) = assignment.child_by_field_name("left") else {
                    values.clear();
                    unknown_writes = true;
                    continue;
                };
                let Some(rhs) = assignment.child_by_field_name("right") else {
                    values.clear();
                    unknown_writes = true;
                    continue;
                };
                if target.kind() != "identifier" {
                    values.clear();
                    unknown_writes = true;
                    continue;
                }
                let name = node_text(source, target)?;
                let mut value = python_proven_constant(rhs, source, &values, 0);
                // An unknown RHS may execute arbitrary code before writing.
                if value.is_none() {
                    values.clear();
                    unknown_writes = true;
                } else if !values.contains_key(name) {
                    // Without an earlier unknown write, the base proof only
                    // distrusts parameters and names already assigned on this
                    // path. After one, an old object may exist; a first binding
                    // that no loop or try can re-enter and no earlier match can
                    // capture has none to release.
                    let may_replace_bound_object = self.parameters.contains_key(name)
                        || possibly_bound.contains(name)
                        || (unknown_writes
                            && (!python_constant_assignment_reentry_safe(target, self.callable)
                                || syntax
                                    .first_match
                                    .is_some_and(|start| start < target.start_byte())
                                || {
                                    let Some(first) =
                                        self.constant_first_bindings.get_or_init(|| {
                                            python_first_local_bindings(self.bindings, source)
                                        })
                                    else {
                                        return None;
                                    };
                                    first
                                        .get(name)
                                        .is_some_and(|start| *start < target.start_byte())
                                }));
                    if may_replace_bound_object {
                        values.clear();
                        unknown_writes = true;
                        value = None;
                    }
                }
                possibly_bound.insert(name);
                if self.bindings.name_resolution_at_bounded(name, target, || {
                    self.charge_constant_local_proof()
                })? == PythonLexicalNameResolution::Local
                    && !self.mutable_captures.contains(name)
                {
                    if let Some(value) = value {
                        values.insert(name.into(), value);
                    } else {
                        values.remove(name);
                    }
                } else {
                    values.clear();
                    unknown_writes = true;
                }
            }
        }
        let left = python_proven_constant(left, source, &values, 0)?;
        let right = python_proven_constant(right, source, &values, 0)?;
        python_compare_constants(left, right, operator.kind())
    }

    /// The numeric guard one adjacent pair of a comparison chain states.
    ///
    /// Two shapes qualify. A plain name ordered against, or compared for
    /// equality with, a numeric literal (including a direct unary minus on
    /// one) orders or pins the name's value; a literal on the left reverses
    /// the relation. A plain name compared with itself by `==`, `!=`, `<=` or
    /// `>=` is decided only by NaN. The comparison still dispatches through
    /// the operand's special methods, so a consumer refines the subject only
    /// when it already knows the subject holds a builtin number; the guard
    /// states the relation, not the operand's type. `is` compares identity,
    /// not value, and a `j` literal is complex and has no numeric order, so
    /// neither qualifies.
    fn numeric_comparison_guard(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        operator: Node<'tree>,
        left: Node<'tree>,
        right: Node<'tree>,
    ) -> Result<Option<(GuardPredicate, Option<ValueId>)>, PythonLoweringError> {
        let source = self.prepared.source();
        let relation = match operator.kind() {
            "<" => Some(IntegerComparison::LessThan),
            "<=" => Some(IntegerComparison::LessThanOrEqual),
            ">" => Some(IntegerComparison::GreaterThan),
            ">=" => Some(IntegerComparison::GreaterThanOrEqual),
            "==" | "!=" => None,
            _ => return Ok(None),
        };
        if left.kind() == "identifier"
            && right.kind() == "identifier"
            && node_text(source, left).is_some()
            && node_text(source, left) == node_text(source, right)
        {
            let nan_on_true = match operator.kind() {
                "!=" => true,
                "==" | "<=" | ">=" => false,
                _ => return Ok(None),
            };
            let subject =
                self.expression_value(builder, left, expression_value_kind(source, left))?;
            return Ok(Some((
                GuardPredicate::NanComparison { nan_on_true },
                Some(subject),
            )));
        }
        let (subject, literal, kind, relation) = match (
            left.kind(),
            python_numeric_literal_kind(source, left),
            right.kind(),
            python_numeric_literal_kind(source, right),
        ) {
            ("identifier", None, _, Some(kind)) => (left, right, kind, relation),
            (_, Some(kind), "identifier", None) => {
                (right, left, kind, relation.map(IntegerComparison::reverse))
            }
            _ => return Ok(None),
        };
        let floating = matches!(kind, SemanticValueKind::FloatingPoint { .. });
        debug_assert_eq!(expression_value_kind(source, literal), kind);
        let constant = self.expression_value(builder, literal, kind)?;
        let subject =
            self.expression_value(builder, subject, expression_value_kind(source, subject))?;
        let predicate = match relation {
            Some(relation) if floating => {
                GuardPredicate::OrderedFloatComparison { relation, constant }
            }
            Some(relation) => GuardPredicate::OrderedIntegerComparison { relation, constant },
            None => GuardPredicate::ConstantEquality {
                negated: operator.kind() == "!=",
                constant,
            },
        };
        Ok(Some((predicate, Some(subject))))
    }

    #[allow(clippy::too_many_arguments)]
    fn append_call_argument_materialization(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        value: ValueId,
    ) -> Result<(), PythonLoweringError> {
        // Complete literal arguments with the same assignment effect as a local binding.
        if let Some(target) = self.call_argument_materializations.remove(&node.id()) {
            self.append_effect(builder, point, SemanticEffect::Assignment { target, value })?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    /// Names of locals that pass Python's syntactic completeness guard for a
    /// dict/list literal binding. The shared fresh-container proof still
    /// decides from the IR; this guard ensures a literal whose every
    /// reference is not an exact element access is disqualified even when the
    /// lowering records no use for one of those references.
    ///
    /// One walk collects the candidate bindings, one scan counts their
    /// binding tokens, and one walk over the callable rejects a candidate at
    /// its first non-whitelisted occurrence.
    fn collect_syntactically_fresh_locals(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        cancellation: &CancellationToken,
        frame_imports: &PythonFrameAccessImports,
    ) -> Result<PythonSyntacticFreshLocals, PythonLoweringError> {
        let mut fresh = PythonSyntacticFreshLocals::default();
        if self.callable.kind() != "function_definition" {
            return Ok(fresh);
        }
        if frame_imports.file_fails_closed {
            return Ok(fresh);
        }
        // Python compares identifiers after NFKC normalization and mangles
        // class-private names; raw spellings are not the local identity. The
        // existing constant-local proof already rejects those callables, so
        // reuse it: a callable that fails gets no syntactically fresh locals
        // and every literal in it is marked.
        let local_syntax = *self
            .constant_local_syntax
            .get_or_init(|| python_constant_local_syntax(self.callable, self.prepared.source()));
        if !local_syntax.names_safe {
            return Ok(fresh);
        }
        let Some(body) = self.callable.child_by_field_name("body") else {
            return Ok(fresh);
        };
        let source = self.prepared.source();
        let mut candidates: HashMap<Box<str>, FreshContainerCandidate<'tree>> = HashMap::default();
        let mut has_dictionary_assignment = false;
        let mut has_for_statement = false;
        let mut stack = vec![body];
        while let Some(node) = stack.pop() {
            charge_python_binding_step(builder, cancellation)?;
            if node != body && is_nested_scope_kind(node.kind()) {
                continue;
            }
            has_for_statement |= node.kind() == "for_statement";
            if node.kind() == "assignment"
                && let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                )
                && matches!(left.kind(), "identifier" | "keyword_identifier")
                && matches!(right.kind(), "dictionary" | "list")
                && let Some(name) = node_text(source, left)
            {
                has_dictionary_assignment |= right.kind() == "dictionary";
                candidates
                    .entry(Box::<str>::from(name))
                    .or_insert(FreshContainerCandidate {
                        binding: left,
                        kind: if right.kind() == "dictionary" {
                            FreshContainerKind::Dictionary
                        } else {
                            FreshContainerKind::List
                        },
                        builtin_dictionary: right.kind() == "dictionary"
                            && dictionary_keys::has_only_builtin_literal_keys(right, source),
                    });
            }
            stack.extend(named_children(node));
        }
        fresh.has_dict_items_candidate = has_dictionary_assignment && has_for_statement;
        if candidates.is_empty() {
            return Ok(fresh);
        }

        // Binding counts and identity, one inventory scan.
        let mut binding_counts: HashMap<Box<str>, (usize, bool)> = candidates
            .keys()
            .map(|name| (name.clone(), (0usize, true)))
            .collect();
        for node in self.bindings.binding_nodes() {
            charge_python_binding_step(builder, cancellation)?;
            let Some(name) = node_text(source, node) else {
                continue;
            };
            let Some((count, identity)) = binding_counts.get_mut(name) else {
                continue;
            };
            *count += 1;
            if node.id() != candidates[name].binding.id() {
                *identity = false;
            }
        }

        // One reference walk over the callable. Nested scopes, defaults,
        // decorators and annotations are included, so a reference there fails
        // closed.
        let mut rejected: HashSet<Box<str>> = HashSet::default();
        let mut dictionary_keys: HashMap<&str, Vec<(usize, dictionary_keys::ExactString)>> =
            HashMap::default();
        let prove_string_keys = candidates
            .values()
            .any(|candidate| candidate.builtin_dictionary)
            && local_syntax.first_match.is_none()
            && *self.constant_source_encoding_safe.get_or_init(|| {
                python_default_source_encoding(self.prepared.tree().root_node(), source)
            });
        let stable_strings = if prove_string_keys {
            self.local_dictionary_key_strings(body, builder, cancellation)?
        } else {
            dictionary_keys::StringBindings::default()
        };
        let mut remaining_key_proofs = 128usize;
        let mut stack = vec![(self.callable, false)];
        while let Some((node, nested)) = stack.pop() {
            charge_python_binding_step(builder, cancellation)?;
            if calls_read_the_calling_frame(node, source, frame_imports) {
                return Ok(fresh);
            }
            if node != self.callable
                && matches!(node.kind(), "identifier" | "keyword_identifier")
                && !identifier_is_name_role(node)
                && let Some(name) = node_text(source, node)
                && let Some(candidate) = candidates.get(name)
                && node.id() != candidate.binding.id()
            {
                let key = if nested {
                    None
                } else {
                    self.fresh_subscript_access(
                        node,
                        candidate.kind,
                        |key| {
                            if !prove_string_keys || !candidate.builtin_dictionary {
                                return None;
                            }
                            remaining_key_proofs = remaining_key_proofs.checked_sub(1)?;
                            dictionary_keys::exact_string(key, source, |reference| {
                                let name = node_text(source, reference)?;
                                if self.bindings.name_resolution_at(name, reference)
                                    != PythonLexicalNameResolution::Local
                                {
                                    return None;
                                }
                                stable_strings.read(name, reference.start_byte())
                            })
                        },
                        builder,
                        cancellation,
                    )?
                };
                match key {
                    Some(FreshSubscriptKey::String { access, key }) => {
                        dictionary_keys.entry(name).or_default().push((access, key));
                    }
                    Some(FreshSubscriptKey::Literal) => {}
                    None => {
                        rejected.insert(Box::<str>::from(name));
                    }
                }
            }
            let child_nested =
                nested || (node != self.callable && is_nested_scope_kind(node.kind()));
            stack.extend(
                named_children(node)
                    .into_iter()
                    .map(|child| (child, child_nested)),
            );
        }

        let mut redirected: HashSet<Box<str>> = HashSet::default();
        for name in self
            .bindings
            .global_names()
            .chain(self.bindings.nonlocal_names())
        {
            redirected.insert(Box::<str>::from(name));
        }
        let mut visited_key_bindings = HashSet::default();
        for (name, candidate) in candidates {
            let (count, identity) = binding_counts[&name];
            if count != 1
                || !identity
                || rejected.contains(name.as_ref())
                || self.parameters.contains_key(name.as_ref())
                || self.mutable_captures.contains(name.as_ref())
                || self.redirected_names.contains(name.as_ref())
                || redirected.contains(name.as_ref())
            {
                continue;
            }
            // A chained literal assignment binds another name to the same
            // allocation; the guard cannot speak for that other name here.
            if candidate.binding.parent().is_some_and(|assignment| {
                assignment.kind() == "assignment"
                    && assignment.parent().is_some_and(|outer| {
                        outer.kind() == "assignment" && field_matches(outer, "right", assignment)
                    })
            }) {
                continue;
            }
            for (access, key) in dictionary_keys.remove(name.as_ref()).unwrap_or_default() {
                stable_strings.record_additions(
                    &key,
                    &mut visited_key_bindings,
                    &mut self.dictionary_key_additions,
                );
                self.fresh_dictionary_keys.insert(access, key.value);
            }
            fresh.names.insert(name);
        }
        Ok(fresh)
    }

    fn fresh_subscript_access(
        &self,
        identifier: Node<'tree>,
        kind: FreshContainerKind,
        exact_string: impl FnOnce(Node<'tree>) -> Option<dictionary_keys::ExactString>,
        builder: &mut ProcedureCfgBuilder,
        cancellation: &CancellationToken,
    ) -> Result<Option<FreshSubscriptKey>, PythonLoweringError> {
        let source = self.prepared.source();
        let Some(subscript) = identifier.parent() else {
            return Ok(None);
        };
        if subscript.kind() != "subscript" || !field_matches(subscript, "value", identifier) {
            return Ok(None);
        }
        let Some(key_node) = subscript
            .child_by_field_name("subscript")
            .and_then(python_scalar_subscript_key)
        else {
            return Ok(None);
        };
        if !self.fresh_subscript_use_is_load_or_plain_store(subscript, builder, cancellation)? {
            return Ok(None);
        }
        if kind == FreshContainerKind::Dictionary
            && let Some(key) = exact_string(key_node)
        {
            return Ok(Some(FreshSubscriptKey::String {
                access: subscript.id(),
                key,
            }));
        }
        let exact = match kind {
            FreshContainerKind::Dictionary => {
                dictionary_keys::is_exact_dictionary_literal(key_node, source)
            }
            FreshContainerKind::List => dictionary_keys::is_exact_index_literal(key_node, source),
        };
        Ok(exact.then_some(FreshSubscriptKey::Literal))
    }

    /// A uniquely bound, uncaptured outer-block local cannot change on the
    /// way to a later use. The lexical inventory counts every authored write.
    /// The caller has already screened frame access and match captures.
    fn local_dictionary_key_strings(
        &self,
        body: Node<'tree>,
        builder: &mut ProcedureCfgBuilder,
        cancellation: &CancellationToken,
    ) -> Result<dictionary_keys::StringBindings, PythonLoweringError> {
        let source = self.prepared.source();
        let mut assignments = Vec::new();
        let mut counts = HashMap::default();
        let mut cursor = body.walk();
        for statement in body.named_children(&mut cursor).take(128) {
            charge_python_binding_step(builder, cancellation)?;
            let Some(assignment) =
                direct_list_statement(statement).filter(|node| node.kind() == "assignment")
            else {
                continue;
            };
            let (Some(target), Some(value)) = (
                assignment.child_by_field_name("left"),
                assignment.child_by_field_name("right"),
            ) else {
                continue;
            };
            if target.kind() == "identifier"
                && let Some(name) = node_text(source, target)
                && !self.parameters.contains_key(name)
                && !self.mutable_captures.contains(name)
                && self.bindings.name_resolution_at(name, target)
                    == PythonLexicalNameResolution::Local
            {
                assignments.push((name, assignment.end_byte(), value));
                counts.insert(name, 0usize);
            }
        }
        if counts.is_empty() {
            return Ok(dictionary_keys::StringBindings::default());
        }
        for binding in self.bindings.binding_nodes() {
            charge_python_binding_step(builder, cancellation)?;
            if let Some(name) = node_text(source, binding)
                && let Some(count) = counts.get_mut(name)
            {
                *count += 1;
            }
        }
        let mut values = dictionary_keys::StringBindings::default();
        for (name, end, value) in assignments {
            if counts[name] == 1
                && let Some(exact) = dictionary_keys::exact_string(value, source, |reference| {
                    values.read(node_text(source, reference)?, reference.start_byte())
                })
            {
                values.insert(name, end, exact);
            }
        }
        Ok(values)
    }

    /// The subscript itself may be a load or a plain assignment target. Any
    /// other binding or target position (augmented assignment, delete, for
    /// target, with/except alias, tuple target, named-expression name) fails
    /// closed.
    fn fresh_subscript_use_is_load_or_plain_store(
        &self,
        subscript: Node<'tree>,
        builder: &mut ProcedureCfgBuilder,
        cancellation: &CancellationToken,
    ) -> Result<bool, PythonLoweringError> {
        // Only target-pattern wrappers can sit between a store target and its
        // assignment/for/with construct. Stop at the first other node, so the
        // walk is bounded by pattern depth rather than the ancestor chain.
        let mut child = subscript;
        loop {
            let Some(parent) = child.parent() else {
                return Ok(true);
            };
            if matches!(
                parent.kind(),
                "pattern_list"
                    | "tuple_pattern"
                    | "list_pattern"
                    | "tuple"
                    | "list"
                    | "expression_list"
                    | "parenthesized_expression"
                    | "list_splat_pattern"
                    | "as_pattern_target"
            ) {
                charge_python_binding_step(builder, cancellation)?;
                child = parent;
                continue;
            }
            return Ok(match parent.kind() {
                "delete_statement" => false,
                "augmented_assignment" => field_matches(parent, "right", child),
                "assignment" | "annotated_assignment" => {
                    field_matches(parent, "right", child)
                        || (parent.kind() == "assignment"
                            && field_matches(parent, "left", child)
                            && child.id() == subscript.id()
                            && parent.child_by_field_name("type").is_none()
                            && parent
                                .child_by_field_name("right")
                                .is_some_and(|right| right.kind() != "assignment")
                            && !parent.parent().is_some_and(|outer| {
                                outer.kind() == "assignment"
                                    && field_matches(outer, "right", parent)
                            }))
                }
                "for_statement" | "for_in_clause" => field_matches(parent, "right", child),
                "with_item" | "with_clause" | "except_clause" => {
                    field_matches(parent, "value", child)
                }
                "as_pattern" | "named_expression" => false,
                "function_definition" | "lambda" | "class_definition" => false,
                _ => true,
            });
        }
    }

    /// Every Python dict/list literal allocation goes through this helper. A
    /// dict/list literal that is the direct right of a plain single-target
    /// assignment to a syntactically fresh local keeps the allocation
    /// unmarked; every other literal allocation, including a parenthesized
    /// literal, a walrus, a chained or annotated assignment, a collection
    /// literal, or a module/class-scope literal, gets the dead-temporary
    /// whole-value use. Comprehension/generator and class-like call results
    /// use `add_structurally_rejected_container_allocation` instead.
    fn add_container_allocation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
        result: ValueId,
        kind: AllocationKind,
    ) -> Result<AllocationId, PythonLoweringError> {
        let mark = matches!(kind, AllocationKind::Object | AllocationKind::Array)
            && !self.allocation_is_syntactically_fresh_literal(node)
            && !self.allocation_is_guard_classes_literal(node);
        let allocation = self.session.add_allocation(builder, point, result, kind)?;
        if mark {
            // A language-defined flow to a dead temporary is a whole-value
            // use of the allocation: the shared proof treats it as non-exact,
            // and it adds no gap or completeness claim for any other analysis.
            let marker = self.value(builder, point, SemanticValueKind::Temporary)?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source: result,
                    target: marker,
                },
            )?;
        }
        Ok(allocation)
    }

    /// Add an Object/Array allocation whose result the shared freshness proof
    /// already rejects structurally: comprehension and generator results carry
    /// the element-identity gap on the result value, and class-like call
    /// results are the procedure's call results. Both are excluded from the
    /// proof's components, so a whole-value marker would only add a value and
    /// a flow edge that changes completion and value numbering.
    fn add_structurally_rejected_container_allocation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        result: ValueId,
        kind: AllocationKind,
    ) -> Result<AllocationId, PythonLoweringError> {
        self.session.add_allocation(builder, point, result, kind)
    }

    /// A collection literal passed as the class operand of a proven
    /// `isinstance` guard in a direct condition is already disqualified by the
    /// guard fact the condition records, so a whole-value marker would only add
    /// a value and a flow edge that changes completion and value numbering.
    fn allocation_is_guard_classes_literal(&self, node: Node<'tree>) -> bool {
        if !matches!(node.kind(), "tuple" | "expression_list" | "list") {
            return false;
        }
        let Some(arguments) = node
            .parent()
            .filter(|parent| parent.kind() == "argument_list")
        else {
            return false;
        };
        let Some(call) = arguments.parent().filter(|parent| parent.kind() == "call") else {
            return false;
        };
        if !self.proven_builtin_call(call, "isinstance", self.builtin_proofs.isinstance) {
            return false;
        }
        let call_arguments = call_arguments(call);
        if call_arguments.len() != 2
            || python_argument_value_node(call_arguments[1]).id() != node.id()
        {
            return false;
        }
        let mut condition = call;
        loop {
            let Some(parent) = condition.parent() else {
                return false;
            };
            match parent.kind() {
                "parenthesized_expression" | "not_operator" => condition = parent,
                "if_statement"
                | "while_statement"
                | "assert_statement"
                | "conditional_expression" => {
                    return parent
                        .child_by_field_name("condition")
                        .is_some_and(|field| field.id() == condition.id());
                }
                _ => return false,
            }
        }
    }

    fn allocation_is_syntactically_fresh_literal(&self, node: Node<'tree>) -> bool {
        if !matches!(node.kind(), "dictionary" | "list") {
            return false;
        }
        let Some(assignment) = node.parent() else {
            return false;
        };
        if assignment.kind() != "assignment" || !field_matches(assignment, "right", node) {
            return false;
        }
        let Some(left) = assignment.child_by_field_name("left") else {
            return false;
        };
        if !matches!(left.kind(), "identifier" | "keyword_identifier") {
            return false;
        }
        if assignment.parent().is_some_and(|outer| {
            outer.kind() == "assignment" && field_matches(outer, "right", assignment)
        }) {
            return false;
        }
        let Some(name) = node_text(self.prepared.source(), left) else {
            return false;
        };
        self.syntactically_fresh_literals
            .get()
            .is_some_and(|fresh| fresh.contains(name))
            || self.dict_items.iterated_roots.contains(&node.id())
    }

    fn object_literal_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let result = self.expression_value(builder, node, self.expression_value_kind(node))?;
        self.add_container_allocation(builder, entry, node, result, AllocationKind::Object)?;
        let children = runtime_expression_children(node);
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        self.append_call_argument_materialization(builder, node, terminal, result)?;
        self.session.add_target_edge(builder, terminal, next)?;
        if node.kind() != "dictionary" {
            return self.schedule_expressions(
                builder,
                entry,
                &children,
                EdgeTarget::normal(terminal),
                scope,
                stack,
            );
        }

        // Construct continuations backwards so each key and value is evaluated
        // before its store, and that store precedes evaluation of the next pair.
        let mut continuation = EdgeTarget::normal(terminal);
        for child in children.into_iter().rev() {
            let store = self.session.add_node_point(builder, child, Vec::new())?;
            if child.kind() == "pair"
                && let (Some(key), Some(value)) = (
                    child.child_by_field_name("key"),
                    child.child_by_field_name("value"),
                )
            {
                // Literal and subscript keys share one classifier, so
                // `{0x10: x}`/`d[16]`, `{True: x}`/`d[1]` and
                // `{'a': x}`/`d['a']` each name one cell.
                let (location_kind, dynamic_key) =
                    self.subscript_location_kind(builder, result, key)?;
                let keyed_property = matches!(location_kind, MemoryLocationKind::Property { .. });
                let dynamic_index = matches!(
                    location_kind,
                    MemoryLocationKind::Index {
                        constant_index: None,
                        ..
                    }
                );
                let proven_items_dict = self.dict_items.iterated_roots.contains(&node.id());
                let location = self
                    .session
                    .add_memory_location(builder, store, location_kind)?;
                if !keyed_property && dynamic_index && !proven_items_dict {
                    self.add_dynamic_index_gap(builder, store, location)?;
                }
                // A display builds a builtin dict, so only the key's own
                // hashing can run user code. A builtin constant key (str,
                // int, bool or None, such as `-1` or `None`) cannot, and its
                // cell uncertainty is already the index-memory gap above.
                let builtin_constant_key =
                    python_dictionary_key_value(key, self.prepared.source()).is_some();
                if !builtin_constant_key {
                    self.record_dynamic_subscript_key_use(
                        builder,
                        store,
                        dynamic_key,
                        "__setitem__",
                    )?;
                }
                let value =
                    self.expression_value(builder, value, self.expression_value_kind(value))?;
                self.append_effect(
                    builder,
                    store,
                    SemanticEffect::MemoryStore {
                        kind: if keyed_property {
                            MemoryAccessKind::Property
                        } else {
                            MemoryAccessKind::Index
                        },
                        location,
                        value,
                    },
                )?;
            } else {
                self.session.add_partitioned_gap(
                    builder,
                    store,
                    SemanticGapSubject::Value(result),
                    SemanticCapability::IndexMemory,
                    SemanticGapImpacts::single(SemanticGapImpact::HeapWrite),
                    SemanticGapKind::Unsupported,
                    "expanded or unsupported Python dictionary entries are not modeled",
                )?;
            }
            self.session.add_target_edge(builder, store, continuation)?;
            let evaluation = self.session.add_node_point(builder, child, Vec::new())?;
            stack.push(Work::Expression {
                node: child,
                entry: evaluation,
                next: EdgeTarget::normal(store),
                scope,
            });
            continuation = EdgeTarget::normal(evaluation);
        }
        self.session.add_target_edge(builder, entry, continuation)
    }

    #[allow(clippy::too_many_arguments)]
    fn sequence_literal_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let result = self.expression_value(builder, node, self.expression_value_kind(node))?;
        let kind = if node.kind() == "list" {
            AllocationKind::Object
        } else {
            AllocationKind::Array
        };
        let allocation = self.add_container_allocation(builder, entry, node, result, kind)?;
        if self
            .local_list_calls
            .values()
            .any(|proof| proof.literal == node.id())
            || self
                .local_list_writes
                .values()
                .any(|proof| proof.literal == node.id() && proof.unconditional_index.is_some())
        {
            self.local_list_allocations.insert(node.id(), allocation);
        }
        let children = runtime_expression_children(node);
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        if sequence_initializer_is_expanded(node) {
            self.session.record_gap(
                builder,
                terminal,
                SemanticGapSubject::Value(result),
                SemanticCapability::IndexMemory,
                SemanticGapKind::Unsupported,
                "expanded Python sequence initializer positions are not modeled",
            )?;
        } else {
            // Operand temporaries retain their evaluated values. Publish the
            // initialized sequence only after all operands return normally.
            for (ordinal, child) in children.iter().enumerate() {
                let value =
                    self.expression_value(builder, *child, self.expression_value_kind(*child))?;
                let metadata = self.value_mapping(builder, *child)?;
                let index = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::UnsignedInteger(ordinal as u128),
                )?;
                let location = self.session.add_memory_location(
                    builder,
                    terminal,
                    MemoryLocationKind::Index {
                        base: result,
                        index: Some(index),
                        constant_index: Some(ordinal as u128),
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                )?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Index,
                        location,
                        value,
                    },
                )?;
            }
        }
        self.append_call_argument_materialization(builder, node, terminal, result)?;
        self.session.add_target_edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &children,
            EdgeTarget::normal(terminal),
            scope,
            stack,
        )
    }

    fn generator_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        continuation: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let outer_iterables = first_comprehension_iterables(node)?;
        let boundary = self.session.add_node_point(builder, node, Vec::new())?;
        self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                SemanticCapability::DeferredExecution,
                SemanticGapKind::Unsupported,
                "generator-expression body, filters, and nested clauses execute after construction and are not lowered",
            )?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            "generator-expression suspension and resumption are not lowered",
        )?;
        self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unknown,
                "outer iterator acquisition and deferred generator protocol calls require runtime refinement",
            )?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unknown,
            "outer iterator acquisition and deferred generator failures are not lowered",
        )?;
        self.session
            .add_target_edge(builder, boundary, continuation)?;
        self.schedule_expressions(
            builder,
            entry,
            &outer_iterables,
            EdgeTarget::normal(boundary),
            scope,
            stack,
        )
    }

    fn eager_comprehension_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let clauses: Vec<_> = runtime_expression_children(node)
            .into_iter()
            .filter(|child| matches!(child.kind(), "for_in_clause" | "if_clause"))
            .collect();
        let outer_iterables = first_comprehension_iterables(node)?;
        if clauses
            .iter()
            .any(|clause| has_direct_token(*clause, "async"))
        {
            let boundary = self.session.add_node_point(builder, node, Vec::new())?;
            for capability in [
                SemanticCapability::NormalControlFlow,
                SemanticCapability::AsyncSuspendResume,
                SemanticCapability::Calls,
                SemanticCapability::ExceptionalControlFlow,
            ] {
                self.session.record_gap(
                    builder,
                    boundary,
                    SemanticGapSubject::Point,
                    capability,
                    SemanticGapKind::Unsupported,
                    "async comprehension iteration is not lowered",
                )?;
            }
            return self.schedule_expressions(
                builder,
                entry,
                &outer_iterables,
                EdgeTarget::normal(boundary),
                scope,
                stack,
            );
        }
        assert!(!clauses.is_empty() && clauses[0].kind() == "for_in_clause");
        let first_clause = clauses[0];
        if !self.comprehension_bindings.contains_key(&node.id()) {
            let mut values = HashMap::default();
            for clause in &clauses {
                if clause.kind() != "for_in_clause" {
                    continue;
                }
                let steps = assignment_target_steps(
                    builder,
                    self.session.cancellation(),
                    required_field(*clause, "left")?,
                    None,
                )?;
                for step in steps {
                    if let DecompositionStep::Leaf { target, .. } = step
                        && matches!(target.kind(), "identifier" | "keyword_identifier")
                    {
                        let name = self.procedure_node_name(target);
                        if !values.contains_key(name.as_ref()) {
                            let metadata = self.value_mapping(builder, target)?;
                            let value = self.session.add_value_with_metadata(
                                builder,
                                metadata,
                                SemanticValueKind::Local,
                            )?;
                            values.insert(name.into_owned().into_boxed_str(), value);
                        }
                    }
                }
            }
            self.comprehension_bindings.insert(
                node.id(),
                ComprehensionBindings {
                    values,
                    outer_iterables,
                    clauses,
                },
            );
        }
        let first = self
            .session
            .add_node_point(builder, first_clause, Vec::new())?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(first))?;
        stack.push(Work::ComprehensionClause {
            node,
            index: 0,
            entry: first,
            next,
            scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn comprehension_clause(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        index: usize,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let bindings = self
            .comprehension_bindings
            .get(&node.id())
            .expect("comprehension scope precedes clause work");
        let clause = bindings.clauses.get(index).copied();
        let body = required_field(node, "body")?;
        let Some(clause) = clause else {
            let insertion = self.session.add_node_point(builder, node, Vec::new())?;
            let result = self.expression_value(builder, node, self.expression_value_kind(node))?;
            self.session.add_partitioned_gap(
                builder,
                insertion,
                SemanticGapSubject::Value(result),
                SemanticCapability::IndexMemory,
                SemanticGapImpacts::single(SemanticGapImpact::HeapWrite),
                SemanticGapKind::Unsupported,
                "comprehension result element identities are not modeled",
            )?;
            if node.kind() == "dictionary_comprehension" && body.kind() == "pair" {
                let key = required_field(body, "key")?;
                let value = required_field(body, "value")?;
                let (_, dynamic_key) = self.subscript_location_kind(builder, result, key)?;
                let location = self.session.add_memory_location(
                    builder,
                    insertion,
                    MemoryLocationKind::Index {
                        base: result,
                        index: None,
                        constant_index: None,
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                )?;
                self.add_dynamic_index_gap(builder, insertion, location)?;
                if python_dictionary_key_value(key, self.prepared.source()).is_none() {
                    self.record_dynamic_subscript_key_use(
                        builder,
                        insertion,
                        dynamic_key,
                        "__setitem__",
                    )?;
                }
                let value =
                    self.expression_value(builder, value, self.expression_value_kind(value))?;
                self.append_effect(
                    builder,
                    insertion,
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Index,
                        location,
                        value,
                    },
                )?;
            }
            if matches!(
                node.kind(),
                "set_comprehension" | "dictionary_comprehension"
            ) {
                // Hashing and equality can raise. The abort route states that
                // structurally, as for any other operation that can throw; an
                // open exceptional-control gap here would carry return-transfer
                // impact and leave every caller's normal return unproven.
                self.implicit_abort_route(builder, node, insertion, scope, stack)?;
                self.session.record_gap(
                    builder,
                    insertion,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unknown,
                    "comprehension insertion can invoke hashing and equality",
                )?;
            }
            self.session.add_target_edge(builder, insertion, next)?;
            stack.push(Work::Expression {
                node: body,
                entry,
                next: EdgeTarget::normal(insertion),
                scope,
            });
            return Ok(());
        };
        let following_node = bindings.clauses.get(index + 1).copied().unwrap_or(body);
        if clause.kind() == "if_clause" {
            let following = self
                .session
                .add_node_point(builder, following_node, Vec::new())?;
            stack.push(Work::ComprehensionClause {
                node,
                index: index + 1,
                entry: following,
                next,
                scope,
            });
            stack.push(Work::Condition {
                node: first_runtime_named_child(clause).expect("filter expression"),
                entry,
                when_true: EdgeTarget::normal(following),
                when_false: next,
                scope,
            });
            return Ok(());
        }
        let target = required_field(clause, "left")?;
        let iterables = children_by_field_name(clause, "right");
        let literal = if iterables.len() == 1 {
            unpack_source_children(iterables[0], || {
                charge_python_binding_step(builder, self.session.cancellation())
            })?
        } else {
            None
        };
        let mut iterations = Vec::new();
        let first_iteration = if let Some(items) = literal {
            let entries = items
                .iter()
                .map(|_| self.session.add_node_point(builder, target, Vec::new()))
                .collect::<Result<Vec<_>, _>>()?;
            for (item_index, item) in items.into_iter().enumerate() {
                let following = entries
                    .get(item_index + 1)
                    .copied()
                    .map(EdgeTarget::normal)
                    .unwrap_or(next);
                iterations.push((Some(item), entries[item_index], following));
            }
            if entries.is_empty() {
                // Retain source facts for the unreachable body, as with a
                // constant-false branch, without an executable entry edge.
                let unreachable =
                    self.session
                        .add_node_point(builder, following_node, Vec::new())?;
                stack.push(Work::ComprehensionClause {
                    node,
                    index: index + 1,
                    entry: unreachable,
                    next,
                    scope,
                });
            }
            entries
                .first()
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or(next)
        } else {
            let test = self.session.add_node_point(builder, clause, Vec::new())?;
            let binding = self.session.add_node_point(builder, target, Vec::new())?;
            for capability in [
                SemanticCapability::Calls,
                SemanticCapability::ExceptionalControlFlow,
            ] {
                self.session.record_gap(
                    builder,
                    test,
                    SemanticGapSubject::Point,
                    capability,
                    SemanticGapKind::Unsupported,
                    "comprehension iterator protocol requires runtime refinement",
                )?;
            }
            self.session
                .add_target_edge(builder, test, EdgeTarget::normal(binding))?;
            self.session.add_target_edge(builder, test, next)?;
            iterations.push((None, binding, EdgeTarget::loop_back(test)));
            EdgeTarget::normal(test)
        };
        for (source, binding, continuation) in iterations {
            if binding_requires_runtime_protocol(target) {
                self.session.record_gap(
                    builder,
                    binding,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unknown,
                    "comprehension target assignment may invoke runtime protocols",
                )?;
                // Unpacking and attribute or item stores lower their own abort
                // routes below, as they do for a `for` statement's target.
            }
            let completion = self.append_target_source_assignments(
                builder,
                binding,
                node,
                target,
                source,
                if is_unpacking_target(target) {
                    PYTHON_UNKNOWN_UNPACK_ELEMENT
                } else {
                    PYTHON_UNKNOWN_ITERATION_ELEMENT
                },
                scope,
                stack,
            )?;
            let following = self
                .session
                .add_node_point(builder, following_node, Vec::new())?;
            if let Some(completion) = completion {
                self.session
                    .add_target_edge(builder, completion, EdgeTarget::normal(following))?;
            }
            stack.push(Work::ComprehensionClause {
                node,
                index: index + 1,
                entry: following,
                next: continuation,
                scope,
            });
        }
        self.schedule_expressions(builder, entry, &iterables, first_iteration, scope, stack)
    }

    #[allow(clippy::too_many_arguments)]
    fn if_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let mut branches = vec![(
            required_field(node, "condition")?,
            required_field(node, "consequence")?,
        )];
        let mut alternative_body = None;
        for alternative in children_by_field_name(node, "alternative") {
            match alternative.kind() {
                "elif_clause" => branches.push((
                    required_field(alternative, "condition")?,
                    required_field(alternative, "consequence")?,
                )),
                "else_clause" => alternative_body = Some(required_field(alternative, "body")?),
                _ => {}
            }
        }

        let condition_entries = branches
            .iter()
            .enumerate()
            .map(|(index, (condition, _))| {
                if index == 0 {
                    Ok(entry)
                } else {
                    self.session.add_node_point(builder, *condition, Vec::new())
                }
            })
            .collect::<Result<Vec<_>, PythonLoweringError>>()?;
        let body_entries = branches
            .iter()
            .map(|(_, body)| self.session.add_node_point(builder, *body, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let alternative_entry = alternative_body
            .map(|body| self.session.add_node_point(builder, body, Vec::new()))
            .transpose()?;

        if let (Some(body), Some(body_entry)) = (alternative_body, alternative_entry) {
            stack.push(Work::Statement {
                node: body,
                entry: body_entry,
                next,
                scope,
            });
        }
        for index in (0..branches.len()).rev() {
            stack.push(Work::Statement {
                node: branches[index].1,
                entry: body_entries[index],
                next,
                scope,
            });
            let false_target =
                brokk_bifrost_semantic::analyzer::semantic::lowering::conditional_false_target(
                    condition_entries.get(index + 1).copied(),
                    alternative_entry,
                    next,
                );
            stack.push(Work::Condition {
                node: branches[index].0,
                entry: condition_entries[index],
                when_true: EdgeTarget::conditional_true(body_entries[index]),
                when_false: false_target,
                scope,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn while_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = required_field(node, "body")?;
        let alternative = node
            .child_by_field_name("alternative")
            .map(|clause| required_field(clause, "body"))
            .transpose()?;
        let condition_entry = self
            .session
            .add_node_point(builder, condition, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        // Each iteration re-enters the condition, not the statement point.
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let alternative_entry = alternative
            .map(|body| self.session.add_node_point(builder, body, Vec::new()))
            .transpose()?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: None,
                break_target: next.point,
                break_edge_kind: next.kind,
                continue_target: condition_entry,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;

        if let (Some(alternative), Some(alternative_entry)) = (alternative, alternative_entry) {
            stack.push(Work::Statement {
                node: alternative,
                entry: alternative_entry,
                next,
                scope,
            });
        }
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::loop_back(condition_entry),
            scope: loop_scope,
        });
        stack.push(Work::Condition {
            node: condition,
            entry: condition_entry,
            when_true: EdgeTarget::conditional_true(body_entry),
            when_false: EdgeTarget::conditional_false(alternative_entry.unwrap_or(next.point)),
            scope: loop_scope,
        });
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(condition_entry))
    }

    #[allow(clippy::too_many_arguments)]
    fn for_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let iterable = required_field(node, "right")?;
        if has_direct_token(node, "async") {
            let boundary = self.session.add_node_point(builder, node, Vec::new())?;
            for (capability, detail) in [
                (
                    SemanticCapability::AsyncSuspendResume,
                    "async-for iteration suspension and resumption are not lowered",
                ),
                (
                    SemanticCapability::Calls,
                    "async iterator acquisition and advancement are not represented as call sites",
                ),
                (
                    SemanticCapability::ExceptionalControlFlow,
                    "async iterator acquisition and advancement failures are not lowered",
                ),
                (
                    SemanticCapability::ResourceManagement,
                    "async iterator finalization is not lowered",
                ),
            ] {
                self.session.record_gap(
                    builder,
                    boundary,
                    SemanticGapSubject::Point,
                    capability,
                    SemanticGapKind::Unsupported,
                    detail,
                )?;
            }
            stack.push(Work::Expression {
                node: iterable,
                entry,
                next: EdgeTarget::normal(boundary),
                scope,
            });
            return Ok(());
        }

        let binding = required_field(node, "left")?;
        let body = required_field(node, "body")?;
        let alternative = node
            .child_by_field_name("alternative")
            .map(|clause| required_field(clause, "body"))
            .transpose()?;
        let test = self.session.add_node_point(builder, node, Vec::new())?;
        let binding_entry = self.session.add_node_point(builder, binding, Vec::new())?;
        let binding_boundary = self.session.add_node_point(builder, binding, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        let first_iteration = self.builtin_range_has_first_iteration(iterable);
        let dict_items = self.dict_items.loops.get(&node.id()).cloned();
        let empty_dict_items = dict_items
            .as_ref()
            .is_some_and(|proof| proof.key_count == 0 && !proof.has_unknown_key);
        let alternative_entry = alternative
            .map(|body| self.session.add_node_point(builder, body, Vec::new()))
            .transpose()?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: None,
                break_target: next.point,
                break_edge_kind: next.kind,
                continue_target: test,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        if !first_iteration && dict_items.is_none() {
            self.session.record_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "iterator acquisition and advancement are not represented as call sites",
            )?;
            // `iter()` and every `next()` may raise. The call sites stay
            // unrepresented, but their failure is a lowered abort route
            // through the enclosing handlers and cleanups, not a missing edge.
            self.implicit_abort_route(builder, node, test, scope, stack)?;
        }
        if binding_requires_runtime_protocol(binding) && dict_items.is_none() {
            self.session.record_gap(
                builder,
                binding_boundary,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unknown,
                "iteration-target unpacking, descriptor assignment, or item assignment calls require runtime refinement",
            )?;
            // Unpacking and attribute or item stores lower their own abort
            // routes below, as they do for an assignment statement.
        }
        let binding_completion = if empty_dict_items {
            None
        } else if let Some(proof) = dict_items.as_ref() {
            self.append_dict_items_target_assignments(
                builder,
                binding_entry,
                binding_boundary,
                node,
                binding,
                proof,
            )?
        } else {
            let iteration_source = single_literal_sequence_element(iterable, || {
                charge_python_binding_step(builder, self.session.cancellation())
            })?;
            let unknown_kind = if is_unpacking_target(binding) {
                PYTHON_UNKNOWN_UNPACK_ELEMENT
            } else {
                PYTHON_UNKNOWN_ITERATION_ELEMENT
            };
            self.append_target_source_assignments(
                builder,
                binding_boundary,
                node,
                binding,
                iteration_source,
                unknown_kind,
                loop_scope,
                stack,
            )?
        };
        if !empty_dict_items {
            self.session.add_target_edge(
                builder,
                test,
                EdgeTarget::conditional_true(binding_entry),
            )?;
        }
        self.session.add_target_edge(
            builder,
            test,
            EdgeTarget::conditional_false(alternative_entry.unwrap_or(next.point)),
        )?;
        if let Some(binding_completion) = binding_completion {
            self.session.add_target_edge(
                builder,
                binding_completion,
                EdgeTarget::normal(body_entry),
            )?;
        }
        if let (Some(alternative), Some(alternative_entry)) = (alternative, alternative_entry) {
            stack.push(Work::Statement {
                node: alternative,
                entry: alternative_entry,
                next,
                scope,
            });
        }
        // Keep lowering the body so its call sites remain visible to policy
        // binding, even when the proven empty dictionary has no path into it.
        // In that case neither the test nor a binding completion reaches this
        // detached body entry, so its effects cannot become reachable.
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::loop_back(test),
            scope: loop_scope,
        });
        if !empty_dict_items && dict_items.is_none() {
            self.session.add_target_edge(
                builder,
                binding_entry,
                EdgeTarget::normal(binding_boundary),
            )?;
        }
        if first_iteration {
            let arguments = call_arguments(iterable);
            self.schedule_expressions(
                builder,
                entry,
                &arguments,
                EdgeTarget::normal(binding_entry),
                scope,
                stack,
            )?;
        } else {
            stack.push(Work::Expression {
                node: iterable,
                entry,
                next: EdgeTarget::normal(test),
                scope,
            });
        }
        Ok(())
    }

    fn append_dict_items_target_assignments(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        dispatch: ProgramPointId,
        join: ProgramPointId,
        access: Node<'tree>,
        target: Node<'tree>,
        proof: &PythonDictItemsLoopProof<'tree>,
    ) -> Result<Option<ProgramPointId>, PythonLoweringError> {
        let (key_target, value_target) = python_dict_items_target_binders(target)
            .expect("a dictionary-items proof has a two-name tuple target");

        // Exact entries are separate possible values for this iteration. A
        // branch-local load keeps each value paired with its exact key cell.
        let key_expressions = if proof.has_unknown_key {
            Vec::new()
        } else {
            let root = self
                .dict_items
                .roots
                .get(&proof.call.root)
                .expect("a dictionary-items loop proof retains its root");
            assert!(proof.key_count <= root.keys.len());
            root.keys[..proof.key_count]
                .iter()
                .map(|key| key.expression)
                .collect::<Vec<_>>()
        };

        if !key_expressions.is_empty() {
            let base = self.expression_value(
                builder,
                proof.call.receiver,
                self.expression_value_kind(proof.call.receiver),
            )?;
            let multiple_keys = key_expressions.len() > 1;
            for key_expression in key_expressions {
                let point = if multiple_keys {
                    self.session.add_node_point(builder, target, Vec::new())?
                } else {
                    join
                };
                self.session
                    .add_target_edge(builder, dispatch, EdgeTarget::normal(point))?;

                let key_value = self.expression_value(
                    builder,
                    key_expression,
                    self.expression_value_kind(key_expression),
                )?;
                self.append_target_assignment(builder, point, access, key_target, key_value)?;

                let (location_kind, dynamic_key) =
                    self.subscript_location_kind(builder, base, key_expression)?;
                assert!(dynamic_key.is_none());
                assert!(matches!(
                    &location_kind,
                    MemoryLocationKind::Property { .. }
                        | MemoryLocationKind::Index {
                            constant_index: Some(_),
                            ..
                        }
                ));
                let kind = match &location_kind {
                    MemoryLocationKind::Property { .. } => MemoryAccessKind::Property,
                    MemoryLocationKind::Index { .. } => MemoryAccessKind::Index,
                    _ => unreachable!("the exact dictionary-key assertion must hold"),
                };
                let location = self
                    .session
                    .add_memory_location(builder, point, location_kind)?;
                let value = self.value(builder, point, SemanticValueKind::Temporary)?;
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::MemoryLoad {
                        kind,
                        location,
                        result: value,
                    },
                )?;
                self.append_target_assignment(builder, point, access, value_target, value)?;

                if multiple_keys {
                    self.session
                        .add_target_edge(builder, point, EdgeTarget::normal(join))?;
                }
            }
            return Ok(Some(join));
        }

        // Unknown keys remain value-slot scoped. An aggregate read preserves
        // values stored through such a key; the key binder carries the typed
        // Values gap so a key consumer cannot be called clean.
        self.session
            .add_target_edge(builder, dispatch, EdgeTarget::normal(join))?;
        let key_value =
            self.unknown_target_value(builder, key_target, "python.unknown_dict_items_key")?;
        self.append_target_assignment(builder, join, access, key_target, key_value)?;
        {
            let target_value = if let Some(name) = node_text(self.prepared.source(), key_target) {
                self.scoped_binding_value(builder, key_target, name)?
                    .map(|(value, _)| value)
                    .unwrap_or(key_value)
            } else {
                key_value
            };
            self.session.record_gap(
                builder,
                join,
                SemanticGapSubject::Value(target_value),
                SemanticCapability::Values,
                SemanticGapKind::Unknown,
                "the dictionary key selected by items() is not represented in this value slot",
            )?;
        }

        let base = self.expression_value(
            builder,
            proof.call.receiver,
            self.expression_value_kind(proof.call.receiver),
        )?;
        let location = self.session.add_memory_location(
            builder,
            join,
            MemoryLocationKind::Index {
                base,
                index: None,
                constant_index: None,
                identity:
                    brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Aggregate,
            },
        )?;
        let value = self.value(builder, join, SemanticValueKind::Temporary)?;
        self.append_effect(
            builder,
            join,
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Index,
                location,
                result: value,
            },
        )?;
        self.append_target_assignment(builder, join, access, value_target, value)?;
        Ok(Some(join))
    }

    fn builtin_range_has_first_iteration(&self, iterable: Node<'tree>) -> bool {
        self.proven_builtin_range_call(iterable)
            && non_empty_python_range(self.prepared.source(), iterable)
    }

    fn proven_builtin_range_call(&self, call: Node<'tree>) -> bool {
        self.proven_builtin_call(call, "range", self.builtin_proofs.range)
            && python_range_literal_values(self.prepared.source(), call)
                .is_some_and(|values| !matches!(values.as_slice(), [_, _, step] if *step == 0))
    }

    fn proven_builtin_call(&self, call: Node<'tree>, name: &str, module_proof: bool) -> bool {
        if !module_proof || call.kind() != "call" {
            return false;
        }
        let function = match call.child_by_field_name("function") {
            Some(function) if function.kind() == "identifier" => function,
            _ => return false,
        };
        node_text(self.prepared.source(), function) == Some(name)
            && self.bindings.name_resolution_at(name, function)
                == PythonLexicalNameResolution::Unbound
    }

    /// Whether a call provably denotes the builtin `str`: the module does not
    /// rebind the name, there is no wildcard import, and the use-site resolves
    /// lexically unbound. This is the same proof shape as
    /// [`Self::proven_builtin_range_call`].
    fn proven_builtin_str_call(&self, call: Node<'tree>) -> bool {
        self.proven_builtin_call(call, "str", self.builtin_proofs.str)
    }

    /// Whether `node` lowers to a semantic call site. A proven builtin `str`
    /// call lowers to its argument-to-result flow instead.
    fn lowers_to_call_site(&self, node: Node<'tree>) -> bool {
        node.kind() == "call" && !self.proven_builtin_str_call(node)
    }

    /// Lower a proven builtin `str(...)` call as a modeled boundary instead of
    /// an unresolved call site: each argument value flows to the call result,
    /// matching how the binary-operator lowering propagates operand values.
    /// The builtin cannot be rebound once the proof holds, so no dispatch gap
    /// is published; an unproven `str` keeps the generic call path and its
    /// honest refinement gap.
    fn builtin_str_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        let arguments = call_arguments(node);
        let mut argument_values = Vec::with_capacity(arguments.len());
        for argument in &arguments {
            let value_node = python_argument_value_node(*argument);
            argument_values.push(self.expression_value(
                builder,
                value_node,
                self.expression_value_kind(value_node),
            )?);
        }
        for source in argument_values {
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target: result,
                },
            )?;
        }
        self.session.add_target_edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &arguments,
            EdgeTarget::normal(terminal),
            scope,
            stack,
        )
    }

    fn try_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let body = required_field(node, "body")?;
        let children = named_children(node);
        let catches = children
            .iter()
            .copied()
            .filter(|child| child.kind() == "except_clause")
            .collect::<Vec<_>>();
        let alternative = children
            .iter()
            .copied()
            .find(|child| child.kind() == "else_clause")
            .map(|clause| required_field(clause, "body"))
            .transpose()?;
        let finalizer = children
            .iter()
            .copied()
            .find(|child| child.kind() == "finally_clause")
            .and_then(|clause| {
                named_children(clause)
                    .into_iter()
                    .find(|child| child.kind() == "block")
            });

        let (cleanup_scope, cleanup_region) = if let Some(finalizer) = finalizer {
            let region =
                CleanupRegionId::new(u32::try_from(self.cleanups.len()).map_err(|_| {
                    PythonLoweringError::Invalid("too many cleanup regions".into())
                })?);
            self.cleanups.push(CleanupRegion {
                id: region,
                body: CleanupBody::Statement(finalizer),
                outer_scope: scope,
            });
            (
                builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?,
                Some(region),
            )
        } else {
            (scope, None)
        };

        let normal_destination = if cleanup_region.is_some() && next.kind != ControlEdgeKind::Normal
        {
            let relay = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.add_target_edge(builder, relay, next)?;
            relay
        } else {
            next.point
        };
        let normal_route = cleanup_region
            .map(|region| builder.normal_cleanup_completion(region, normal_destination))
            .transpose()?;

        let catch_bodies = catches
            .iter()
            .map(|clause| {
                named_children(*clause)
                    .into_iter()
                    .find(|child| child.kind() == "block")
                    .ok_or_else(|| missing_field(*clause, "body"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let catch_entries = catches
            .iter()
            .map(|clause| self.session.add_node_point(builder, *clause, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let unbound_local_handler =
            if catches.len() == 1 && self.exact_unbound_local_handler(catches[0]) {
                Some(catch_entries[0])
            } else {
                None
            };
        let catch_binding = if catches.len() == 1 {
            self.precise_except_binding(builder, catches[0], body)?
        } else {
            None
        };
        let precise_single_catch = catch_binding.is_some();
        let try_scope = if catch_entries.is_empty() {
            cleanup_scope
        } else {
            let dispatcher = self.session.add_node_point(builder, node, Vec::new())?;
            self.local_exception_dispatchers.insert(dispatcher);
            if let Some(handler) = unbound_local_handler {
                self.unbound_local_handlers.insert(dispatcher, handler);
            }
            if !precise_single_catch {
                // The dispatcher keeps every handler and the unmatched
                // propagation as successors. When every clause type is a
                // name or a tuple of names, evaluating it runs no user code
                // and a failed lookup propagates like an unmatched
                // exception, so only the selection is unrefined.
                let discharge = if catches.iter().all(|clause| except_types_are_names(*clause)) {
                    SemanticGapDischarge::RetainedControlTopology
                } else {
                    SemanticGapDischarge::None
                };
                self.session.add_gap_with_impacts_and_discharge(
                    builder,
                    dispatcher,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapImpacts::NONE,
                    SemanticGapKind::Unknown,
                    discharge,
                    "except-clause type evaluation, matching, and selection require runtime refinement",
                )?;
            }
            if let Some(binding) = catch_binding {
                let binding_name = binding.name;
                self.catch_binders.insert(dispatcher, binding.value);
                // Private heap aliases remain outside the raw-name proof;
                // the canonical handler slot still receives the thrown value.
                if !self.private_slot_name(&binding_name) {
                    self.known_instance_bindings
                        .insert(binding_name.clone(), binding.class_name.clone());
                    self.known_instance_fields
                        .insert(binding_name.clone(), binding.fields);
                    self.known_binding_available_after.insert(binding_name, 0);
                }
            }
            for catch_entry in &catch_entries {
                self.session.add_target_edge(
                    builder,
                    dispatcher,
                    EdgeTarget {
                        point: *catch_entry,
                        kind: ControlEdgeKind::SwitchCase,
                    },
                )?;
            }
            let unmatched = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.add_target_edge(
                builder,
                dispatcher,
                EdgeTarget::exceptional(unmatched),
            )?;
            self.abrupt(
                builder,
                unmatched,
                cleanup_scope,
                CompletionKind::Throw,
                None,
                stack,
            )?;
            builder.push_scope(
                Some(cleanup_scope),
                ScopeBinding::Handler { entry: dispatcher },
            )?
        };

        for ((clause, catch_body), catch_entry) in
            catches.iter().zip(&catch_bodies).zip(&catch_entries)
        {
            if let Some(alias) = except_alias(*clause)
                && self
                    .module_variable_location(builder, *catch_entry, alias)?
                    .is_some()
            {
                self.session.record_gap(
                    builder,
                    *catch_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::StaticMemory,
                    SemanticGapKind::Unsupported,
                    "exception alias module binding and cleanup are not lowered",
                )?;
            }
            if has_direct_token(*clause, "*") {
                self.session.record_gap(
                    builder,
                    *catch_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported,
                    "except-star exception-group splitting, remainder propagation, and merging are not lowered",
                )?;
                self.session.record_gap(
                    builder,
                    *catch_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    "except-star handlers may run alongside remainder propagation, so ordinary handler completion is not assumed",
                )?;
                continue;
            }
            let private_binding = except_alias(*clause).and_then(|alias| {
                let name = self.procedure_node_name(alias);
                (self.private_slot_name(name.as_ref())
                    && !self.redirected_names.contains(name.as_ref()))
                .then(|| self.binding_value(name.as_ref()))
                .flatten()
            });
            if !precise_single_catch
                && private_binding.is_some()
                && let Some(alias) = except_alias(*clause)
            {
                let unknown =
                    self.unknown_target_value(builder, alias, "python.unknown_caught_exception")?;
                self.append_target_assignment(builder, *catch_entry, alias, alias, unknown)?;
                self.session.record_gap(
                    builder,
                    *catch_entry,
                    SemanticGapSubject::Value(unknown),
                    SemanticCapability::LocalFlow,
                    SemanticGapKind::Unknown,
                    "exception object bound by an imprecise handler is unknown",
                )?;
            }
            let catch_scope = if let Some(value) = private_binding {
                let region =
                    CleanupRegionId::new(u32::try_from(self.cleanups.len()).map_err(|_| {
                        PythonLoweringError::Invalid("too many cleanup regions".into())
                    })?);
                self.cleanups.push(CleanupRegion {
                    id: region,
                    body: CleanupBody::Unbind {
                        node: *clause,
                        value,
                    },
                    outer_scope: cleanup_scope,
                });
                builder.push_scope(Some(cleanup_scope), ScopeBinding::Cleanup { region })?
            } else {
                cleanup_scope
            };
            let catch_exit = if private_binding.is_some() || normal_route.is_some() {
                let exit = self
                    .session
                    .add_node_point(builder, *catch_body, Vec::new())?;
                if let Some(value) = private_binding {
                    self.append_effect(
                        builder,
                        exit,
                        SemanticEffect::ValueUse {
                            kind: ValueUseKind::Unbind,
                            value,
                        },
                    )?;
                }
                if let Some(route) = &normal_route {
                    self.route(builder, exit, route, stack)?;
                } else {
                    self.session.add_target_edge(builder, exit, next)?;
                }
                EdgeTarget::normal(exit)
            } else {
                next
            };
            stack.push(Work::Statement {
                node: *catch_body,
                entry: *catch_entry,
                next: catch_exit,
                scope: catch_scope,
            });
        }

        let body_next = if let Some(alternative) = alternative {
            let alternative_entry =
                self.session
                    .add_node_point(builder, alternative, Vec::new())?;
            if let Some(route) = &normal_route {
                let alternative_exit =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                self.route(builder, alternative_exit, route, stack)?;
                stack.push(Work::Statement {
                    node: alternative,
                    entry: alternative_entry,
                    next: EdgeTarget::normal(alternative_exit),
                    scope: cleanup_scope,
                });
            } else {
                stack.push(Work::Statement {
                    node: alternative,
                    entry: alternative_entry,
                    next,
                    scope: cleanup_scope,
                });
            }
            EdgeTarget::normal(alternative_entry)
        } else if let Some(route) = &normal_route {
            let body_exit = self.session.add_node_point(builder, body, Vec::new())?;
            self.route(builder, body_exit, route, stack)?;
            EdgeTarget::normal(body_exit)
        } else {
            next
        };

        stack.push(Work::Statement {
            node: body,
            entry,
            next: body_next,
            scope: try_scope,
        });
        Ok(())
    }

    fn exact_unbound_local_handler(&self, clause: Node<'tree>) -> bool {
        if has_direct_token(clause, "*") {
            return false;
        }
        let values = children_by_field_name(clause, "value");
        let [value] = values.as_slice() else {
            return values.is_empty();
        };
        if value.kind() != "identifier" {
            return false;
        }
        let Some(name) = node_text(self.prepared.source(), *value) else {
            return false;
        };
        let proven_builtin = match name {
            "UnboundLocalError" => self.builtin_proofs.unbound_local_error,
            "NameError" => self.builtin_proofs.name_error,
            "Exception" => self.builtin_proofs.exception,
            "BaseException" => self.builtin_proofs.base_exception,
            _ => false,
        };
        proven_builtin
            && self.bindings.name_resolution_at(name, *value)
                == PythonLexicalNameResolution::Unbound
    }

    fn precise_except_binding(
        &self,
        builder: &mut ProcedureCfgBuilder,
        clause: Node<'tree>,
        body: Node<'tree>,
    ) -> Result<Option<PreciseExceptBinding>, PythonLoweringError> {
        let Some((type_node, alias)) = precise_except_shape(clause) else {
            return Ok(None);
        };
        let Some(type_name) = node_text(self.prepared.source(), type_node) else {
            return Ok(None);
        };
        let Some(raised) = direct_raise_identifier(body) else {
            return Ok(None);
        };
        let Some(raised_name) = node_text(self.prepared.source(), raised) else {
            return Ok(None);
        };
        let Some(class_name) = self.known_instance_bindings.get(raised_name) else {
            return Ok(None);
        };
        if self.private_slot_name(type_name)
            || !self.class_names.contains(type_name)
            || class_name.as_ref() != type_name
            || self
                .known_binding_available_after
                .get(raised_name)
                .is_none_or(|end| *end > raised.start_byte())
            || !self.module_name_fallback_allowed(builder, type_node, type_name)?
            || !self.module_name_fallback_allowed(builder, raised, type_name)?
        {
            return Ok(None);
        }
        let name = self.procedure_node_name(alias);
        if self.private_slot_name(name.as_ref()) {
            if !private_single_raise(body, raised)
                || self
                    .known_binding_escapes_after
                    .get(raised_name)
                    .is_some_and(|escape| raised.end_byte() > *escape)
            {
                return Ok(None);
            }
            // An ordinary instance can have a closed field proof without being
            // raisable or matchable by an except clause.
            let Some(PythonModuleBinding::Class(definition)) = self.module_bindings.get(type_name)
            else {
                return Ok(None);
            };
            if self.redirected_names.contains(name.as_ref())
                || definition
                    .parent()
                    .is_some_and(|parent| parent.kind() == "decorated_definition")
                || !direct_builtin_exception_subclass(
                    *definition,
                    self.prepared.source(),
                    self.builtin_proofs.exception,
                )
            {
                return Ok(None);
            }
        } else if !self
            .bindings
            .local_bindings()
            .any(|(_, declaration)| declaration.id() == alias.id())
        {
            return Ok(None);
        }
        let Some(value) = self.binding_value(name.as_ref()) else {
            return Ok(None);
        };
        Ok(Some(PreciseExceptBinding {
            value,
            name: name.into_owned().into_boxed_str(),
            class_name: class_name.clone(),
            fields: self
                .known_instance_fields
                .get(raised_name)
                .cloned()
                .unwrap_or_default(),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn with_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let body = required_field(node, "body")?;
        let items = with_items(node)?;
        // The exit point resumes the statement's own continuation, so the
        // implicit exits always run before anything that follows the `with`.
        let after = self.session.add_node_point(builder, node, Vec::new())?;
        self.session.add_target_edge(builder, after, next)?;
        let region = CleanupRegionId::new(
            u32::try_from(self.cleanups.len())
                .map_err(|_| PythonLoweringError::Invalid("too many cleanup regions".into()))?,
        );
        self.cleanups.push(CleanupRegion {
            id: region,
            body: CleanupBody::WithStatement { node, after },
            outer_scope: scope,
        });
        let body_scope = builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?;
        let normal_route = builder.normal_cleanup_completion(region, after)?;
        let body_exit = self.session.add_node_point(builder, body, Vec::new())?;
        self.route(builder, body_exit, &normal_route, stack)?;

        // `with EXPR as NAME` binds the context manager the acquisition
        // produced, so the body's uses and explicit closes reach the same
        // value the construct entered and will exit.
        let body_entry = self.session.add_node_point(builder, node, Vec::new())?;
        let mut contexts = Vec::with_capacity(items.len());
        for item in &items {
            let (context, binder) = with_item_parts(*item)?;
            let value =
                self.expression_value(builder, context, self.expression_value_kind(context))?;
            self.session.record_gap(
                builder,
                body_entry,
                SemanticGapSubject::Value(value),
                SemanticCapability::Calls,
                SemanticGapKind::Unknown,
                "context manager enter/exit protocol is not represented as a call site; the context value may be kept or changed",
            )?;
            if let Some(binder) = binder {
                self.append_target_assignment(builder, body_entry, *item, binder, value)?;
            }
            contexts.push(context);
        }
        self.schedule_expressions(
            builder,
            entry,
            &contexts,
            EdgeTarget::normal(body_entry),
            scope,
            stack,
        )?;
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::normal(body_exit),
            scope: body_scope,
        });
        Ok(())
    }

    /// Lower the implicit `__exit__` of a `with` statement.
    ///
    /// Python exits the context managers the statement entered at the
    /// construct's own exit, in reverse declaration order, on both the normal
    /// and the exceptional continuation of the guarded body. Each exit is a
    /// real close operation on the context manager value the construct
    /// acquired, so the typestate engine binds it to the tracked subject
    /// identity instead of to the spelled binding.
    ///
    /// Every exit site is anchored at the `with` statement, which is the
    /// source fact the resource-lifecycle selector names for the construct,
    /// and each publishes the operation's own normal and exceptional
    /// continuations. An exit that raises still released its context manager,
    /// so its exceptional continuation enters the *next* exit in the chain,
    /// and only the last exit propagates from the enclosing scope: an earlier
    /// failure cannot skip a later release, and this region never runs twice.
    fn lower_implicit_context_manager_exits(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        suppression_resume: Option<ProgramPointId>,
        step: CleanupSpecialization<CleanupRegion<'tree>>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        assert_eq!(
            node.kind(),
            "with_statement",
            "only a with statement declares a context manager list"
        );
        let mut contexts = with_items(node)?
            .into_iter()
            .map(|item| with_item_parts(item).map(|(context, _)| context))
            .collect::<Result<Vec<_>, _>>()?;
        // Python exits in reverse declaration order.
        contexts.reverse();
        if contexts.is_empty() {
            // Only an error-recovered clause has no context manager at all;
            // the grammar requires at least one item. Keep the construct
            // reachable and report the gap instead of inventing an exit.
            self.session.record_gap(
                builder,
                step.entry,
                SemanticGapSubject::Point,
                SemanticCapability::ResourceManagement,
                SemanticGapKind::Unsupported,
                "a malformed with clause declares no context manager, so its implicit exit is not represented",
            )?;
            self.session
                .add_target_edge(builder, step.entry, step.next)?;
            return Ok(());
        }
        // The cleanup entry is the first exit Python performs, so reusing it
        // keeps one point per exit without adding a relay.
        let mut invokes = Vec::with_capacity(contexts.len());
        for index in 0..contexts.len() {
            invokes.push(if index == 0 {
                step.entry
            } else {
                self.session.add_node_point(builder, node, Vec::new())?
            });
        }
        let last = contexts.len() - 1;
        let mut continuations = Vec::with_capacity(contexts.len());
        for (index, context) in contexts.into_iter().enumerate() {
            let invoke = invokes[index];
            let normal = self.session.add_node_point(builder, node, Vec::new())?;
            let exceptional = self.session.add_node_point(builder, node, Vec::new())?;
            let receiver =
                self.expression_value(builder, context, self.expression_value_kind(context))?;
            let value_metadata = self.value_mapping(builder, context)?;
            let callee = self.session.add_value_with_metadata(
                builder,
                value_metadata,
                SemanticValueKind::Callable,
            )?;
            let thrown = self.session.add_value_with_metadata(
                builder,
                value_metadata,
                SemanticValueKind::Exception,
            )?;
            let metadata = self.metadata(invoke)?;
            self.append_effect(
                builder,
                invoke,
                SemanticEffect::CallableReference {
                    result: callee,
                    callable: CallableValue {
                        kind: CallableReferenceKind::BoundMethod,
                        targets: CallableTargetResolution::Unknown,
                        target_evidence: metadata.evidence,
                        bound_receiver: Some(receiver),
                        environment: None,
                    },
                },
            )?;
            let call_site = self.session.add_call_site(
                builder,
                CallSiteScaffold {
                    point: invoke,
                    callee,
                    receiver: Some(receiver),
                    member_selection: None,
                    arguments: Box::new([]),
                    normal_results: Box::new([]),
                    result: None,
                    thrown: Some(thrown),
                    declared_targets: CallableTargetResolution::Unknown,
                    normal_continuation: normal,
                    exceptional_continuation: exceptional,
                },
            )?;
            self.session.add_dispatch_resolution_gaps(
                builder,
                invoke,
                callee,
                call_site,
                &CallableTargetResolution::Unknown,
            )?;
            if has_direct_token(node, "async") {
                // `async with` awaits `__aenter__`/`__aexit__`; the suspension
                // of this synthesized exit is not lowered, but the release it
                // performs is still the construct's own exit, so the gap stays
                // scoped to this call instead of opening the resource value.
                self.session.record_gap(
                    builder,
                    invoke,
                    SemanticGapSubject::CallSite(call_site),
                    SemanticCapability::AsyncSuspendResume,
                    SemanticGapKind::Unsupported,
                    "async context-manager exit suspension is not lowered",
                )?;
            }
            self.session
                .add_target_edge(builder, invoke, EdgeTarget::normal(normal))?;
            self.session
                .add_target_edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
            continuations.push((normal, exceptional, index == last));
        }
        for (index, (normal, exceptional, is_last)) in continuations.iter().copied().enumerate() {
            let next = invokes
                .get(index + 1)
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or(step.next);
            self.session.add_target_edge(builder, normal, next)?;
            // Every exit still runs when one of them suppresses the exception,
            // so the suppressed continuation leaves from the last exit.
            if is_last && let Some(after) = suppression_resume {
                let candidate = self.session.add_node_point(builder, node, Vec::new())?;
                self.session.add_unproven_target_edge(
                    builder,
                    normal,
                    candidate,
                    ControlEdgeKind::Normal,
                    SemanticCapability::NormalControlFlow,
                    "suppression by __exit__ is not proven",
                )?;
                self.session
                    .add_target_edge(builder, candidate, EdgeTarget::normal(after))?;
            }
            if is_last {
                self.abrupt(
                    builder,
                    exceptional,
                    step.region.outer_scope,
                    CompletionKind::Throw,
                    None,
                    stack,
                )?;
            } else {
                // The remaining exits run as part of the same unwinding, so the
                // edge that resumes the chain stays exceptional. Publishing it
                // as a normal edge would lose the in-flight completion here and
                // let a later exit's own class stand in for the class this hop
                // arrived with.
                self.session.add_target_edge(
                    builder,
                    exceptional,
                    EdgeTarget::exceptional(invokes[index + 1]),
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn match_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        _next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let subjects = children_by_field_name(node, "subject");
        let boundary = self.session.add_node_point(builder, node, Vec::new())?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unsupported,
            "pattern selection, guards, and case binding are not lowered",
        )?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            "class-pattern and mapping-pattern protocol calls require runtime refinement",
        )?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            "pattern protocol and guard failures are not lowered",
        )?;
        self.schedule_expressions(
            builder,
            entry,
            &subjects,
            EdgeTarget::normal(boundary),
            scope,
            stack,
        )
    }

    fn yield_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let values = runtime_expression_children(node);
        let boundary = if values.is_empty() {
            record_source_point(
                &mut self.session,
                builder,
                node,
                entry,
                self.structural_node_index,
            )?;
            entry
        } else {
            source_point(
                &mut self.session,
                builder,
                node,
                Vec::new(),
                self.structural_node_index,
            )?
        };
        if let Some(value_node) = values.first() {
            let value = self.expression_value(
                builder,
                *value_node,
                self.expression_value_kind(*value_node),
            )?;
            self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Value(value),
                SemanticCapability::Calls,
                SemanticGapKind::Unknown,
                "yielded value is transferred to the generator's caller; resumption is not lowered",
            )?;
        }
        // A normal resumption continues after the yield; abrupt and absent
        // resumption remain open through the retained gaps.
        self.session.add_partial_generator_normal_continuation(
            builder,
            boundary,
            next,
            "yield, yield-from delegation, send, throw, and generator resumption are not lowered",
        )?;
        // An abrupt resumption (`throw` or `close`) raises at the yield.
        // With no handler or cleanup to enter, it leaves the procedure
        // without running more of its code.
        let discharge = if builder.throw_exits_procedure(scope)? {
            SemanticGapDischarge::NonRejoiningExceptionalExit
        } else {
            SemanticGapDischarge::None
        };
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unsupported,
            discharge,
            "abrupt generator resumption (throw or close) at a yield is not lowered",
        )?;
        if has_direct_token(node, "from") {
            self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "yield-from iterator protocol operations are not represented as call sites",
            )?;
        }
        if values.is_empty() {
            Ok(())
        } else {
            self.schedule_expressions(
                builder,
                entry,
                &values,
                EdgeTarget::normal(boundary),
                scope,
                stack,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        if let Some(proof) = self.dict_items.calls.get(&node.id()).copied() {
            let _result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
            let evaluations = [proof.receiver];
            return self.schedule_expressions(builder, entry, &evaluations, next, scope, stack);
        }
        let function = required_field(node, "function")?;
        let mut local_list = self.local_list_calls.get(&node.id()).copied();
        if local_list.is_some_and(|proof| !self.local_list_allocations.contains_key(&proof.literal))
        {
            // The work scheduler ordinarily emits the preceding literal first.
            // If that ordering ever changes, decline the entire remaining proof
            // rather than failing the procedure or trusting indexed accesses
            // across an ordinary, unmodeled call.
            self.local_list_calls.clear();
            self.local_list_reads.clear();
            self.local_list_writes.clear();
            local_list = None;
        }
        let arguments = call_arguments(node);
        // A no-return annotation imported from another module is not a file-local proof.
        // Selected ICFG resolution may remove the normal transfer later.
        let invoke = source_point(
            &mut self.session,
            builder,
            node,
            Vec::new(),
            self.structural_node_index,
        )?;
        let normal = self.session.add_node_point(builder, node, Vec::new())?;
        let exceptional = self.session.add_node_point(builder, node, Vec::new())?;
        let callee = self.expression_value(builder, function, SemanticValueKind::Callable)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let thrown = self.value(builder, invoke, SemanticValueKind::Exception)?;
        let receiver_node = python_call_receiver(function);
        let module_receiver = receiver_node
            .map(|receiver| self.imported_module_namespace(builder, receiver))
            .transpose()?
            .unwrap_or(false);
        let module_class_name = if function.kind() == "identifier"
            && self.module_class_fallback_allowed(builder, function)?
        {
            node_text(self.prepared.source(), function)
        } else {
            None
        };
        let module_class_definition =
            module_class_name.and_then(|name| match self.module_bindings.get(name) {
                Some(PythonModuleBinding::Class(definition)) => Some(*definition),
                _ => None,
            });
        let class_definition = module_class_definition;
        let class_call = class_definition.is_some();
        let uncertain_nested_class_call = !class_call
            && python_attribute_names_nested_class_through_current_receiver_bounded(
                self.prepared.source(),
                function,
            );
        let class_like_call = class_call || uncertain_nested_class_call;
        let constructor = class_definition
            .filter(|definition| {
                definition
                    .child_by_field_name("name")
                    .and_then(|name| node_text(self.prepared.source(), name))
                    .is_some_and(|name| self.proven_instance_fields.contains_key(name))
            })
            .and_then(|definition| self.class_constructors.get(&definition.id()))
            .copied();
        let qualifier = if module_receiver {
            None
        } else if let Some(receiver) = receiver_node
            && receiver.kind() == "identifier"
            && self.module_class_fallback_allowed(builder, receiver)?
        {
            Some(self.expression_value(builder, receiver, self.expression_value_kind(receiver))?)
        } else {
            None
        };
        let receiver = if qualifier.is_some() || class_like_call {
            None
        } else {
            receiver_node
                .map(|receiver| {
                    self.expression_value(builder, receiver, self.expression_value_kind(receiver))
                })
                .transpose()?
        };
        let callable_kind = if let Some(qualifier) = qualifier {
            CallableReferenceKind::TypeQualifiedMethod { qualifier }
        } else if module_receiver {
            CallableReferenceKind::ModuleQualified {
                qualifier: receiver.expect("module-qualified calls retain their namespace value"),
            }
        } else if class_like_call {
            CallableReferenceKind::Function
        } else if receiver.is_some() {
            CallableReferenceKind::BoundMethod
        } else {
            CallableReferenceKind::Function
        };
        let resolution = constructor
            .map(|target| CallableTargetResolution::Proven(CallableTarget::Local(target)))
            .unwrap_or(CallableTargetResolution::Unknown);
        let metadata = self.metadata(invoke)?;
        self.append_effect(
            builder,
            invoke,
            SemanticEffect::CallableReference {
                result: callee,
                callable: CallableValue {
                    kind: callable_kind,
                    targets: resolution.clone(),
                    target_evidence: metadata.evidence,
                    bound_receiver: if module_receiver || class_like_call {
                        None
                    } else {
                        receiver
                    },
                    environment: None,
                },
            },
        )?;

        let argument_values = arguments
            .iter()
            .map(
                |argument| -> Result<SemanticCallArgument, PythonLoweringError> {
                    let value_node = python_argument_value_node(*argument);
                    let value = self.expression_value(
                        builder,
                        value_node,
                        self.expression_value_kind(value_node),
                    )?;
                    let value = if let Some(aggregate) = python_aggregate_literal(value_node) {
                        let metadata = self.value_mapping(builder, value_node)?;
                        let argument_value = self.session.add_value_with_metadata(
                            builder,
                            metadata,
                            SemanticValueKind::Temporary,
                        )?;
                        let previous = self
                            .call_argument_materializations
                            .insert(aggregate.id(), argument_value);
                        assert!(
                            previous.is_none(),
                            "one aggregate expression cannot materialize two call arguments"
                        );
                        argument_value
                    } else {
                        value
                    };
                    let expansion = match argument.kind() {
                        "list_splat" => CallArgumentExpansion::Spread(ArgumentDomain::Positional),
                        "dictionary_splat" => {
                            CallArgumentExpansion::Spread(ArgumentDomain::Keyword)
                        }
                        "keyword_argument" => {
                            CallArgumentExpansion::Direct(ArgumentDomain::Keyword)
                        }
                        _ => CallArgumentExpansion::Direct(ArgumentDomain::Positional),
                    };
                    if argument.kind() == "keyword_argument" {
                        let name = argument
                            .child_by_field_name("name")
                            .and_then(|name| node_text(self.prepared.source(), name))
                            .ok_or_else(|| {
                                PythonLoweringError::Invalid(
                                    "Python keyword argument is missing its structured name".into(),
                                )
                            })?;
                        Ok(SemanticCallArgument::keyword(value, name))
                    } else {
                        Ok(SemanticCallArgument {
                            value,
                            expansion,
                            keyword: None,
                        })
                    }
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        if class_like_call {
            self.add_structurally_rejected_container_allocation(
                builder,
                invoke,
                result,
                AllocationKind::Object,
            )?;
        }
        let scaffold = CallSiteScaffold {
            point: invoke,
            callee,
            receiver,
            member_selection: None,
            arguments: argument_values.into_boxed_slice(),
            normal_results: Box::new([]),
            result: Some(result),
            thrown: Some(thrown),
            declared_targets: resolution.clone(),
            normal_continuation: normal,
            exceptional_continuation: exceptional,
        };
        let call_site = if let Some(proof) = local_list {
            let allocation = self.local_list_allocations[&proof.literal];
            let (form, builtin) = match proof.call {
                LocalListCall::Append { index } => (
                    ClosedCallTransferForm::StoreArgument {
                        slot: u32::try_from(index).expect("list proof bounds its slots"),
                    },
                    ClosedCallBuiltin::PythonListAppend,
                ),
                LocalListCall::Pop { index, length } => (
                    ClosedCallTransferForm::RemoveSlot {
                        slot: u32::try_from(index).expect("list proof bounds its slots"),
                        len: u32::try_from(length).expect("list proof bounds its length"),
                    },
                    ClosedCallBuiltin::PythonListPop,
                ),
            };
            self.session
                .add_certified_call_site(builder, scaffold, form, allocation, builtin)?
        } else {
            self.session.add_call_site(builder, scaffold)?
        };
        self.session
            .add_target_edge(builder, invoke, EdgeTarget::normal(normal))?;
        self.session.add_target_edge(builder, normal, next)?;
        self.session
            .add_target_edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        // The closed transfer proves local effects, not a declaration target.
        // Keep the ordinary unresolved-callable evidence for artifact validation
        // and for consumers that do not discharge this call's transfer.
        self.session.add_dispatch_resolution_gaps(
            builder,
            invoke,
            callee,
            call_site,
            &resolution,
        )?;

        // A resolver lookup names declarations, but a parameter,
        // comprehension target, or assignment supplies the callable value at
        // runtime. Keep that competing target explicit so the shared static
        // resolver discharge cannot incorrectly close the call (#1993).
        let ambiguous_target = function.kind() == "identifier"
            && node_text(self.prepared.source(), function).is_some_and(|name| {
                self.bindings
                    .has_runtime_callable_binding_at(name, function)
            });

        if local_list.is_none() {
            let detail = if receiver.is_some() {
                "attribute dispatch may use descriptors, dynamic attribute lookup, or runtime mutation; complete target coverage requires value and type refinement"
            } else {
                "callable names may be rebound through globals, closures, or local assignment; complete target coverage requires lexical and value-flow refinement"
            };
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::DynamicDispatch,
                if ambiguous_target {
                    SemanticGapKind::Ambiguous
                } else {
                    SemanticGapKind::Unknown
                },
                detail,
            )?;
        }
        // The call can read any local of this frame without receiving it as
        // an argument, so its result and effects are open, and so is every
        // account of which reads observe a local: the gap names the invoke
        // point, not the call site, because a call-site gap only refines the
        // call's own target and result and cannot hide another read. It is
        // still scoped to this point: in a function body the call cannot
        // rebind a local, and `body_rebinds_locals_dynamically` opens the
        // whole procedure where it can.
        if function.kind() == "identifier"
            && node_text(self.prepared.source(), function).is_some_and(reads_calling_frame)
        {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::Point,
                SemanticCapability::LocalFlow,
                SemanticGapKind::Unsupported,
                "locals(), vars(), dir(), eval and exec can read a local of the calling frame that no argument passes",
            )?;
        }

        let mut evaluations = Vec::with_capacity(arguments.len() + 1);
        if local_list.is_some() {
            // Exact builtin method lookup has no user-defined descriptor; the
            // receiver is still evaluated before every actual argument.
            evaluations.push(receiver_node.expect("certified list call has a receiver"));
        } else if function.kind() != "identifier"
            || (ambiguous_target
                && self.local_lambda_targets.is_some()
                && node_text(self.prepared.source(), function).is_some_and(|name| {
                    self.bindings.name_resolution_at(name, function)
                        == PythonLexicalNameResolution::Local
                }))
        {
            evaluations.push(function);
        }
        evaluations.extend(arguments);
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(invoke),
            scope,
            stack,
        )
    }

    fn await_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let awaited_node = first_named_child(node);
        let awaited = awaited_node
            .map(|awaited_node| {
                let kind = self.expression_value_kind(awaited_node);
                self.expression_value(builder, awaited_node, kind)
            })
            .transpose()?;
        let result = self.expression_value(builder, node, SemanticValueKind::AwaitResult)?;
        let AwaitScaffold {
            suspend,
            normal_resume: normal,
            exceptional_resume: exceptional,
        } = self
            .session
            .add_await_scaffold(builder, awaited, result, |session, builder| {
                session.add_node_mapping(builder, node)
            })?;
        // Only `await f(...)` lowered as a call site can be a direct await
        // whose callee body the analysis enters at this resume (#18156); the
        // call binding opens every other callee's awaited result. Awaiting
        // any other operand, a builtin lowered without a call site included,
        // runs a stored or shared coroutine or an arbitrary awaitable's
        // `__await__` that is not lowered here, so its result stays open.
        if awaited_node.is_none_or(|awaited_node| !self.lowers_to_call_site(awaited_node)) {
            self.session.record_gap(
                builder,
                normal,
                SemanticGapSubject::Value(result),
                SemanticCapability::AsyncSuspendResume,
                SemanticGapKind::Unsupported,
                "awaiting a value other than a direct call result is not lowered",
            )?;
        }
        self.session.add_target_edge(builder, normal, next)?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        if let Some(awaited_node) = awaited_node {
            stack.push(Work::Expression {
                node: awaited_node,
                entry,
                next: EdgeTarget::normal(suspend),
                scope,
            });
        } else {
            self.session
                .add_target_edge(builder, entry, EdgeTarget::normal(suspend))?;
        }
        Ok(())
    }

    fn callable_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), PythonLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let metadata = self.metadata(entry)?;
        let targets = self
            .local_lambda_targets
            .and_then(|targets| targets.get(&node.id()))
            .map_or(CallableTargetResolution::Unknown, |&target| {
                CallableTargetResolution::Proven(CallableTarget::Local(target))
            });
        let callable = CallableValue {
            kind: CallableReferenceKind::Lambda,
            targets: targets.clone(),
            target_evidence: metadata.evidence,
            bound_receiver: None,
            environment: None,
        };
        self.append_effect(
            builder,
            entry,
            SemanticEffect::CallableCreation { result, callable },
        )?;
        if targets == CallableTargetResolution::Unknown {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Value(result),
                SemanticCapability::CallableReferences,
                SemanticGapKind::Unknown,
                "lambda creation is outside the supported local callable inventory",
            )?;
        }
        self.session.add_target_edge(builder, entry, next)
    }

    /// Lower the abort edge of a Python runtime operation that can raise
    /// implicitly.
    ///
    /// Python raises from ordinary evaluation -- an attribute or subscript
    /// read, an operator, a literal construction, or an unpacking boundary --
    /// and the raise transfers into the enclosing structured completion route
    /// exactly like an explicit `raise` or a call's exceptional continuation.
    /// `route` threads the abort through every enclosing cleanup region, a
    /// `with` statement's implicit `__exit__` chain among them, to the handler
    /// dispatcher, or to the exceptional exit when this procedure has no
    /// matching handler. The modeled edge is why an adapter-published
    /// implicit-exception gap is no longer needed here: the route, not a
    /// discharge, answers whether the abort can carry a store.
    ///
    /// The edge leaves `operation`, the point that carries the operation's own
    /// effect, so every value its operands established is already live on the
    /// abort path. The failing operation's exception object is a fresh value
    /// this adapter does not type, and the value-level effects the operation
    /// may still perform -- descriptor invocation, operator dispatch -- stay
    /// covered by the `Value`-subject claim the caller publishes beside it.
    ///
    /// A truth test and a comparison take the same route (#3528). They used to
    /// publish only the `Point`-scoped "not lowered" claim, and that claim
    /// carries `ReturnTransfer` impact, so every caller's matched exceptional
    /// return became unproven and partial: no procedure with a conditional
    /// could be a complete callee, recursive or not.
    fn implicit_abort_route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let Some(route) = builder
            .resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
        else {
            return Err(PythonLoweringError::Invalid(
                "implicit abort has no matching structured continuation".into(),
            ));
        };
        self.route_implicit_abort(builder, node, operation, &route, stack)
    }

    fn unproven_implicit_abort_route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        reason: &str,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let Some(route) = builder
            .resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
        else {
            return Err(PythonLoweringError::Invalid(
                "implicit abort has no matching structured continuation".into(),
            ));
        };
        let binder = self
            .catch_binders
            .get(&route.destination().target())
            .copied();
        let abort = self.session.add_node_point(builder, node, Vec::new())?;
        if let Some(binder) = binder {
            let thrown = self.value(builder, abort, SemanticValueKind::Exception)?;
            self.append_effect(
                builder,
                abort,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: thrown,
                    target: binder,
                },
            )?;
        }
        self.session.add_unproven_target_edge(
            builder,
            operation,
            abort,
            ControlEdgeKind::Exceptional,
            SemanticCapability::ExceptionalControlFlow,
            reason,
        )?;
        self.route(builder, abort, &route, stack)
    }

    fn unbound_local_abort_route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
        force_uncaught: bool,
    ) -> Result<(), PythonLoweringError> {
        let Some(route) = builder
            .resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
        else {
            return Err(PythonLoweringError::Invalid(
                "unbound-local abort has no matching structured continuation".into(),
            ));
        };
        // An uncaught failure terminates this path. The shared initialization
        // query removes the unbound state from normal successors, so an extra
        // exit edge is only needed when a handler or cleanup consumes it.
        if !force_uncaught
            && !self
                .local_exception_dispatchers
                .contains(&route.destination().target())
            && builder.cleanup_regions(&route).next().is_none()
        {
            return Ok(());
        }
        let dispatcher = route.destination().target();
        let local_handler = self.unbound_local_handlers.get(&dispatcher).copied();
        // Only a clause the adapter proved matches a local-read failure binds
        // its exception object. Every other enclosing handler selection still
        // sees the failure and lets it unwind through its own unmatched
        // exceptional route, but it must not gain a value-flow alternative
        // into its binder: that would make the binder's definition ambiguous
        // and cost every member read through it its exact access path
        // (`exception-catch-positive`, #5131).
        let binder = local_handler.and(self.catch_binders.get(&dispatcher).copied());
        let routed = match local_handler {
            Some(handler) => route.redirect(handler, ControlEdgeKind::SwitchCase),
            None => route,
        };
        self.route_implicit_abort_with_binder(builder, node, operation, &routed, binder, stack)
    }

    fn route_implicit_abort(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        route: &CompletionRoute,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let binder = self
            .catch_binders
            .get(&route.destination().target())
            .copied();
        self.route_implicit_abort_with_binder(builder, node, operation, route, binder, stack)
    }

    /// Route one implicit abort through the enclosing structured completion.
    ///
    /// `binder`, when present, is the handler binding the failing operation's
    /// exception object reaches on this route. The caller decides it: an
    /// ordinary implicit abort binds whatever handler the route's destination
    /// selects, while a local read only binds a handler proven to match its
    /// `NameError`/`UnboundLocalError` failure.
    fn route_implicit_abort_with_binder(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        route: &CompletionRoute,
        binder: Option<ValueId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let abort = self.session.add_node_point(builder, node, Vec::new())?;
        if let Some(binder) = binder {
            let thrown = self.value(builder, abort, SemanticValueKind::Exception)?;
            self.append_effect(
                builder,
                abort,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: thrown,
                    target: binder,
                },
            )?;
        }
        self.session
            .add_target_edge(builder, operation, EdgeTarget::exceptional(abort))?;
        self.route(builder, abort, route, stack)
    }

    /// Publish the two claims an unresolved attribute or subscript read makes.
    ///
    /// The abort edge is a lowered route into the enclosing completion, so a
    /// `with` statement's implicit `__exit__` chain and a `finally` body run on
    /// it exactly as they do for a call's exceptional continuation. Publishing
    /// only a `Point`-subject implicit-exception gap instead left the abort
    /// unmodeled, and the shared discharge then opened every traced value in a
    /// procedure whose abort paths run user code: any `with` body that read an
    /// attribute reported the resource it manages as leaked (#3410).
    ///
    /// A read that abandons control never performs its load, so the claims get
    /// a point of their own ahead of the read's load point. Sharing one point
    /// between the claims and the `MemoryLoad` effect would give the load an
    /// abandoning successor, and the flow graph publishes a point's
    /// observations on every outgoing edge: the same read would be reported
    /// twice, once for the normal continuation and once for the abandon
    /// (#3410).
    ///
    /// The value-level claim -- that a descriptor or special method may
    /// produce this value -- keeps its own `Value` subject, and is discharged
    /// only when the same value is a call's callee whose target the plan
    /// resolved.
    fn unresolved_member_read_claims(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        result: ValueId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, PythonLoweringError> {
        let claims = self.session.add_node_point(builder, node, Vec::new())?;
        self.implicit_abort_route(builder, node, claims, scope, stack)?;
        self.session.record_gap(
            builder,
            claims,
            SemanticGapSubject::Value(result),
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            "descriptor or special-method invocation requires type refinement",
        )?;
        Ok(claims)
    }

    /// The same two claims for a read that does perform a load.
    ///
    /// The value-level claim is then answerable: a reviewed runtime model that
    /// publishes this container states what its keyed access produces, so the
    /// claim carries the discharge that lets such a model retire it. Nothing
    /// else retires it, and an inactive or absent model leaves it open exactly
    /// as before.
    fn loaded_member_read_claims(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        result: ValueId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, PythonLoweringError> {
        let claims = self.session.add_node_point(builder, node, Vec::new())?;
        self.implicit_abort_route(builder, node, claims, scope, stack)?;
        if self.fresh_dictionary_keys.contains_key(&node.id()) {
            return Ok(claims);
        }
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            claims,
            SemanticGapSubject::Value(result),
            SemanticCapability::Calls,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unknown,
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::RuntimeReadBehavior,
            "descriptor or special-method invocation requires type refinement",
        )?;
        Ok(claims)
    }

    fn unhandled_control_syntax(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        _next: EdgeTarget,
    ) -> Result<(), PythonLoweringError> {
        self.session
            .add_unhandled_control_syntax_gap(builder, entry, node.kind())
            .map(|_| ())
    }

    fn schedule_statements(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.session.add_node_point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |_, node, entry, next, scope| Work::Statement {
                node,
                entry,
                next,
                scope,
            },
        );
        Ok(())
    }

    fn schedule_expressions(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.session.add_node_point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |_, node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
            },
        );
        Ok(())
    }

    fn abrupt(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        kind: CompletionKind,
        label: Option<&str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let Some(route) =
            builder.resolve_completion(scope, &CompletionRequest::new(kind, label))?
        else {
            if matches!(
                kind,
                CompletionKind::Break | CompletionKind::Continue | CompletionKind::Yield
            ) {
                let capability = if kind == CompletionKind::Yield {
                    SemanticCapability::GeneratorSuspension
                } else {
                    SemanticCapability::NormalControlFlow
                };
                self.session
                    .add_unmatched_completion_gap(builder, from, kind, capability)?;
                return Ok(());
            }
            return Err(PythonLoweringError::Invalid(format!(
                "{} completion has no matching structured continuation",
                kind.label()
            )));
        };
        self.route(builder, from, &route, stack)
    }

    fn abrupt_throw(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        value: ValueId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let Some((route, effect)) =
            brokk_bifrost_analysis::analyzer::semantic::cfg::resolve_abrupt_throw(
                builder,
                scope,
                value,
                &self.catch_binders,
            )?
        else {
            return Err(PythonLoweringError::Invalid(
                "throw completion has no matching structured continuation".into(),
            ));
        };
        if let Some(effect) = effect {
            self.append_effect(builder, from, effect)?;
        }
        self.route(builder, from, &route, stack)
    }

    fn route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        route: &CompletionRoute,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PythonLoweringError> {
        let mut plan = CleanupRoutePlanner::new(route);
        while let Some(step) = plan.next(
            builder,
            &mut self.session,
            &self.cleanups,
            |region| region.id,
            |region| region.body.source_node(),
        )? {
            match step.region.body {
                CleanupBody::Statement(body) => {
                    let statement_next =
                        self.session.cleanup_next_target(builder, body, step.next)?;
                    stack.push(Work::Statement {
                        node: body,
                        entry: step.entry,
                        next: statement_next,
                        scope: step.region.outer_scope,
                    });
                }
                CleanupBody::Unbind { value, .. } => {
                    self.append_effect(
                        builder,
                        step.entry,
                        SemanticEffect::ValueUse {
                            kind: ValueUseKind::Unbind,
                            value,
                        },
                    )?;
                    self.session
                        .add_target_edge(builder, step.entry, step.next)?;
                }
                CleanupBody::WithStatement { node, after } => {
                    // `__exit__` receives the in-flight exception and may
                    // suppress it by returning a true value; control then
                    // resumes after the `with`. A return, break or continue
                    // passes no exception, and the exit's result is ignored.
                    let suppression_resume = (route.destination().edge_kind()
                        == ControlEdgeKind::Exceptional)
                        .then_some(after);
                    self.lower_implicit_context_manager_exits(
                        builder,
                        node,
                        suppression_resume,
                        step,
                        stack,
                    )?;
                }
            }
        }
        self.session.add_target_edge(builder, from, plan.target())
    }

    fn value_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<PointMetadata, PythonLoweringError> {
        let anchor = source_anchor(node, 0).map_err(PythonLoweringError::Invalid)?;
        let ast_identity = Self::value_structural_identity(self.structural_node_index, node);
        self.session.add_mapping_with_ast_identity(
            builder,
            anchor,
            SourceMappingKind::Exact,
            ast_identity,
        )
    }

    /// The structural fact that represents this value's own source occurrence.
    ///
    /// Almost every admitted node is its own fact. A keyed process-input read
    /// is the exception: a subscript expression has no subscript fact, so its
    /// load is represented by the base of its access chain. Publishing that
    /// seed identity here keeps the identity on the load itself, where local
    /// initialization preserves it, instead of requiring the consumer to
    /// re-derive it from the container occurrence.
    fn value_structural_identity(
        index: Option<&StructuralNodeIndex>,
        node: Node<'tree>,
    ) -> Option<StructuralNodeIdentity> {
        let index = index?;
        index.identity(node).or_else(|| {
            python_runtime_keyed_access_seed(node).and_then(|seed| index.identity(seed))
        })
    }

    fn metadata(&self, point: ProgramPointId) -> Result<PointMetadata, PythonLoweringError> {
        self.session.metadata(point)
    }

    fn value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: SemanticValueKind,
    ) -> Result<ValueId, PythonLoweringError> {
        self.session.add_value(builder, point, kind)
    }

    fn publish_none_return(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
    ) -> Result<(), PythonLoweringError> {
        let source = self.value(builder, point, SemanticValueKind::Null)?;
        self.publish_return(builder, point, source)
    }

    fn publish_return(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        source: ValueId,
    ) -> Result<(), PythonLoweringError> {
        let value = self.value(builder, point, SemanticValueKind::Return)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Return,
                source,
                target: value,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ProcedureReturn { value: Some(value) },
        )
    }

    fn append_effect(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        effect: SemanticEffect,
    ) -> Result<(), PythonLoweringError> {
        self.session.append_effect(builder, point, effect)
    }
}

struct PreciseExceptBinding {
    value: ValueId,
    name: Box<str>,
    class_name: Box<str>,
    fields: HashSet<Box<str>>,
}

fn direct_raise_identifier<'tree>(body: Node<'tree>) -> Option<Node<'tree>> {
    let raises = named_children(body)
        .into_iter()
        .filter(|child| child.kind() == "raise_statement")
        .collect::<Vec<_>>();
    let [raise] = raises.as_slice() else {
        return None;
    };
    let values = runtime_expression_children(*raise);
    let [value] = values.as_slice() else {
        return None;
    };
    (value.kind() == "identifier").then_some(*value)
}

// A private handler may bind precisely only when no other operation in the
// try body can deliver a different exception to its dispatcher.
fn private_single_raise(body: Node<'_>, raised: Node<'_>) -> bool {
    let statements: Vec<_> = named_children(body)
        .into_iter()
        .filter(|child| child.kind() != "comment")
        .collect();
    let [statement] = statements.as_slice() else {
        return false;
    };
    if statement.kind() != "raise_statement"
        || statement.child_by_field_name("cause").is_some()
        || has_direct_token(*statement, "from")
    {
        return false;
    }
    let operands = runtime_expression_children(*statement);
    matches!(operands.as_slice(), [value] if value.id() == raised.id() && value.kind() == "identifier")
}

fn except_alias(clause: Node<'_>) -> Option<Node<'_>> {
    if let Some(alias) = clause.child_by_field_name("alias") {
        return Some(alias);
    }
    let values = children_by_field_name(clause, "value");
    let [value] = values.as_slice() else {
        return None;
    };
    if value.kind() != "as_pattern" {
        return None;
    }
    as_pattern_binder(value.child_by_field_name("alias")?)
}

fn precise_except_shape<'tree>(clause: Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
    if has_direct_token(clause, "*") {
        return None;
    }
    let values = children_by_field_name(clause, "value");
    let [value] = values.as_slice() else {
        return None;
    };
    let (type_node, alias) = if value.kind() == "as_pattern" {
        let alias = value.child_by_field_name("alias")?;
        let type_node = named_children(*value)
            .into_iter()
            .find(|child| child.id() != alias.id())?;
        let binder = as_pattern_binder(alias)?;
        (type_node, binder)
    } else {
        let alias = clause.child_by_field_name("alias")?;
        (*value, alias)
    };
    (type_node.kind() == "identifier" && alias.kind() == "identifier").then_some((type_node, alias))
}

/// Whether an `except` clause's types are a bare clause, a name, or a tuple
/// of names, whose evaluation reads bindings and runs no user code. An
/// attribute type can reach a module or metaclass `__getattr__`.
fn except_types_are_names(clause: Node<'_>) -> bool {
    if has_direct_token(clause, "*") {
        return false;
    }
    children_by_field_name(clause, "value").iter().all(|value| {
        let type_node = if value.kind() == "as_pattern" {
            let Some(alias) = value.child_by_field_name("alias") else {
                return false;
            };
            let Some(type_node) = named_children(*value)
                .into_iter()
                .find(|child| child.id() != alias.id())
            else {
                return false;
            };
            type_node
        } else {
            *value
        };
        match type_node.kind() {
            "identifier" => true,
            "tuple" | "parenthesized_expression" => named_children(type_node)
                .iter()
                .all(|element| element.kind() == "identifier"),
            _ => false,
        }
    })
}

/// Whether the handlers of the dispatcher `dispatcher` catch every exception,
/// for the guarded-path analysis.
///
/// A bare `except:` catches every exception, and so does a clause naming a
/// single unshadowed `BaseException`. A tuple of types is not exhaustive even
/// when it contains `BaseException`: Python evaluates the whole tuple before
/// it selects a handler, so an undefined member (`missing_name`) or a
/// non-class member (`None`) raises there and the handler is never entered.
/// `except*` splits an exception group and leaves its remainder unmodeled, so
/// it is never exhaustive here. Any other clause type, including `Exception`,
/// leaves `BaseException`-only subclasses such as `KeyboardInterrupt` and
/// `SystemExit` able to propagate.
///
/// A catch-all clause only makes the dispatcher exhaustive when every earlier
/// clause is safe to evaluate: a lookup of a single unshadowed builtin
/// exception class, or a flat tuple of such names. An earlier clause whose
/// type expression can raise (`except missing_name:` raises NameError, an
/// attribute path can run user code, a call can raise) skips the catch-all and
/// lets the exception propagate.
pub(crate) fn dispatcher_handlers_are_exhaustive(
    analyzer: &dyn IAnalyzer,
    _file: &ProjectFile,
    syntax: &PreparedSyntaxTree,
    semantics: &ProcedureSemantics,
    dispatcher: ProgramPointId,
) -> bool {
    let Some(python) = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        PythonAnalyzer,
    >(analyzer) else {
        return false;
    };
    let Some(statement) = exact_dispatcher_node(semantics, syntax, dispatcher) else {
        return false;
    };
    if statement.kind() != "try_statement" || statement.has_error() {
        return false;
    }
    let mut cursor = statement.walk();
    let clauses = statement
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "except_clause")
        .collect::<Vec<_>>();
    let Some(catch_all) = clauses
        .iter()
        .position(|clause| except_clause_catches_everything(python, syntax, *clause))
    else {
        return false;
    };
    clauses[..catch_all]
        .iter()
        .all(|clause| except_clause_evaluation_is_safe(python, syntax, *clause))
}

fn except_clause_catches_everything(
    python: &PythonAnalyzer,
    syntax: &PreparedSyntaxTree,
    clause: Node<'_>,
) -> bool {
    if has_direct_token(clause, "*") {
        return false;
    }
    let values = children_by_field_name(clause, "value");
    let [value] = values.as_slice() else {
        // A bare `except:` has no type expression and catches every
        // exception. Any other clause evaluates its whole type expression
        // before selecting a handler, so a tuple whose members are undefined
        // or not classes raises there and never enters the handler.
        return values.is_empty();
    };
    let Some(type_node) = except_type_node(*value) else {
        return false;
    };
    type_node.kind() == "identifier"
        && syntax.source().get(type_node.byte_range()) == Some("BaseException")
        && super::type_flow::indexed_builtin_is_unshadowed(python, type_node, syntax) == Some(true)
}

/// The type expression of an `except` clause's value, with an `as` target
/// removed. A bare `except:` and an `except*` clause have no such value.
fn except_type_node(value: Node<'_>) -> Option<Node<'_>> {
    if value.kind() == "as_pattern" {
        let alias = value.child_by_field_name("alias")?;
        named_children(value)
            .into_iter()
            .find(|child| child.id() != alias.id())
    } else {
        Some(value)
    }
}

/// Whether evaluating one `except` clause's type expression cannot raise.
///
/// A later catch-all is only reached when every earlier clause's expression
/// evaluates successfully. A single unshadowed builtin exception class, or a
/// flat tuple of such names, is always bound and valid to match. An attribute
/// path can run user code, a call can raise, and an unresolved or user name
/// can raise NameError or is not an exception class; each of those can skip
/// the catch-all and let the exception propagate. CPython requires every
/// direct member of the tuple to be an exception class, so a nested tuple
/// raises TypeError while matching.
fn except_clause_evaluation_is_safe(
    python: &PythonAnalyzer,
    syntax: &PreparedSyntaxTree,
    clause: Node<'_>,
) -> bool {
    if has_direct_token(clause, "*") {
        return false;
    }
    let values = children_by_field_name(clause, "value");
    let [value] = values.as_slice() else {
        return false;
    };
    let Some(type_root) = except_type_node(*value) else {
        return false;
    };
    match type_root.kind() {
        "identifier" => builtin_exception_identifier(python, syntax, type_root),
        "tuple" => named_children(type_root).into_iter().all(|element| {
            element.kind() == "identifier" && builtin_exception_identifier(python, syntax, element)
        }),
        _ => false,
    }
}

/// Whether `node` is an identifier naming an unshadowed builtin exception
/// class, whose lookup and matching cannot raise.
fn builtin_exception_identifier(
    python: &PythonAnalyzer,
    syntax: &PreparedSyntaxTree,
    node: Node<'_>,
) -> bool {
    syntax.source().get(node.byte_range()).is_some_and(|name| {
        brokk_bifrost_python::exception_identity::python_builtin_exception_name(name).is_some()
    }) && super::type_flow::indexed_builtin_is_unshadowed(python, node, syntax) == Some(true)
}

/// The `as_pattern` binder of an `as` target, unwrapped to the bound name.
///
/// A pattern target wraps its single binding, so matching on the wrapper's
/// named children keeps the answer structural instead of reading source text.
fn as_pattern_binder(alias: Node<'_>) -> Option<Node<'_>> {
    if alias.kind() != "as_pattern_target" {
        return Some(alias);
    }
    let children = named_children(alias);
    let [binder] = children.as_slice() else {
        return None;
    };
    Some(*binder)
}

/// The context manager items of a `with` statement, in declaration order.
fn with_items(node: Node<'_>) -> Result<Vec<Node<'_>>, PythonLoweringError> {
    assert_eq!(
        node.kind(),
        "with_statement",
        "only a with statement declares a context manager list"
    );
    let clause = named_children(node)
        .into_iter()
        .find(|child| child.kind() == "with_clause")
        .ok_or_else(|| missing_field(node, "with clause"))?;
    Ok(named_children(clause)
        .into_iter()
        .filter(|child| child.kind() == "with_item")
        .collect())
}

/// The evaluated context manager and the optional `as` binder of one item.
fn with_item_parts<'tree>(
    item: Node<'tree>,
) -> Result<(Node<'tree>, Option<Node<'tree>>), PythonLoweringError> {
    assert_eq!(
        item.kind(),
        "with_item",
        "only a with item declares a context manager and its optional binder"
    );
    let value = required_field(item, "value")?;
    if value.kind() != "as_pattern" {
        return Ok((value, None));
    }

    let alias = value.child_by_field_name("alias");
    let context = named_children(value)
        .into_iter()
        .find(|child| alias.is_none_or(|alias| alias.id() != child.id()))
        .ok_or_else(|| missing_field(value, "context expression"))?;
    Ok((context, alias.and_then(as_pattern_binder)))
}

#[derive(Clone)]
enum PythonProvenConstant {
    Int(i128),
    Str(Arc<str>),
}

/// Syntax facts for one callable's exact constant proofs.
///
/// The inventory uses source spellings, not Python runtime names. The scan
/// refuses the proof if any spelling (including parameters, later writes and
/// nested scopes) could alias another after NFKC normalization or class-private
/// mangling. It also records the first `match_statement` in the callable's own
/// execution scope, because a direct capture may bind a name without a binding
/// token. Nested callable and class bodies are separate scopes for the match.
#[derive(Clone, Copy)]
struct PythonConstantLocalSyntax {
    names_safe: bool,
    first_match: Option<usize>,
}

fn python_constant_local_syntax(callable: Node<'_>, source: &str) -> PythonConstantLocalSyntax {
    let mut ancestor = callable.parent();
    let mut in_class = false;
    while let Some(node) = ancestor {
        if node.kind() == "class_definition" {
            in_class = true;
            break;
        }
        ancestor = node.parent();
    }
    if callable.has_error() {
        return PythonConstantLocalSyntax {
            names_safe: false,
            first_match: None,
        };
    }
    let mut first_match = None;
    let mut stack = vec![(callable, in_class, false)];
    let mut visited = 0usize;
    while let Some((node, in_class, nested_execution)) = stack.pop() {
        visited += 1;
        if visited > 8192 {
            return PythonConstantLocalSyntax {
                names_safe: false,
                first_match: None,
            };
        }
        if node.kind() == "match_statement" && !nested_execution {
            first_match = Some(first_match.map_or(node.start_byte(), |start: usize| {
                start.min(node.start_byte())
            }));
        }
        if node.kind() == "identifier" {
            let Some(name) = node_text(source, node) else {
                return PythonConstantLocalSyntax {
                    names_safe: false,
                    first_match: None,
                };
            };
            if !name.is_ascii() || (in_class && name.starts_with("__") && !name.ends_with("__")) {
                return PythonConstantLocalSyntax {
                    names_safe: false,
                    first_match: None,
                };
            }
        }
        let in_class = in_class || node.kind() == "class_definition";
        let child_is_nested = nested_execution
            || (node.id() != callable.id()
                && matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "lambda"
                ));
        let mut cursor = node.walk();
        stack.extend(
            node.named_children(&mut cursor)
                .map(|child| (child, in_class, child_is_nested)),
        );
    }
    PythonConstantLocalSyntax {
        names_safe: true,
        first_match,
    }
}

fn python_compare_constants(
    left: PythonProvenConstant,
    right: PythonProvenConstant,
    op: &str,
) -> Option<bool> {
    match (left, right, op) {
        (PythonProvenConstant::Int(a), PythonProvenConstant::Int(b), op) => {
            use brokk_bifrost_semantic::analyzer::semantic::constant_eval::{
                Binary as B, Value, evaluate,
            };
            let op = match op {
                "==" => B::Equal,
                "!=" => B::NotEqual,
                "<" => B::Less,
                "<=" => B::LessEqual,
                ">" => B::Greater,
                ">=" => B::GreaterEqual,
                _ => return None,
            };
            let values = HashMap::default();
            match evaluate(
                &mut PythonConstantEvaluator {
                    source: "",
                    values: &values,
                    tree: std::marker::PhantomData,
                },
                PythonConstantNode::Comparison(op, a, b),
            )? {
                Value::Boolean(value) => Some(value),
                _ => None,
            }
        }
        (PythonProvenConstant::Str(a), PythonProvenConstant::Str(b), "in") => {
            Some(b.contains(a.as_ref()))
        }
        (PythonProvenConstant::Str(a), PythonProvenConstant::Str(b), "not in") => {
            Some(!b.contains(a.as_ref()))
        }
        _ => None,
    }
}

/// Only Python's default UTF-8 source encoding is established here. A coding
/// cookie can reinterpret even ASCII bytes. Inspect only leading module comment
/// nodes in the first two physical lines; a BOM without a cookie selects UTF-8.
fn python_default_source_encoding(root: Node<'_>, source: &str) -> bool {
    let mut cursor = root.walk();
    for node in root
        .named_children(&mut cursor)
        .take_while(|node| node.start_position().row < 2)
    {
        if node.kind() != "comment" {
            // Recovery in the header may hide a declaration.
            return node.kind() != "ERROR" && !node.has_error();
        }
        let Some(value) = node_text(source, node) else {
            return false;
        };
        if value.contains("coding:") || value.contains("coding=") {
            return false;
        }
    }
    true
}

/// A successful constant proof has already recursively proved every arithmetic
/// operand builtin and non-throwing. Only nodes in those exact operands are
/// marked; their child evaluation and value flows are still lowered normally.
fn python_record_proven_guard_arithmetic(node: Node<'_>, result: &mut HashSet<usize>) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if matches!(node.kind(), "binary_operator" | "unary_operator") {
            result.insert(node.id());
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
}

#[derive(Clone, Copy)]
enum PythonConstantNode<'tree> {
    Syntax(Node<'tree>),
    Comparison(
        brokk_bifrost_semantic::analyzer::semantic::constant_eval::Binary,
        i128,
        i128,
    ),
    Integer(i128),
}

/// Evaluate builtin integer operations using the shared checked evaluator.
struct PythonConstantEvaluator<'a, 'tree> {
    source: &'a str,
    values: &'a HashMap<Box<str>, PythonProvenConstant>,
    tree: std::marker::PhantomData<Node<'tree>>,
}

impl<'tree> brokk_bifrost_semantic::analyzer::semantic::constant_eval::ConstantLanguage
    for PythonConstantEvaluator<'_, 'tree>
{
    type Node = PythonConstantNode<'tree>;
    type Domain = ();

    fn expression(
        &mut self,
        node: Self::Node,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::constant_eval::Expression<Self::Node, ()>>
    {
        use brokk_bifrost_semantic::analyzer::semantic::constant_eval::{
            Binary as B, Expression as E, Unary as U, Value,
        };
        let node = match node {
            PythonConstantNode::Syntax(node) => node,
            PythonConstantNode::Integer(value) => return Some(E::Value(Value::Integer(value, ()))),
            PythonConstantNode::Comparison(op, left, right) => {
                return Some(E::Binary(
                    op,
                    PythonConstantNode::Integer(left),
                    PythonConstantNode::Integer(right),
                ));
            }
        };
        if node.has_error() || node.end_byte().saturating_sub(node.start_byte()) > 4096 {
            return None;
        }
        Some(match node.kind() {
            "identifier" => {
                let PythonProvenConstant::Int(value) =
                    self.values.get(node_text(self.source, node)?)?
                else {
                    return None;
                };
                E::VariableValue(Value::Integer(*value, ()))
            }
            "integer" => E::Value(Value::Integer(
                i128::try_from(python_integer_literal_value(self.source, node)?).ok()?,
                (),
            )),
            "parenthesized_expression" => {
                E::Inner(PythonConstantNode::Syntax(first_runtime_named_child(node)?))
            }
            "unary_operator" if node.child_by_field_name("operator")?.kind() == "-" => E::Unary(
                U::Minus,
                PythonConstantNode::Syntax(node.child_by_field_name("argument")?),
            ),
            "binary_operator" => {
                let op = match node.child_by_field_name("operator")?.kind() {
                    "+" => B::Add,
                    "-" => B::Subtract,
                    "*" => B::Multiply,
                    "//" => B::Divide,
                    "%" => B::Remainder,
                    _ => return None,
                };
                E::Binary(
                    op,
                    PythonConstantNode::Syntax(node.child_by_field_name("left")?),
                    PythonConstantNode::Syntax(node.child_by_field_name("right")?),
                )
            }
            _ => return None,
        })
    }
    fn binding_domain(&self, _: (), _: ()) -> Option<()> {
        Some(())
    }
    fn default_domain(&self, _: (), _: ()) {}
    fn binary_domain(&self, _: (), _: ()) -> Option<()> {
        Some(())
    }
    fn fits(&self, _: (), _: i128) -> bool {
        true
    }
    fn divide(&self, _: (), left: i128, right: i128) -> Option<i128> {
        let quotient = left.checked_div(right)?;
        let remainder = left.checked_rem(right)?;
        if remainder != 0 && (remainder < 0) != (right < 0) {
            quotient.checked_sub(1)
        } else {
            Some(quotient)
        }
    }
    fn remainder(&self, _: (), left: i128, right: i128) -> Option<i128> {
        let remainder = left.checked_rem(right)?;
        if remainder != 0 && (remainder < 0) != (right < 0) {
            remainder.checked_add(right)
        } else {
            Some(remainder)
        }
    }
    fn complement(&self, _: (), _: i128) -> Option<i128> {
        None
    }
    fn shift(
        &self,
        _: brokk_bifrost_semantic::analyzer::semantic::constant_eval::Binary,
        _: (),
        _: i128,
        _: (),
        _: i128,
        _: bool,
    ) -> Option<i128> {
        None
    }
}

fn python_proven_constant(
    mut node: Node<'_>,
    source: &str,
    values: &HashMap<Box<str>, PythonProvenConstant>,
    _depth: usize,
) -> Option<PythonProvenConstant> {
    use brokk_bifrost_semantic::analyzer::semantic::constant_eval::{Value, evaluate};
    if let Some(Value::Integer(value, ())) = evaluate(
        &mut PythonConstantEvaluator {
            source,
            values,
            tree: std::marker::PhantomData,
        },
        PythonConstantNode::Syntax(node),
    ) {
        return Some(PythonProvenConstant::Int(value));
    }
    // Strings are used only for membership proofs; the shared evaluator is
    // intentionally restricted to integers and booleans.
    for _ in 0..64 {
        if node.has_error() || node.end_byte().saturating_sub(node.start_byte()) > 4096 {
            return None;
        }
        match node.kind() {
            "identifier" => {
                return match values.get(node_text(source, node)?)? {
                    PythonProvenConstant::Str(value) => {
                        Some(PythonProvenConstant::Str(value.clone()))
                    }
                    _ => None,
                };
            }
            "parenthesized_expression" => node = first_runtime_named_child(node)?,
            "string" => {
                if node_text(source, node)?.contains('\r') {
                    return None;
                }
                let start = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "string_start")?;
                if node_text(source, start)?
                    .chars()
                    .any(|ch| matches!(ch, 'b' | 'B' | 'f' | 'F' | 't' | 'T'))
                {
                    return None;
                }
                return brokk_bifrost_python::decode_python_string_value(node, source)
                    .ok()
                    .map(|value| PythonProvenConstant::Str(value.into()));
            }
            _ => return None,
        }
    }
    None
}

/// The kind of the value one expression node evaluates to.
///
/// Values are cached per node and the first minting wins, so every site that
/// mints a numeric literal, including a guard constant, must go through this
/// function to publish the same typed constant.
fn expression_value_kind(source: &str, node: Node<'_>) -> SemanticValueKind {
    match node.kind() {
        "lambda" => SemanticValueKind::Callable,
        "true" => SemanticValueKind::Boolean(true),
        "false" => SemanticValueKind::Boolean(false),
        "none" => SemanticValueKind::Null,
        "integer" | "float" => {
            python_numeric_literal_kind(source, node).unwrap_or(SemanticValueKind::Constant)
        }
        "ellipsis" | "string" => SemanticValueKind::Constant,
        "unary_operator" => {
            python_numeric_literal_kind(source, node).unwrap_or(SemanticValueKind::Temporary)
        }
        _ => SemanticValueKind::Temporary,
    }
}

/// The typed constant a numeric literal, or a direct unary minus applied to
/// one, denotes.
///
/// Python integers are unbounded, so an integer beyond the represented
/// payload has no typed constant. A float that rounds to infinity has none
/// either, because the IR admits only finite binary64 constants. Imaginary
/// literals denote complex numbers and have no typed constant. Negation of an
/// `int` or `float` literal runs the builtin `__neg__`, which no user code can
/// replace.
fn python_numeric_literal_kind(source: &str, node: Node<'_>) -> Option<SemanticValueKind> {
    let (literal, negated) = match node.kind() {
        "integer" | "float" => (node, false),
        "unary_operator"
            if node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "-") =>
        {
            let argument = node.child_by_field_name("argument")?;
            if !matches!(argument.kind(), "integer" | "float") {
                return None;
            }
            (argument, true)
        }
        _ => return None,
    };
    if literal.kind() == "float" {
        let value = python_float_literal_value(source, literal)?;
        let value = if negated { -value } else { value };
        return Some(SemanticValueKind::FloatingPoint {
            bits: value.to_bits(),
        });
    }
    let magnitude = python_integer_literal_value(source, literal)?;
    if !negated || magnitude == 0 {
        return Some(SemanticValueKind::UnsignedInteger(magnitude));
    }
    0i128
        .checked_sub_unsigned(magnitude)
        .map(SemanticValueKind::SignedInteger)
}

/// The plain name and exact offset of `x + c`, `c + x` or `x - c`, where `c`
/// is an integer literal (or a direct unary minus on one).
///
/// The result equals `x` offset by `c` whenever `x` holds a builtin `int`.
/// Any other operand may run a user `__add__`, `__radd__` or `__sub__` that
/// computes anything, so a consumer derives an offset only from a value it
/// already knows to be an integer. `c - x` negates `x` and is not an offset.
fn python_integer_offset<'tree>(
    source: &str,
    node: Node<'tree>,
) -> Option<(Node<'tree>, SignedIntegerMagnitude)> {
    if node.kind() != "binary_operator" {
        return None;
    }
    let operator = node.child_by_field_name("operator")?.kind();
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    brokk_bifrost_semantic::analyzer::semantic::type_flow::integer_offset_from_binary_operands(
        operator,
        left,
        right,
        |operand| match python_numeric_literal_kind(source, operand)? {
            SemanticValueKind::UnsignedInteger(magnitude) => {
                Some(SignedIntegerMagnitude::new(false, magnitude))
            }
            SemanticValueKind::SignedInteger(value) => {
                Some(SignedIntegerMagnitude::new(value < 0, value.unsigned_abs()))
            }
            _ => None,
        },
    )
}

fn is_structural_constant_index(source: &str, node: Node<'_>) -> Option<u64> {
    (node.kind() == "integer")
        .then(|| node_text(source, node))
        .flatten()
        .and_then(|text| text.parse::<u64>().ok())
}

fn interpolation_format_expressions(node: Node<'_>) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|child| child.kind() == "format_specifier")
        .flat_map(named_children)
        .filter(|child| child.kind() == "format_expression")
        .collect()
}

fn runtime_expression_children(node: Node<'_>) -> Vec<Node<'_>> {
    match node.kind() {
        "attribute" => return children_by_field_name(node, "object"),
        "subscript" => {
            let mut result = children_by_field_name(node, "value");
            result.extend(children_by_field_name(node, "subscript"));
            return result;
        }
        "assignment" => {
            let mut result = children_by_field_name(node, "right");
            if let Some(left) = node.child_by_field_name("left") {
                match left.kind() {
                    "attribute" => result.extend(children_by_field_name(left, "object")),
                    "subscript" => {
                        result.extend(children_by_field_name(left, "value"));
                        result.extend(children_by_field_name(left, "subscript"));
                    }
                    _ => result.extend(assignment_target_runtime_nodes(left)),
                }
            }
            return result;
        }
        "augmented_assignment" => {
            let mut result = Vec::new();
            if let Some(left) = node.child_by_field_name("left")
                && !is_plain_binding(left.kind())
            {
                result.push(left);
            }
            result.extend(children_by_field_name(node, "right"));
            return result;
        }
        "named_expression" => return children_by_field_name(node, "value"),
        "boolean_operator" | "binary_operator" => {
            let mut result = children_by_field_name(node, "left");
            result.extend(children_by_field_name(node, "right"));
            return result;
        }
        "unary_operator" | "not_operator" => {
            return children_by_field_name(node, "argument");
        }
        "keyword_argument" => return children_by_field_name(node, "value"),
        "pair" => {
            let mut result = children_by_field_name(node, "key");
            result.extend(children_by_field_name(node, "value"));
            return result;
        }
        "interpolation" | "format_expression" => {
            let mut result = children_by_field_name(node, "expression");
            result.extend(interpolation_format_expressions(node));
            return result;
        }
        "string" => {
            return named_children(node)
                .into_iter()
                .filter(|child| child.kind() == "interpolation")
                .collect();
        }
        _ => {}
    }

    named_children(node)
        .into_iter()
        .filter(|child| is_runtime_expression_child(node, *child))
        .collect()
}

fn is_runtime_expression_child(node: Node<'_>, child: Node<'_>) -> bool {
    !is_ignored_extra_kind(child.kind())
        && !is_non_runtime_field(node, child)
        && !is_type_syntax(child.kind())
        && !is_pattern_syntax(child.kind())
        && !matches!(
            child.kind(),
            "comment"
                | "format_specifier"
                | "string_content"
                | "string_start"
                | "string_end"
                | "type_conversion"
        )
}

fn assignment_target_runtime_nodes(target: Node<'_>) -> Vec<Node<'_>> {
    let mut result = Vec::new();
    let mut stack = vec![target];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "attribute" => result.extend(children_by_field_name(node, "object")),
            "subscript" => {
                result.extend(children_by_field_name(node, "value"));
                result.extend(children_by_field_name(node, "subscript"));
            }
            "identifier" | "keyword_identifier" => {}
            _ => {
                let children = named_children(node);
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
    }
    result
}

fn is_unpacking_target(target: Node<'_>) -> bool {
    matches!(
        target.kind(),
        "pattern_list" | "tuple_pattern" | "list_pattern"
    )
}

fn python_dict_items_target_binders(target: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if !is_unpacking_target(target) {
        return None;
    }
    let targets = named_children(target)
        .into_iter()
        .filter(|child| !is_ignored_extra_kind(child.kind()))
        .collect::<Vec<_>>();
    let [key, value] = targets.as_slice() else {
        return None;
    };
    matches!(key.kind(), "identifier" | "keyword_identifier")
        .then_some(*key)
        .zip(matches!(value.kind(), "identifier" | "keyword_identifier").then_some(*value))
}

fn is_assignment_target(target: Node<'_>) -> bool {
    matches!(
        target.kind(),
        "identifier"
            | "keyword_identifier"
            | "attribute"
            | "subscript"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
    )
}

#[derive(Clone, Copy)]
enum AssignmentSource<'tree> {
    Expression(Node<'tree>),
    Produced(usize),
    Unknown,
}

struct UnpackOutput {
    id: usize,
    ordinal: usize,
}

struct UnpackBoundary<'tree> {
    target: Node<'tree>,
    source: AssignmentSource<'tree>,
    outputs: Vec<UnpackOutput>,
    may_fail: bool,
}

type AssignmentTargetStep<'tree> =
    DecompositionStep<Node<'tree>, AssignmentSource<'tree>, UnpackBoundary<'tree>>;
type AssignmentTargetSources<'tree> = (Vec<AssignmentSource<'tree>>, Vec<UnpackOutput>, bool);

fn assignment_target_steps<'tree>(
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
    target: Node<'tree>,
    source: Option<Node<'tree>>,
) -> Result<Vec<AssignmentTargetStep<'tree>>, PythonLoweringError> {
    let mut next_output = 0usize;
    ordered_decomposition_steps(
        builder,
        cancellation,
        target,
        source.map_or(AssignmentSource::Unknown, AssignmentSource::Expression),
        |builder, target, source, children| {
            match target.kind() {
                "identifier" | "keyword_identifier" | "attribute" | "subscript" => {
                    return Ok(DecompositionExpansion::Leaf);
                }
                "list_splat_pattern" => {
                    let mut cursor = target.walk();
                    for child in target.named_children(&mut cursor) {
                        charge_python_binding_step(builder, cancellation)?;
                        if !is_ignored_extra_kind(child.kind()) {
                            children.push(
                                builder,
                                cancellation,
                                child,
                                AssignmentSource::Unknown,
                            )?;
                            break;
                        }
                    }
                }
                "pattern_list" | "tuple_pattern" | "list_pattern" => {
                    let targets = assignment_target_children(builder, cancellation, target)?;
                    let (sources, outputs, may_fail) = assignment_target_sources(
                        builder,
                        cancellation,
                        &targets,
                        source,
                        &mut next_output,
                    )?;
                    for (target, source) in targets.into_iter().zip(sources) {
                        children.push(builder, cancellation, target, source)?;
                    }
                    return Ok(DecompositionExpansion::Children {
                        boundary: Some(UnpackBoundary {
                            target,
                            source,
                            outputs,
                            may_fail,
                        }),
                    });
                }
                _ => {
                    let mut cursor = target.walk();
                    for child in target.named_children(&mut cursor) {
                        charge_python_binding_step(builder, cancellation)?;
                        if !is_ignored_extra_kind(child.kind()) {
                            children.push(
                                builder,
                                cancellation,
                                child,
                                AssignmentSource::Unknown,
                            )?;
                        }
                    }
                }
            }
            Ok(DecompositionExpansion::Children { boundary: None })
        },
    )
}

fn assignment_target_children<'tree>(
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
    target: Node<'tree>,
) -> Result<Vec<Node<'tree>>, PythonLoweringError> {
    let mut result = Vec::new();
    let mut cursor = target.walk();
    for child in target.named_children(&mut cursor) {
        charge_python_binding_step(builder, cancellation)?;
        if !is_ignored_extra_kind(child.kind()) {
            result.push(child);
        }
    }
    Ok(result)
}

fn unknown_assignment_sources<'tree>(
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
    count: usize,
) -> Result<Vec<AssignmentSource<'tree>>, PythonLoweringError> {
    let mut sources = Vec::new();
    for _ in 0..count {
        charge_python_binding_step(builder, cancellation)?;
        sources.push(AssignmentSource::Unknown);
    }
    Ok(sources)
}

fn assignment_target_sources<'tree>(
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
    targets: &[Node<'tree>],
    source: AssignmentSource<'tree>,
    next_output: &mut usize,
) -> Result<AssignmentTargetSources<'tree>, PythonLoweringError> {
    let mut starred = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        charge_python_binding_step(builder, cancellation)?;
        if target.kind() == "list_splat_pattern" {
            starred.push(index);
        }
    }
    if starred.len() > 1 {
        return Ok((
            unknown_assignment_sources(builder, cancellation, targets.len())?,
            Vec::new(),
            true,
        ));
    }
    if let AssignmentSource::Expression(source) = source
        && let Some(sources) =
            unpack_source_children(source, || charge_python_binding_step(builder, cancellation))?
    {
        return literal_assignment_target_sources(
            builder,
            cancellation,
            targets,
            sources,
            &starred,
        );
    }
    if !starred.is_empty() || matches!(source, AssignmentSource::Unknown) {
        return Ok((
            unknown_assignment_sources(builder, cancellation, targets.len())?,
            Vec::new(),
            true,
        ));
    }
    let mut outputs = Vec::new();
    let mut sources = Vec::new();
    for ordinal in 0..targets.len() {
        let id = *next_output;
        *next_output += 1;
        charge_python_binding_step(builder, cancellation)?;
        outputs.push(UnpackOutput { id, ordinal });
        charge_python_binding_step(builder, cancellation)?;
        sources.push(AssignmentSource::Produced(id));
    }
    Ok((sources, outputs, true))
}

fn literal_assignment_target_sources<'tree>(
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
    targets: &[Node<'tree>],
    sources: Vec<Node<'tree>>,
    starred: &[usize],
) -> Result<AssignmentTargetSources<'tree>, PythonLoweringError> {
    let Some(&starred_index) = starred.first() else {
        return if sources.len() == targets.len() {
            let mut result = Vec::new();
            for source in sources {
                charge_python_binding_step(builder, cancellation)?;
                result.push(AssignmentSource::Expression(source));
            }
            Ok((result, Vec::new(), false))
        } else {
            Ok((
                unknown_assignment_sources(builder, cancellation, targets.len())?,
                Vec::new(),
                true,
            ))
        };
    };

    let fixed_count = targets.len().saturating_sub(1);
    if sources.len() < fixed_count {
        return Ok((
            unknown_assignment_sources(builder, cancellation, targets.len())?,
            Vec::new(),
            true,
        ));
    }
    let suffix_count = targets.len() - starred_index - 1;
    let mut result = unknown_assignment_sources(builder, cancellation, targets.len())?;
    for (target, source) in result.iter_mut().zip(&sources).take(starred_index) {
        charge_python_binding_step(builder, cancellation)?;
        *target = AssignmentSource::Expression(*source);
    }
    for index in 0..suffix_count {
        charge_python_binding_step(builder, cancellation)?;
        let target_index = starred_index + 1 + index;
        let source_index = sources.len() - suffix_count + index;
        result[target_index] = sources
            .get(source_index)
            .copied()
            .map_or(AssignmentSource::Unknown, AssignmentSource::Expression);
    }
    Ok((result, Vec::new(), false))
}

fn unpack_source_children<'tree, E>(
    mut source: Node<'tree>,
    mut charge: impl FnMut() -> Result<(), E>,
) -> Result<Option<Vec<Node<'tree>>>, E> {
    charge()?;
    while source.kind() == "parenthesized_expression" {
        let mut inner = None;
        let mut cursor = source.walk();
        for child in source.named_children(&mut cursor) {
            charge()?;
            if is_runtime_expression_child(source, child) {
                inner = Some(child);
                break;
            }
        }
        let Some(child) = inner else { return Ok(None) };
        source = child;
    }
    if !matches!(source.kind(), "expression_list" | "list" | "tuple") {
        return Ok(None);
    }
    let mut children = Vec::new();
    let mut cursor = source.walk();
    for child in source.named_children(&mut cursor) {
        charge()?;
        if !is_runtime_expression_child(source, child) {
            continue;
        }
        if matches!(child.kind(), "list_splat" | "parenthesized_list_splat") {
            return Ok(None);
        }
        children.push(child);
    }
    Ok(Some(children))
}

fn single_literal_sequence_element<'tree, E>(
    source: Node<'tree>,
    charge: impl FnMut() -> Result<(), E>,
) -> Result<Option<Node<'tree>>, E> {
    Ok(
        unpack_source_children(source, charge)?.and_then(|children| {
            let [child] = children.as_slice() else {
                return None;
            };
            Some(*child)
        }),
    )
}

fn binding_requires_runtime_protocol(binding: Node<'_>) -> bool {
    !matches!(binding.kind(), "identifier" | "keyword_identifier")
}

fn first_runtime_named_child(node: Node<'_>) -> Option<Node<'_>> {
    runtime_expression_children(node).into_iter().next()
}

fn is_non_runtime_field(node: Node<'_>, child: Node<'_>) -> bool {
    [
        "name",
        "type",
        "return_type",
        "operator",
        "parameters",
        "type_parameters",
        "alias",
    ]
    .into_iter()
    .any(|field| field_matches(node, field, child))
}

fn is_type_syntax(kind: &str) -> bool {
    matches!(
        kind,
        "type"
            | "generic_type"
            | "union_type"
            | "member_type"
            | "constrained_type"
            | "type_parameter"
            | "typed_parameter"
            | "typed_default_parameter"
    )
}

fn is_pattern_syntax(kind: &str) -> bool {
    kind == "pattern"
        || kind.ends_with("_pattern")
        || matches!(
            kind,
            "case_pattern"
                | "complex_pattern"
                | "pattern_list"
                | "tuple_pattern"
                | "list_pattern"
                | "dict_pattern"
                | "class_pattern"
                | "keyword_pattern"
        )
}

fn is_plain_binding(kind: &str) -> bool {
    matches!(kind, "identifier" | "keyword_identifier")
}

/// Procedure syntax roles for Python function, lambda, and module bodies.
/// Only `while` is a conditional loop; `for` iterates.
pub(crate) const PROCEDURE_SYNTAX_ROLES:
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles =
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles {
        statement_kind: python_statement_kind,
        loop_site: |node| {
            (node.kind() == "while_statement").then(|| {
                brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax {
                    kind: brokk_bifrost_analysis::analyzer::loop_facts::LoopKind::While,
                    body: node.child_by_field_name("body"),
                    condition: node.child_by_field_name("condition"),
                }
            })
        },
        loop_site_with_source: None,
        procedure_matches: |kind, node| match kind {
            ProcedureKind::Lambda => node.kind() == "lambda",
            _ => node.kind() == "function_definition",
        },
        nested_procedure: |node| {
            matches!(
                node.kind(),
                "function_definition" | "lambda" | "class_definition" | "decorated_definition"
            )
        },
    };

/// Classify an executable Python statement.
///
/// A `block` is excluded: it is a suite, not a statement, and a one-statement
/// suite has the same span as its statement. Declarations that act at compile
/// time (`global`, `nonlocal`, `from __future__ import`) and definitions,
/// which are nested procedures, are excluded. An expression statement that
/// contains a `yield` is excluded because the yield makes the function a
/// generator even when it cannot run: `raise NotImplementedError` followed by
/// a bare `yield` is a deliberate idiom, not dead code.
fn python_statement_kind(node: Node<'_>) -> Option<&'static str> {
    Some(match node.kind() {
        "expression_statement" | "print_statement" | "exec_statement" => {
            let mut stack = vec![node];
            while let Some(current) = stack.pop() {
                if current.kind() == "yield" {
                    return None;
                }
                if current.kind() == "lambda" {
                    continue;
                }
                let mut cursor = current.walk();
                stack.extend(current.named_children(&mut cursor));
            }
            "expression"
        }
        "return_statement" => "return",
        "raise_statement" => "throw",
        "break_statement" => "break",
        "continue_statement" => "continue",
        "pass_statement" => "empty",
        "assert_statement" => "assert",
        "delete_statement" => "delete",
        "import_statement" | "import_from_statement" => "import",
        "if_statement" => "if",
        "while_statement" => "while",
        "for_statement" => "for_in",
        "match_statement" => "switch",
        "try_statement" => "try",
        "with_statement" => "with",
        _ => return None,
    })
}

fn is_statement_kind(kind: &str) -> bool {
    matches!(
        kind,
        "block"
            | "assert_statement"
            | "break_statement"
            | "continue_statement"
            | "delete_statement"
            | "exec_statement"
            | "expression_statement"
            | "for_statement"
            | "future_import_statement"
            | "global_statement"
            | "if_statement"
            | "import_from_statement"
            | "import_statement"
            | "match_statement"
            | "nonlocal_statement"
            | "pass_statement"
            | "print_statement"
            | "raise_statement"
            | "return_statement"
            | "try_statement"
            | "type_alias_statement"
            | "while_statement"
            | "with_statement"
            | "function_definition"
            | "class_definition"
            | "decorated_definition"
    )
}

fn first_comprehension_iterables(node: Node<'_>) -> Result<Vec<Node<'_>>, PythonLoweringError> {
    let first_clause = named_children(node)
        .into_iter()
        .find(|child| child.kind() == "for_in_clause")
        .ok_or_else(|| missing_field(node, "first for-in clause"))?;
    let iterables = children_by_field_name(first_clause, "right");
    if iterables.is_empty() {
        return Err(missing_field(first_clause, "right"));
    }
    Ok(iterables)
}

fn boolean_operator_kind(node: Node<'_>) -> Option<&'static str> {
    match node.child_by_field_name("operator")?.kind() {
        "and" => Some("and"),
        "or" => Some("or"),
        _ => None,
    }
}

fn literal_truth_condition(node: Node<'_>) -> Option<bool> {
    if node.kind() == "none" {
        Some(false)
    } else {
        brokk_bifrost_core::analyzer::structural::adapter_helpers::boolean_literal_value(
            node.kind(),
        )
    }
}

// Reaching-value proofs decline deeply nested local paths instead of
// repeatedly walking an unbounded number of wrappers for each comparison.
fn python_constant_proof_parent<'tree>(
    node: Node<'tree>,
    remaining: &mut usize,
) -> Option<Node<'tree>> {
    *remaining = remaining.checked_sub(1)?;
    node.parent()
}

/// The earliest lexical binding position of every local name in one callable.
///
/// Binding nodes include simple and augmented assignments, walrus targets,
/// imports, loop and `with` targets, exception aliases, nested declaration
/// names and `del`. Match captures are handled separately below because the
/// inventory does not model every direct capture. A position before an
/// assignment target means the name may already hold an object there.
fn python_first_local_bindings(
    bindings: &PythonLexicalScopeInventory<'_>,
    source: &str,
) -> Option<HashMap<Box<str>, usize>> {
    let mut first: HashMap<Box<str>, usize> = HashMap::default();
    for node in bindings.binding_nodes() {
        let name = node_text(source, node)?;
        first
            .entry(name.into())
            .and_modify(|start| *start = (*start).min(node.start_byte()))
            .or_insert(node.start_byte());
    }
    Some(first)
}

/// A loop can carry a later binding back to an earlier assignment, and a
/// `try` can run another arm before control returns to it. The proof path
/// already excludes loop and `try` bodies, but keep this explicit so a future
/// path change cannot make a fresh-looking assignment unsound.
fn python_constant_assignment_reentry_safe(target: Node<'_>, callable: Node<'_>) -> bool {
    let mut node = target;
    let mut remaining = 128usize;
    while let Some(parent) = python_constant_proof_parent(node, &mut remaining) {
        if parent.id() == callable.id() {
            return true;
        }
        if matches!(
            parent.kind(),
            "for_statement" | "while_statement" | "try_statement"
        ) {
            return false;
        }
        node = parent;
    }
    false
}

fn comparison_may_invoke_user_code(operator_kind: &str) -> bool {
    !matches!(operator_kind, "is" | "is not")
}

fn python_call_receiver(function: Node<'_>) -> Option<Node<'_>> {
    (function.kind() == "attribute")
        .then(|| function.child_by_field_name("object"))
        .flatten()
}

fn call_arguments(node: Node<'_>) -> Vec<Node<'_>> {
    match node.child_by_field_name("arguments") {
        Some(arguments) if arguments.kind() == "argument_list" => named_children(arguments),
        Some(generator) => vec![generator],
        None => Vec::new(),
    }
}

fn non_empty_python_range(source: &str, call: Node<'_>) -> bool {
    let Some(values) = python_range_literal_values(source, call) else {
        return false;
    };
    match values.as_slice() {
        [stop] => *stop > 0,
        [start, stop] => start < stop,
        [start, stop, step] if *step != 0 => {
            if *step > 0 {
                start < stop
            } else {
                start > stop
            }
        }
        _ => false,
    }
}

fn python_range_literal_values(source: &str, call: Node<'_>) -> Option<Vec<i128>> {
    let arguments = call_arguments(call);
    if arguments.is_empty() || arguments.len() > 3 {
        return None;
    }
    arguments
        .into_iter()
        .map(|argument| {
            python_integer_literal_value(source, argument)
                .and_then(|value| i128::try_from(value).ok())
        })
        .collect()
}

/// The exact value of an `integer` literal token that fits in `u128`.
///
/// The token is always non-negative; a minus sign is a separate unary
/// operator. The grammar also accepts spellings Python 3 rejects: a `l`/`L`
/// suffix and a nonzero decimal with a leading zero, which Python 2 reads as
/// a long and as octal respectively. Those, and the `j`/`J` imaginary suffix
/// that makes the token a complex number, have no integer value here.
fn python_integer_literal_value(source: &str, node: Node<'_>) -> Option<u128> {
    if node.kind() != "integer" {
        return None;
    }
    let text = node_text(source, node)?;
    if text.ends_with(['j', 'J', 'l', 'L']) {
        return None;
    }
    let (radix, digits) = match text.get(..2) {
        Some("0x" | "0X") => (16, &text[2..]),
        Some("0o" | "0O") => (8, &text[2..]),
        Some("0b" | "0B") => (2, &text[2..]),
        _ => (10, text),
    };
    let digits = digits.replace('_', "");
    if radix == 10 && digits.starts_with('0') && digits.bytes().any(|digit| digit != b'0') {
        return None;
    }
    u128::from_str_radix(&digits, radix).ok()
}

/// The correctly rounded binary64 value of a finite `float` literal token.
///
/// The token is always non-negative; a minus sign is a separate unary
/// operator. An imaginary `j`/`J` suffix makes the token a complex number, and
/// a literal that rounds to infinity is not a finite constant, so neither has
/// a value here.
fn python_float_literal_value(source: &str, node: Node<'_>) -> Option<f64> {
    if node.kind() != "float" {
        return None;
    }
    let text = node_text(source, node)?;
    if text.ends_with(['j', 'J']) {
        return None;
    }
    // Rust's `f64` parser rounds correctly and accepts every underscore-free
    // spelling the grammar's float token admits (`1.`, `.5`, `1e5`, `1.5E-3`).
    let value = text.replace('_', "").parse::<f64>().ok()?;
    value.is_finite().then_some(value)
}

fn python_argument_value_node(argument: Node<'_>) -> Node<'_> {
    match argument.kind() {
        "keyword_argument" => argument.child_by_field_name("value").unwrap_or(argument),
        "list_splat" | "dictionary_splat" => {
            first_runtime_named_child(argument).unwrap_or(argument)
        }
        _ => argument,
    }
}

fn python_aggregate_literal<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    let mut candidate = node;
    while candidate.kind() == "parenthesized_expression" {
        candidate = first_runtime_named_child(candidate)?;
    }
    matches!(
        candidate.kind(),
        "tuple" | "expression_list" | "list" | "set" | "dictionary"
    )
    .then_some(candidate)
}

fn definition_has_runtime_evaluation(node: Node<'_>, defines_class: bool) -> bool {
    if defines_class {
        return true;
    }

    let definition = match node.kind() {
        "function_definition" => node,
        "decorated_definition" => {
            let children = named_children(node);
            if children.iter().any(|child| child.kind() == "decorator") {
                return true;
            }
            let Some(definition) = children
                .into_iter()
                .find(|child| child.kind() == "function_definition")
            else {
                return true;
            };
            definition
        }
        _ => return true,
    };

    if definition.child_by_field_name("return_type").is_some()
        || definition.child_by_field_name("type_parameters").is_some()
    {
        return true;
    }
    let Some(parameters) = definition.child_by_field_name("parameters") else {
        return true;
    };
    let mut stack = vec![parameters];
    while let Some(current) = stack.pop() {
        if matches!(
            current.kind(),
            "default_parameter" | "typed_default_parameter" | "typed_parameter"
        ) {
            return true;
        }
        stack.extend(named_children(current));
    }
    false
}

fn may_invoke_user_code(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "augmented_assignment"
            | "binary_operator"
            | "unary_operator"
            | "list_splat"
            | "dictionary_splat"
            | "interpolation"
            | "format_expression"
    )
}

/// The key node of a subscript only when the subscript field holds exactly
/// one named child and no comma. `d['a', 'b']` and `d['a',]` are tuples, not
/// scalar keys. Dict-literal pair keys are not subscript fields and are
/// returned unchanged by the caller.
fn python_scalar_subscript_key<'tree>(key: Node<'tree>) -> Option<Node<'tree>> {
    let access = key.parent()?;
    if access.kind() != "subscript" || !field_matches(access, "subscript", key) {
        return None;
    }
    let value = access.child_by_field_name("value")?;
    let mut keys = 0usize;
    let mut has_comma = false;
    let mut cursor = access.walk();
    for child in access.children(&mut cursor) {
        if child.is_extra()
            || child.id() == value.id()
            || child.kind() == "["
            || child.kind() == "]"
        {
            continue;
        }
        if child.kind() == "," {
            has_comma = true;
            continue;
        }
        if child.is_named() {
            keys += 1;
        }
    }
    if has_comma || keys != 1 {
        return None;
    }
    Some(key)
}

/// Whether an identifier spells a name in a non-reference role: an
/// attribute, a keyword argument, or a callable/class declaration name.
fn identifier_is_name_role(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        (parent.kind() == "attribute" && field_matches(parent, "attribute", node))
            || (parent.kind() == "keyword_argument" && field_matches(parent, "name", node))
            || (matches!(parent.kind(), "function_definition" | "class_definition")
                && field_matches(parent, "name", node))
    })
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node)
        .filter(|child| !is_ignored_extra_kind(child.kind()))
        .collect()
}

fn first_named_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching(node, |child| {
        !is_ignored_extra_kind(child.kind())
    })
}

fn is_ignored_extra_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_continuation")
}

fn required_field<'tree>(
    node: Node<'tree>,
    field: &str,
) -> Result<Node<'tree>, PythonLoweringError> {
    brokk_bifrost_semantic::analyzer::semantic::lowering::required_field_or_else(
        node,
        field,
        missing_field,
    )
}

/// Whether evaluating an assignment's RHS either cannot raise or publishes
/// its own abort route: a literal constant, a call, or an operator whose
/// lowering carries its implicit abort. Other shapes, including a bare name
/// read that can raise NameError, keep the assignment boundary's abort.
fn rhs_failure_is_lowered_or_impossible(source: &str, rhs: Node<'_>) -> bool {
    match rhs.kind() {
        "true" | "false" | "none" | "ellipsis" | "call" | "binary_operator" | "unary_operator"
        | "not_operator" => true,
        "integer" | "float" => python_numeric_literal_kind(source, rhs).is_some(),
        "string" => !may_invoke_user_code(rhs),
        _ => false,
    }
}

fn operation_can_throw_implicitly(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "assignment"
            | "augmented_assignment"
            | "binary_operator"
            | "unary_operator"
            | "not_operator"
            | "list"
            | "set"
            | "tuple"
            | "dictionary"
            | "list_splat"
            | "dictionary_splat"
            | "interpolation"
            | "format_expression"
    )
}

fn is_runtime_leaf(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "integer"
            | "float"
            | "true"
            | "false"
            | "none"
            | "ellipsis"
            | "string_content"
            | "string_start"
            | "string_end"
            | "comment"
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, OnceLock};

    use crate::analyzer::python::semantic::*;

    use brokk_bifrost_semantic::analyzer::semantic::service::ProgramSemanticsLowerer;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::LanguageDialect;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_core::text_utils::compute_line_starts;

    #[test]
    fn strict_temporary_census_fixture_family() {
        let fixtures = [
            (
                "expressions",
                "def f(a, b):\n    return (a + b) * (a - b)\n",
            ),
            (
                "comprehensions",
                "def f(xs):\n    return [x * 2 for x in xs if x], {x: x + 1 for x in xs}\n",
            ),
            // #20390: captured free-name reads lack Value gaps; scope inventory needs mangling awareness.
            (
                "closures",
                "def f(xs):\n    g = lambda y: y + 1\n    def h(z):\n        return z * 2\n    return g(xs) + h(xs)\n",
            ),
            (
                "exceptions",
                "def f(resource):\n    try:\n        with resource as item:\n            return item.read()\n    except ValueError as error:\n        raise error\n    finally:\n        cleanup()\n",
            ),
            (
                "conditionals",
                "def f(a, b, c):\n    if a and b:\n        x = a if c else b\n    elif c or b:\n        x = c\n    else:\n        x = b\n    return x\n",
            ),
            (
                "assignments",
                "def f(obj, xs, pair):\n    a, b = pair\n    a += b\n    obj.value = a\n    xs[0] = b\n    return obj.value + xs[0]\n",
            ),
            (
                "loops",
                "def f(xs):\n    for x in xs:\n        if x: continue\n        break\n    while xs:\n        xs.pop()\n        if xs: break\n    return xs\n",
            ),
            (
                "class",
                "class C:\n    def method(self, x):\n        return self.value(x)\n",
            ),
        ];
        let mut failures = Vec::new();
        let mut procedure_counts = Vec::new();
        for (name, source) in fixtures {
            let procedures = lower_fixture_all(source);
            procedure_counts.push((name, procedures.len()));
            for procedure in procedures {
                let reads = procedure.strict_temporary_census();
                if !reads.is_empty() {
                    failures.push((name, format!("{:?}", procedure.locator), reads));
                }
            }
        }
        // Every lowered callable, nested ones included, must reach the census.
        assert_eq!(
            procedure_counts,
            [
                ("expressions", 1),
                ("comprehensions", 1),
                ("closures", 3),
                ("exceptions", 1),
                ("conditionals", 1),
                ("assignments", 1),
                ("loops", 1),
                ("class", 1),
            ]
        );
        assert!(failures.is_empty(), "uncovered reads: {failures:#?}");
    }

    #[test]
    fn module_prepass_traversal_is_not_resident_admission() {
        let source = "def f():\n    return 1\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source)),
            parser.parse(source, None).unwrap(),
            compute_line_starts(source),
            LanguageDialect::Standard(Language::Python),
            PreparedSourceOrigin::Disk,
        );
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.py");
        let owner = brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024);
        let mut hazard_steps = 0;
        brokk_bifrost_python::source_facts::PythonModuleMutationFacts::collect_bounded(
            prepared.tree().root_node(),
            source,
            || {
                hazard_steps += 1;
                true
            },
        )
        .unwrap();
        let mut limits = SemanticBudget::default().limits();
        limits.nested_entries = 73;
        assert!(hazard_steps > limits.nested_entries);
        let outcome = fixture_lowerer()
            .lower(
                &file,
                &prepared,
                &SemanticBudget::new(limits).unwrap(),
                &CancellationToken::default(),
                &owner,
            )
            .unwrap();
        let SemanticOutcome::Complete { value, work } = outcome else {
            panic!("traversal work must not consume resident admission");
        };
        assert!(!value.is_empty());
        assert!(work.nested_entries > limits.nested_entries);
    }

    #[test]
    fn syntax_error_keeps_unrelated_module_access_open() {
        let source = "g = 1\n???\ndef read():\n    return g\n";
        let parts = lower_fixture_all(source);
        let read = parts
            .iter()
            .find(|part| part.locator.declaration().last_segment_name() == Some("read"))
            .expect("valid reader lowered");
        assert!(
            read.gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::StaticMemory
                    && gap.kind == SemanticGapKind::Unsupported)
        );
        assert!(
            read.memory_locations
                .iter()
                .all(|location| !matches!(location.kind, MemoryLocationKind::Static { .. }))
        );
    }

    #[test]
    fn structural_index_refusal_stops_python_lowering() {
        let source = format!("def f():\n{}", "    x = 1\n".repeat(100));
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source.as_str())),
            tree,
            compute_line_starts(&source),
            LanguageDialect::Standard(Language::Python),
            PreparedSourceOrigin::Disk,
        );
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.py");
        let cancellation = CancellationToken::default();
        let index_work = match StructuralNodeIndex::for_source(
            &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
            &prepared,
            usize::MAX,
            &SemanticBudget::producer(),
            &cancellation,
        )
        .unwrap()
        {
            StructuralNodeIndexOutcome::Complete { work_items, .. } => work_items,
            _ => panic!("fixture index must complete"),
        };
        let mut limits = SemanticBudget::default().limits();
        limits.nested_entries = index_work - 1;
        let limited = SemanticBudget::new(limits).unwrap();
        assert!(
            matches!(
                enumerate_procedures(&file, &prepared, &limited, &cancellation).unwrap(),
                ProcedureEnumeration::Complete { .. }
            ),
            "inventory must fit before the structural refusal"
        );
        let outcome = fixture_lowerer()
            .lower(
                &file,
                &prepared,
                &limited,
                &cancellation,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap();
        assert!(
            matches!(outcome, SemanticOutcome::ExceededBudget { partial: None, exceeded, .. } if exceeded.dimension() == brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries)
        );
    }

    #[test]
    fn structural_index_memory_is_in_the_persisted_construction_peak() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        use brokk_bifrost_store::analyzer::store::cache_budget::StoreCacheBudget;
        use brokk_bifrost_store::analyzer::store::semantic_ir::{
            insert_semantic_ir_tx, semantic_ir_producer_epoch,
        };
        use brokk_bifrost_store::analyzer::store::{AnalyzerStore, prepare_parse_time_semantic_ir};

        let source = format!("def f():\n{}", "    x = 1\n".repeat(20));
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source.as_str())),
            tree,
            compute_line_starts(&source),
            LanguageDialect::Standard(Language::Python),
            PreparedSourceOrigin::Disk,
        );
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.py");
        let cancel = CancellationToken::default();
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let index = match StructuralNodeIndex::for_source(
            &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
            &prepared,
            usize::MAX,
            &budget,
            &cancel,
        )
        .unwrap()
        {
            StructuralNodeIndexOutcome::Complete { index, .. } => index,
            _ => panic!("fixture index must complete"),
        };
        let index_peak = memory.local_live_bytes();
        assert!(index_peak > 0);
        let index_phase_peak = budget.lowering_memory().unwrap().lock().unwrap().peak();
        assert!(index_phase_peak >= index_peak);
        drop(index);
        assert_eq!(memory.local_live_bytes(), 0);
        let tiny = SemanticBudget::producer()
            .with_execution_memory(ExecutionMemoryBudget::new(index_peak - 1, None));
        assert!(matches!(
            StructuralNodeIndex::for_source(
                &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
                &prepared,
                usize::MAX,
                &tiny,
                &cancel,
            ),
            Err(SemanticProviderError::Memory(_))
        ));
        let owner = brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024);
        let cache = StoreCacheBudget::new(&owner);
        let lowerer = fixture_lowerer();
        let mut query_budget = SemanticBudget::producer();
        let SemanticOutcome::Complete { value: parts, .. } = lowerer
            .lower(&file, &prepared, &query_budget, &cancel, &owner)
            .unwrap()
        else {
            panic!("fixture lowering must complete");
        };
        let content = ContentIdentity::from_source_digest(
            StableDigest::from_array(prepared.source_sha256()),
            prepared.dialect().language(),
            prepared.parse_variant(),
        );
        let key = brokk_bifrost_semantic::analyzer::semantic::service::semantic_artifact_key_for_prepared(
            &file, &prepared, content, lowerer.identity(),
        ).unwrap();
        let artifact = SemanticArtifact::try_new_with_budget(
            key,
            lowerer.capabilities(),
            parts,
            &mut query_budget,
            &cancel,
        )
        .unwrap();
        let scratch = artifact.reserve_publication_scratch(&query_budget).unwrap();
        let combined_peak = query_budget
            .lowering_memory()
            .unwrap()
            .lock()
            .unwrap()
            .peak();
        drop(scratch);
        drop(artifact);
        assert!(combined_peak >= index_phase_peak);
        assert!(
            combined_peak > index_peak,
            "the builder and index must overlap"
        );
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let blob = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python");
        let parsed =
            prepare_parse_time_semantic_ir(&lowerer, &file, &prepared, &blob, &cancel, &cache)
                .unwrap()
                .unwrap();
        assert_eq!(
            parsed.lowered.as_ref().unwrap().0.construction_peak(),
            combined_peak as u64
        );
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let epoch = semantic_ir_producer_epoch(Language::Python, &lowerer.identity());
        store
            .ensure_semantic_ir_producer_epoch("python", &epoch)
            .unwrap();
        let mut conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'python', 0)",
            [oid.to_string()],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        let tx = conn.transaction().unwrap();
        assert!(insert_semantic_ir_tx(&tx, blob_id, "python", &parsed.rows, &cancel).unwrap());
        tx.commit().unwrap();
        let stored: i64 = conn
            .query_row(
                "SELECT construction_peak FROM semantic_ir_publications WHERE blob_id=?1",
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(u64::try_from(stored).unwrap(), combined_peak as u64);
    }

    fn lower_fixture(source: &str) -> ProcedureSemanticsParts {
        lower_fixture_named(source, None)
    }

    fn fixture_analyzer() -> &'static PythonAnalyzer {
        static ANALYZER: OnceLock<PythonAnalyzer> = OnceLock::new();
        ANALYZER.get_or_init(|| {
            let root = std::env::temp_dir().join("bifrost-python-semantic-fixture");
            std::fs::create_dir_all(&root).expect("create Python semantic fixture root");
            PythonAnalyzer::from_project(TestProject::new(root, Language::Python))
        })
    }

    fn fixture_lowerer() -> PythonSemanticLowerer {
        PythonSemanticLowerer::new(fixture_analyzer())
    }

    fn lower_fixture_all(source: &str) -> Vec<ProcedureSemanticsParts> {
        lower_fixture_all_with(&fixture_lowerer(), source)
    }

    fn lower_fixture_all_with(
        lowerer: &PythonSemanticLowerer,
        source: &str,
    ) -> Vec<ProcedureSemanticsParts> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar is valid");
        let tree = parser.parse(source, None).expect("fixture parses");
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source)),
            tree,
            compute_line_starts(source),
            LanguageDialect::Standard(Language::Python),
            PreparedSourceOrigin::Disk,
        );
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.py");
        let SemanticOutcome::Complete { value, .. } = lowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &CancellationToken::default(),
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .expect("Python lowering succeeds")
        else {
            panic!("Python fixture lowering must complete");
        };
        value
    }

    fn lower_fixture_named(source: &str, procedure_name: Option<&str>) -> ProcedureSemanticsParts {
        let mut value = lower_fixture_all(source);
        let selected = match procedure_name {
            Some(name) => value
                .iter()
                .position(|parts| {
                    parts
                        .locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .map(|index| value.remove(index)),
            None if value.len() == 1 => Some(value.pop().expect("fixture procedure is present")),
            None => None,
        };
        selected.unwrap_or_else(|| {
            panic!(
                "expected one Python procedure {:?}, found {}",
                procedure_name,
                value.len()
            )
        })
    }

    #[test]
    #[hardwon(
        "#21743: an entered final operand without a normal continuation escaped verification"
    )]
    fn operand_obligation_identifier_missing_continuation() {
        for enabled in [false, true] {
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(u8::from(!enabled)));
            OPERAND_OBLIGATION_DROP_IDENTIFIER_NEXT.with(|f| f.set(true));
            let parts =
                lower_fixture_named("def run(t):\n    x = f\"{t}\"\n    return x\n", Some("run"));
            let gaps = parts
                .gaps
                .iter()
                .filter(|g| {
                    g.detail.contains("source operand obligation")
                        && g.subject == SemanticGapSubject::Point
                        && g.capability == SemanticCapability::NormalControlFlow
                        && g.kind == SemanticGapKind::Unknown
                })
                .count();
            assert_eq!(gaps > 0, enabled, "{:#?}", parts.gaps);
        }
        OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(0));
        OPERAND_OBLIGATION_DROP_IDENTIFIER_NEXT.with(|f| f.set(false));
    }

    #[test]
    fn operand_obligation_unmutated_fstrings_have_no_verifier_gaps() {
        for expression in [
            "f\"{t}\"",
            "f\"{t}\" 'suffix'",
            "f\"{1:{t}}\"",
            "f\"{1:{2:{t}}}\"",
            "f\"{t!r:{t}}\"",
            "f\"{raise_fn()}\"",
            "f\"{global_name}\"",
            "'plain'",
        ] {
            let source = format!("def run(t):\n    return {expression}\n");
            let parts = lower_fixture_named(&source, Some("run"));
            let gaps = parts
                .gaps
                .iter()
                .filter(|g| g.detail.contains("source operand obligation"))
                .collect::<Vec<_>>();
            assert!(gaps.is_empty(), "{expression}: {gaps:#?}");
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(1));
            let without_verifier = lower_fixture_named(&source, Some("run"));
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(0));
            assert_eq!(
                format!("{parts:#?}"),
                format!("{without_verifier:#?}"),
                "{expression}"
            );
        }
    }

    #[test]
    #[hardwon("#21737+#22027: formatted operands and conversions silently lost semantic flow")]
    fn operand_obligation_python_reverse_mutants() {
        for (expression, mutant) in [
            ("f\"{t}\"", 2),
            ("f\"{t}\"", 4),
            ("f\"{t}\"", 8),
            ("f\"{1:{t}}\"", 16),
            ("f\"{1:{2:{t}}}\"", 16),
            ("f\"{t!r:{t}}\"", 16),
            ("f\"{t!r:{t}}\"", 32),
            ("f\"{t!r:{t}}\"", 64),
            ("f\"{t!r:{t}}\"", 128),
        ] {
            for enabled in [false, true] {
                OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(mutant | u8::from(!enabled)));
                let source = format!("def run(t):\n    return {expression}\n");
                let parts = lower_fixture_named(&source, Some("run"));
                let detected = parts
                    .gaps
                    .iter()
                    .any(|g| g.detail.contains("source operand obligation"));
                assert_eq!(
                    detected, enabled,
                    "{expression}, mutant={mutant}, enabled={enabled}: {:#?}",
                    parts.gaps
                );
            }
        }
        for enabled in [false, true] {
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(4 | u8::from(!enabled)));
            let parts =
                lower_fixture_named("t = 1\ndef run(t):\n    return f\"{t}\"\n", Some("run"));
            let detected = parts
                .gaps
                .iter()
                .any(|g| g.detail.contains("source operand obligation"));
            assert_eq!(
                detected, enabled,
                "a local parameter shadows a module variable: {:#?}",
                parts.gaps
            );
        }
        OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(0));
    }

    #[test]
    fn operand_obligation_adapter_identity_moves() {
        let prior = brokk_bifrost_core::lever_tokens::lever_label_before_last_token(
            "python-value-semantics",
            brokk_bifrost_core::lever_file!("python-adapter.tokens"),
        );
        assert_ne!(adapter_version(), prior.as_bytes());
    }

    #[test]
    #[hardwon(
        "#21743: comprehension-local identifiers must not be mistaken for module or mutable capture bindings"
    )]
    fn operand_obligation_comprehension_shadowing_lexical_reads() {
        for (source, expected) in [
            ("t = 0\nvalues = [f\"{t}\" for t in items]\n", true),
            ("t = 0\nx = f\"{t}\"\n", false),
            (
                "def run(items):\n    t = 0\n    def inner():\n        nonlocal t\n        t = 1\n    return [f\"{t}\" for t in items]\n",
                true,
            ),
            (
                "def run():\n    t = 0\n    def inner():\n        nonlocal t\n        t = 1\n    return f\"{t}\"\n",
                false,
            ),
        ] {
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(4));
            let all = lower_fixture_all(source);
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(0));
            let found = all.iter().flat_map(|parts| &parts.gaps).any(|gap| {
                gap.detail.contains("source operand obligation")
                    && gap.capability == SemanticCapability::Values
            });
            assert_eq!(found, expected, "{source}: {all:#?}");
        }
    }

    #[test]
    #[hardwon(
        "#21743: a sibling branch masked a missing completion edge inside an enrolled string"
    )]
    fn operand_obligation_branch_with_nested_string_missing_edge() {
        let source = "def run(a, b, cond):\n    return f\"{f'{a}' if cond else b}\"\n";
        for enabled in [false, true] {
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(u8::from(!enabled)));
            OPERAND_OBLIGATION_DROP_IDENTIFIER_NEXT.with(|f| f.set(true));
            let parts = lower_fixture_named(source, Some("run"));
            let found = parts.gaps.iter().any(|gap| {
                gap.detail.contains("source operand obligation")
                    && gap.capability == SemanticCapability::NormalControlFlow
            });
            assert_eq!(found, enabled, "{:#?}", parts.gaps);
        }
        OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(0));
        OPERAND_OBLIGATION_DROP_IDENTIFIER_NEXT.with(|f| f.set(false));
    }

    #[test]
    fn operand_obligation_wide_strings_respect_construction_budget() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        for expression in [
            format!("f\"{}\"", "{t}".repeat(128)),
            vec!["f\"{t}\""; 128].join(" "),
        ] {
            let source = format!("def run(t):\n    return {expression}\n");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_python::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let prepared = PreparedSyntaxTree::new(
                PreparedSyntaxSource::Exact(Arc::<str>::from(source.as_str())),
                tree,
                compute_line_starts(&source),
                LanguageDialect::Standard(Language::Python),
                PreparedSourceOrigin::Disk,
            );
            let file = ProjectFile::new(std::env::temp_dir(), "fixture.py");
            let cancel = CancellationToken::default();
            let retention =
                brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024);
            let memory = ExecutionMemoryBudget::unlimited();
            let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
            let result = fixture_lowerer()
                .lower(&file, &prepared, &budget, &cancel, &retention)
                .unwrap();
            assert!(matches!(result, SemanticOutcome::Complete { .. }));
            drop(result);
            let peak = memory.local_peak_bytes();
            assert!(peak > 0);
            let limited_memory = ExecutionMemoryBudget::new(peak - 1, None);
            let limited = SemanticBudget::producer().with_execution_memory(limited_memory.clone());
            let result = fixture_lowerer().lower(&file, &prepared, &limited, &cancel, &retention);
            assert!(
                matches!(result, Err(SemanticProviderError::Memory(_))),
                "{result:?}"
            );
            drop(result);
            assert_eq!(limited_memory.local_live_bytes(), 0);
        }
    }

    #[test]
    #[hardwon("#21743: an interpolation operand bypassed the conversion point")]
    fn operand_obligation_conversion_bypass_is_reported() {
        for enabled in [false, true] {
            OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(u8::from(!enabled)));
            OPERAND_OBLIGATION_BYPASS_CONVERSION.with(|f| f.set(true));
            let parts =
                lower_fixture_named("def run(t):\n    return f\"{t!r:{1}}\"\n", Some("run"));
            let found = parts.gaps.iter().any(|gap| {
                gap.detail.contains("source operand obligation")
                    && gap.capability == SemanticCapability::NormalControlFlow
            });
            assert_eq!(found, enabled, "{:#?}", parts.gaps);
        }
        OPERAND_OBLIGATION_TEST_FAULT.with(|f| f.set(0));
        OPERAND_OBLIGATION_BYPASS_CONVERSION.with(|f| f.set(false));
    }

    #[test]
    fn operand_obligation_yield_and_await_controls() {
        for source in [
            "def run(t):\n    return f\"{(yield t)}\"\n",
            "async def run(t):\n    return f\"{await t}\"\n",
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            assert!(
                !parts
                    .gaps
                    .iter()
                    .any(|gap| gap.detail.contains("source operand obligation")),
                "{source}: {:#?}",
                parts.gaps
            );
        }
    }

    #[test]
    #[hardwon("#22027: explicit f-string conversion can abort before a format-spec walrus")]
    fn interpolation_conversion_abort_precedes_format_operand_write() {
        for conversion in [true, false] {
            let mark = if conversion { "!r" } else { "" };
            let source = format!(
                "def run(obj, clean):\n    x = 1\n    try:\n        f\"{{obj{mark}:{{(x := clean)}}}}\"\n    except Exception:\n        pass\n"
            );
            let parts = lower_fixture_named(&source, Some("run"));
            let tree = parse(&source);
            let named = first_node_of_kind(&tree, "named_expression");
            let result = value_for_node(&parts, named, SemanticValueKind::Temporary);
            let write = parts.points.iter().find(|point| point.events.iter().any(|event| {
                matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == result)
            })).expect("walrus write").id;
            let kind = if conversion {
                "type_conversion"
            } else {
                "format_expression"
            };
            let operation = first_node_of_kind(&tree, kind);
            let operation_span =
                brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(
                    operation,
                );
            let handler = first_node_of_kind(&tree, "pass_statement");
            let handler_span =
                brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(
                    handler,
                );
            let point_span = |point: ProgramPointId| {
                brokk_bifrost_analysis::analyzer::test_support::source_mapping_span(
                    &parts.source_mappings[parts.points[point.index()].source.index()],
                )
            };
            let exceptional = parts
                .control_edges
                .iter()
                .find(|edge| {
                    edge.kind == ControlEdgeKind::Exceptional
                        && point_span(edge.source_point) == operation_span
                })
                .expect("format operation has exceptional edge");
            let handler_point = parts
                .points
                .iter()
                .find(|point| point_span(point.id) == handler_span)
                .expect("handler point")
                .id;
            let reaches = |from, to| {
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    from,
                    to,
                    |point, pending| {
                        pending.extend(
                            parts
                                .control_edges
                                .iter()
                                .filter(|edge| edge.source_point == point)
                                .map(|edge| edge.target_point),
                        );
                    },
                )
            };
            assert!(
                reaches(exceptional.target_point, handler_point),
                "abort reaches handler"
            );
            let evidence = &parts.evidence_rows[exceptional.evidence.index()];
            if conversion {
                let ProofStatus::Unproven(reason) = &evidence.proof else {
                    panic!(
                        "pre-spec conversion abort must be unproven across Python 3.12 vs 3.13+: {evidence:#?}"
                    );
                };
                assert!(
                    matches!(
                        &evidence.completeness,
                        EvidenceCompleteness::Partial(partial) if partial == reason
                    ),
                    "unproven conversion abort must carry matching partial evidence: {evidence:#?}"
                );
                assert!(
                    parts.gaps.iter().any(|gap| {
                        gap.point == exceptional.target_point
                            && gap.subject == SemanticGapSubject::Point
                            && gap.capability == SemanticCapability::ExceptionalControlFlow
                            && gap.kind == SemanticGapKind::Unproven
                            && gap.evidence == exceptional.evidence
                    }),
                    "unproven conversion abort must attach a matching ExceptionalControlFlow gap"
                );
                assert!(
                    reaches(exceptional.source_point, write),
                    "normal conversion reaches write"
                );
                assert!(
                    !reaches(exceptional.target_point, write),
                    "conversion abort bypasses write"
                );
                let interpolation = first_node_of_kind(&tree, "interpolation");
                let interpolation_span =
                    brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(
                        interpolation,
                    );
                let terminal_exceptional = parts
                    .control_edges
                    .iter()
                    .find(|edge| {
                        edge.kind == ControlEdgeKind::Exceptional
                            && point_span(edge.source_point) == interpolation_span
                    })
                    .expect("interpolation terminal has proven post-spec exceptional edge");
                assert!(
                    matches!(
                        parts.evidence_rows[terminal_exceptional.evidence.index()].proof,
                        ProofStatus::Proven
                    ),
                    "post-spec terminal abort remains proven"
                );
                assert!(
                    reaches(write, terminal_exceptional.source_point),
                    "post-spec terminal abort follows write"
                );
                assert!(
                    reaches(terminal_exceptional.target_point, handler_point),
                    "post-spec terminal abort reaches handler"
                );
            } else {
                assert!(
                    matches!(evidence.proof, ProofStatus::Proven),
                    "no-conversion format abort remains proven: {evidence:#?}"
                );
                assert!(
                    reaches(write, exceptional.source_point),
                    "format abort follows write"
                );
                assert!(
                    !reaches(exceptional.source_point, write),
                    "format operation cannot precede write"
                );
            }
        }
    }

    #[test]
    fn module_variable_slot_shares_nested_writer_anchor_with_reader() {
        for module_binding in ["", "g = ''\n"] {
            let source = format!(
                "def outer():\n    def write(x):\n        global g\n        g = x\n{module_binding}def read():\n    return g\n"
            );
            let writer = lower_fixture_named(&source, Some("write"));
            let reader = lower_fixture_named(&source, Some("read"));
            let slot = |parts: &ProcedureSemanticsParts, store: bool| {
                let location = parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .find_map(|event| match event.effect {
                        SemanticEffect::MemoryStore {
                            kind: MemoryAccessKind::Static,
                            location,
                            ..
                        } if store => Some(location),
                        SemanticEffect::MemoryLoad {
                            kind: MemoryAccessKind::Static,
                            location,
                            ..
                        } if !store => Some(location),
                        _ => None,
                    })
                    .expect("the module slot is accessed");
                let MemoryLocationKind::Static { member } = &parts
                    .memory_locations
                    .iter()
                    .find(|entry| entry.id == location)
                    .unwrap()
                    .kind
                else {
                    panic!("static location");
                };
                member.clone()
            };
            let write = slot(&writer, true);
            let read = slot(&reader, false);
            assert_eq!(write, read);
            assert_eq!(
                write.declaration().segments().last().unwrap().kind(),
                DeclarationSegmentKind::Namespace
            );
            let expected = if module_binding.is_empty() {
                source.find("g = x").unwrap()
            } else {
                source.find("g = ''").unwrap()
            };
            assert_eq!(write.anchor().span().start_byte() as usize, expected);
        }
    }

    #[test]
    fn unstable_local_name_does_not_open_static_memory() {
        for source in [
            "def f():\n    Ｋ = 1\n    return Ｋ\n",
            "class C:\n    def f(self):\n        _C__g = 1\n        return __g\n",
        ] {
            let parts = lower_fixture_named(source, Some("f"));
            assert!(
                !parts
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::StaticMemory),
                "{source}"
            );
        }
    }

    #[test]
    fn unstable_declaration_only_does_not_open_static_memory() {
        for source in ["def Ｋ():\n    pass\npass\n", "import mod as Ｋ\n"] {
            let parts = lower_fixture_all(source)
                .into_iter()
                .find(|part| part.kind == ProcedureKind::Initializer)
                .expect("module initializer exists");
            assert!(
                !parts
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::StaticMemory),
                "{source}"
            );
        }
    }

    #[test]
    fn non_ascii_identifier_disables_every_module_slot() {
        let source = "import os\nＫ = 1\ndef f():\n    return os\n";
        let parts = lower_fixture_all(source);
        assert!(
            parts
                .iter()
                .flat_map(|part| &part.memory_locations)
                .all(|location| !matches!(location.kind, MemoryLocationKind::Static { .. }))
        );
        let function = parts
            .iter()
            .find(|part| part.locator.declaration().last_segment_name() == Some("f"))
            .unwrap();
        assert!(
            function
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::StaticMemory
                    && gap.kind == SemanticGapKind::Unsupported)
        );
    }

    #[test]
    fn unstable_parameter_with_global_directive_opens_static_memory() {
        let parts = lower_fixture_named(
            "class C:\n    def f(self, __x):\n        global g\n        return 1\n",
            Some("f"),
        );
        assert!(
            parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::StaticMemory
                    && gap.kind == SemanticGapKind::Unsupported)
        );
    }

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#19370: a local module alias kept a cross-module attribute read complete")]
    fn imported_module_alias_attribute_read_keeps_the_cross_module_gap() {
        for source in [
            "import m\ndef read():\n    alias = m\n    return alias.g\n",
            "import m\ndef read():\n    alias = m\n    return alias.g.h()\n",
        ] {
            let parts = lower_fixture_named(source, Some("read"));
            let gaps = parts
                .gaps
                .iter()
                .filter(|gap| {
                    gap.detail.as_ref() == "cross-module attribute values lack a shared module slot"
                })
                .count();
            assert_eq!(gaps, 1, "{source}: {:?}", parts.gaps);
        }
    }

    #[test]
    #[hardwon("#16962: a nested lambda body must not rebind the enclosing lambda frame")]
    fn nested_lambda_frame_rebinding_stays_in_its_executing_scope() {
        for (source, outer_rebinds, inner_rebinds) in [
            ("lambda: lambda: breakpoint()", false, true),
            ("lambda: lambda x=breakpoint(): x", true, false),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_python::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let outer = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .named_child(0)
                .unwrap();
            let inner = outer.child_by_field_name("body").unwrap();
            assert_eq!(inner.kind(), "lambda");
            assert_eq!(
                body_rebinds_locals_dynamically(source, outer, inner),
                outer_rebinds
            );
            assert_eq!(
                body_rebinds_locals_dynamically(
                    source,
                    inner,
                    inner.child_by_field_name("body").unwrap()
                ),
                inner_rebinds
            );
        }
    }
    #[test]
    #[hardwon(
        "#3345: A return expression is evaluated before finally cleanup, while procedure return publication waits until cleanup completes"
    )]
    fn cleanup_runs_between_return_evaluation_and_publication() {
        let source =
            "def make():\n    try:\n        return evaluate()\n    finally:\n        cleanup()\n";
        let parts = lower_fixture_named(source, Some("make"));
        let mut current = parts
            .points
            .iter()
            .find(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::Entry))
            })
            .expect("entry")
            .id;
        let mut visited = HashSet::default();
        let mut actions = Vec::new();
        loop {
            assert!(
                visited.insert(current),
                "straight-line fixture must not cycle"
            );
            for event in &parts.points[current.index()].events {
                match event.effect {
                    SemanticEffect::Invoke { call_site } => {
                        let call = &parts.call_sites[call_site.index()];
                        let span = parts.source_mappings[call.source.index()]
                            .locator
                            .anchor()
                            .span();
                        actions.push(&source[span.start_byte() as usize..span.end_byte() as usize]);
                    }
                    SemanticEffect::ProcedureReturn { .. } => actions.push("return"),
                    _ => {}
                }
            }
            let successors = parts
                .control_edges
                .iter()
                .filter(|edge| {
                    edge.source_point == current
                        && matches!(
                            edge.kind,
                            ControlEdgeKind::Normal | ControlEdgeKind::Cleanup
                        )
                })
                .collect::<Vec<_>>();
            match successors.as_slice() {
                [] => break,
                [edge] => current = edge.target_point,
                _ => panic!("fixture has one normal continuation: {successors:?}"),
            }
        }
        assert_eq!(actions, ["evaluate()", "cleanup()", "return"]);
    }

    #[test]
    #[hardwon(
        "06f88ba7aa70: A line-continued comparison must retain both conditional CFG outcomes after parsing"
    )]
    fn continued_comparison_preserves_both_control_outcomes() {
        let parts = lower_fixture_named(
            "def compare(left, right):\n    return left == \\\n        right\n",
            Some("compare"),
        );
        for kind in [
            ControlEdgeKind::ConditionalTrue,
            ControlEdgeKind::ConditionalFalse,
        ] {
            assert!(
                parts.control_edges.iter().any(|edge| edge.kind == kind),
                "a continued comparison must preserve {kind:?}"
            );
        }
    }

    #[test]
    // Review case for #16963: `{-1: x}` and `{None: x}` published an unresolved __setitem__ call.
    fn dict_display_builtin_constant_keys_publish_no_key_call_gap() {
        let key_call_gaps = |source: &str| {
            lower_fixture_named(source, Some("run"))
                .gaps
                .iter()
                .filter(|gap| {
                    gap.capability == SemanticCapability::Calls
                        && gap.detail.contains("dynamic subscript key is passed")
                })
                .count()
        };
        for source in [
            "def run(param):\n    d = {-1: param}\n    return d\n",
            "def run(param):\n    d = {None: param}\n    return d\n",
        ] {
            assert_eq!(key_call_gaps(source), 0, "{source}");
        }
        assert_eq!(
            key_call_gaps("def run(param, key):\n    d = {key: param}\n    return d\n"),
            1,
            "a dynamic display key still records its call"
        );
    }

    #[test]
    fn dictionary_key_proof_uses_only_the_selected_bindings() {
        let source = r#"def run():
    prefix = 'pay' + 'lo'
    key = prefix + 'ad'
    unrelated = 'un' + 'related'
    values = {'payload': 'clean'}
    values[key] = 'tainted'
    return values['payload']
"#;
        let parts = lower_fixture_named(source, Some("run"));
        let operator_gaps: Vec<_> = parts
            .gaps
            .iter()
            .filter(|gap| gap.detail.contains("operator, conversion"))
            .map(|gap| {
                let point = &parts.points[gap.point.index()];
                brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
                    &parts.source_mappings[point.source.index()],
                    source,
                )
            })
            .collect();
        assert_eq!(operator_gaps, ["'un' + 'related'"]);
        let payload_stores = parts
            .points
            .iter()
            .flat_map(|point| &point.events)
            .filter(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::MemoryStore { location, .. }
                        if matches!(&parts.memory_locations[location.index()].kind,
                            MemoryLocationKind::Property { key, .. } if key == "payload")
                )
            })
            .count();
        assert_eq!(payload_stores, 2);
    }

    #[test]
    fn dictionary_key_proof_preserves_user_subscription_gaps() {
        for source in [
            "def run(mapping):\n    mapping['private'] = 'tainted'\n    return mapping['payload']\n",
            "def run(custom_key):\n    mapping = {custom_key: 'clean'}\n    mapping['private'] = 'tainted'\n    return mapping['payload']\n",
            "def run(context):\n    mapping = {'payload': 'clean'}\n    with context as mapping['payload']:\n        pass\n    mapping['private'] = 'tainted'\n    return mapping['payload']\n",
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            assert!(
                parts.gaps.iter().any(|gap| {
                    gap.capability == SemanticCapability::Calls
                        && gap.detail.as_ref()
                            == "subscription special-method invocation requires type refinement"
                        && matches!(
                            gap.subject,
                            SemanticGapSubject::MemoryLocation(location)
                                if matches!(&parts.memory_locations[location.index()].kind,
                                    MemoryLocationKind::Property { key, .. } if key == "private")
                        )
                }),
                "{source}\nStore dispatch gaps: {:?}",
                parts.gaps
            );
            assert!(
                parts.gaps.iter().any(|gap| {
                    gap.capability == SemanticCapability::FieldMemory
                        && matches!(
                            gap.subject,
                            SemanticGapSubject::MemoryLocation(location)
                                if matches!(&parts.memory_locations[location.index()].kind,
                                    MemoryLocationKind::Property { key, .. } if key == "payload")
                        )
                }),
                "{source}\nKeyed read gaps: {:?}",
                parts.gaps
            );
        }
    }

    #[test]
    fn python_attribute_read_lowers_its_implicit_abort_edge() {
        let parts = lower_fixture_named("def read(value):\n    return value.field\n", Some("read"));
        let access = parts
            .gaps
            .iter()
            .find(|gap| {
                gap.capability == SemanticCapability::Calls
                    && gap.detail.as_ref()
                        == "descriptor or special-method invocation requires type refinement"
            })
            .expect("the Python attribute keeps its value-level descriptor claim")
            .point;
        assert!(
            parts.control_edges.iter().any(|edge| {
                edge.source_point == access && edge.kind == ControlEdgeKind::Exceptional
            }),
            "the attribute read must lower its implicit abort edge: {:?}",
            parts.control_edges
        );
        assert!(
            !parts.gaps.iter().any(|gap| {
                gap.capability == SemanticCapability::ExceptionalControlFlow
                    && gap.subject == SemanticGapSubject::Point
            }),
            "a lowered abort edge must not also declare the abort unmodeled: {:?}",
            parts.gaps
        );
    }

    #[test]
    fn comma_expression_allocates_a_tuple_without_parentheses() {
        let parts = lower_fixture_named("def pair():\n    return 1, 2\n", Some("pair"));
        let [allocation] = parts.allocations.as_slice() else {
            panic!(
                "comma expression must allocate one tuple: {:?}",
                parts.allocations
            );
        };
        assert_eq!(allocation.kind, AllocationKind::Array);
        let value = &parts.values[allocation.result.index()];
        let mapping = &parts.source_mappings[value.source.index()];
        let span = mapping.locator.anchor().span();
        assert_eq!(
            &"def pair():\n    return 1, 2\n"[span.start_byte() as usize..span.end_byte() as usize],
            "1, 2"
        );
    }

    #[test]
    #[hardwon("#17023: private binding aliases share locals without crossing lexical scopes")]
    fn private_names_share_one_local_and_keep_directives_open() {
        for (source, locals) in [
            (
                "class C:\n    def run(self):\n        __x = 1\n        _C__x = 2\n        return __x\n",
                1,
            ),
            (
                "def run():\n    __x = 1\n    _C__x = 2\n    return __x\n",
                2,
            ),
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            assert_eq!(
                parts
                    .values
                    .iter()
                    .filter(|value| matches!(value.kind, SemanticValueKind::Local))
                    .count(),
                locals,
                "{source}"
            );
        }
        for (directive, binding, read) in [
            ("global __x", "_C__x", "__x"),
            ("global _C__x", "__x", "_C__x"),
            ("nonlocal __x", "_C__x", "__x"),
            ("nonlocal _C__x", "__x", "_C__x"),
        ] {
            let source = format!(
                "class C:\n    def outer(self):\n        __x = 0\n        def run():\n            {directive}\n            {binding} = 1\n            return {read}\n"
            );
            let parts = lower_fixture_named(&source, Some("run"));
            assert!(
                !parts
                    .values
                    .iter()
                    .any(|value| matches!(value.kind, SemanticValueKind::Local)),
                "{source}"
            );
            assert!(
                parts
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::Captures),
                "{source}"
            );
        }
        for (binding, directive, read) in [("__x", "_C__x", "__x"), ("_C__x", "__x", "_C__x")] {
            let source = format!(
                "class C:\n    def outer(self):\n        {binding} = 1\n        def inner():\n            nonlocal {directive}\n            {directive} = 2\n        return {read}\n"
            );
            let parts = lower_fixture_named(&source, Some("outer"));
            assert!(
                parts.gaps.iter().any(|gap| gap
                    .detail
                    .contains("nested nonlocal declaration can rebind")),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#17023: typed and variadic private parameters use their individual compiler names")]
    fn private_parameter_slots_and_walrus_use_compiler_names() {
        let source = "class C:\n    def run(self, __x: int, *__args, **__kwargs):\n        (__y := _C__x)\n        return _C__y\n";
        let parts = lower_fixture_named(source, Some("run"));
        for expected in ["_C__x", "_C__args", "_C__kwargs"] {
            assert!(parts.values.iter().any(|value| matches!(&value.kind, SemanticValueKind::Parameter { name: Some(name), .. } if name.as_ref() == expected)), "{expected}");
        }
        let tree = parse(source);
        let read_start = source.rfind("_C__y").unwrap();
        let read = tree
            .root_node()
            .named_descendant_for_byte_range(read_start, read_start + "_C__y".len())
            .unwrap();
        let parameter = parts.values.iter().find(|value| matches!(&value.kind, SemanticValueKind::Parameter { name: Some(name), .. } if name.as_ref() == "_C__x")).unwrap().id;
        let read = value_for_node(&parts, read, SemanticValueKind::Temporary);
        assert!(flow_reaches(&parts, parameter, read));
    }

    #[test]
    #[hardwon("#17023: private comprehension binders do not alias enclosing parameters")]
    fn private_comprehension_slot_uses_compiler_spelling() {
        let source = "class C:\n    def run(self, __item):\n        return [_C__item for __item in ('local',)]\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let class = tree.root_node().named_child(0).unwrap();
        let callable = required_field(class, "body")
            .unwrap()
            .named_child(0)
            .unwrap();
        let comprehension = required_field(callable, "body")
            .unwrap()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        let body = required_field(comprehension, "body").unwrap();
        let target = required_field(comprehension.named_child(1).unwrap(), "left").unwrap();
        let parameter = parts.values.iter().find(|value| matches!(&value.kind, SemanticValueKind::Parameter { name: Some(name), .. } if name.as_ref() == "_C__item")).unwrap().id;
        let target = value_for_node(&parts, target, SemanticValueKind::Local);
        let body = value_for_node(&parts, body, SemanticValueKind::Temporary);
        assert!(flow_reaches(&parts, target, body));
        assert!(!flow_reaches(&parts, parameter, body));
    }

    #[test]
    #[hardwon("#17023: private module reads remain open and keep their runtime receiver")]
    fn private_module_alias_fallback_remains_open() {
        for (read, rebind) in [
            ("__pkg", ""),
            ("_C__pkg", ""),
            ("__pkg", "_C__pkg = object()\n"),
            ("_C__pkg", "_C__pkg = object()\n"),
        ] {
            let source = format!(
                "import pkg as _C__pkg\n{rebind}class C:\n    def run(self):\n        return {read}.f()\n"
            );
            let parts = lower_fixture_named(&source, Some("run"));
            assert!(
                parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .any(|event| matches!(
                        &event.effect,
                        SemanticEffect::CallableReference { callable, .. }
                            if matches!(callable.kind, CallableReferenceKind::BoundMethod)
                                && callable.bound_receiver.is_some()
                    )),
                "{source}"
            );
            assert!(
                !parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .any(|event| matches!(
                        event.effect,
                        SemanticEffect::MemoryLoad {
                            kind: MemoryAccessKind::Static,
                            ..
                        }
                    )),
                "{source}"
            );
            assert!(
                parts
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::DynamicDispatch),
                "{source}"
            );
        }
        let parts = lower_fixture_named(
            "import pkg\nclass C:\n    def run(self):\n        return pkg.f()\n",
            Some("run"),
        );
        assert!(
            parts
                .points
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| matches!(
                    &event.effect,
                    SemanticEffect::CallableReference { callable, .. }
                        if matches!(callable.kind, CallableReferenceKind::ModuleQualified { .. })
                ))
        );
    }

    #[test]
    #[hardwon("#17023: private aliases cannot seed authored-name module proofs")]
    fn private_alias_chain_cannot_launder_module_namespace() {
        for body in [
            "__alias = pkg\n        _C__alias = other\n        return __alias.run()",
            "__alias = pkg\n        ordinary = _C__alias\n        return ordinary.run()",
            "first = pkg\n        _C__alias = first\n        __alias = other\n        final_alias = _C__alias\n        return final_alias.run()",
        ] {
            let source =
                format!("import pkg\nclass C:\n    def run(self, other):\n        {body}\n");
            let parts = lower_fixture_named(&source, Some("run"));
            assert!(
                parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .any(|event| matches!(
                        &event.effect,
                        SemanticEffect::CallableReference { callable, .. }
                            if matches!(callable.kind, CallableReferenceKind::BoundMethod)
                                && callable.bound_receiver.is_some()
                    )),
                "{source}"
            );
            assert!(
                parts
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::DynamicDispatch),
                "{source}"
            );
        }
        let source = "import pkg\nclass C:\n    def run(self):\n        first = pkg\n        second = first\n        return second.run()\n";
        let parts = lower_fixture_named(source, Some("run"));
        assert!(
            parts
                .points
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| matches!(
                    &event.effect,
                    SemanticEffect::CallableReference { callable, .. }
                        if matches!(callable.kind, CallableReferenceKind::ModuleQualified { .. })
                ))
        );
    }

    #[test]
    #[hardwon("#17023: names ending in double underscores are ordinary module bindings")]
    fn ordinary_dunder_suffix_keeps_module_fallback_and_heap_proof() {
        let source = "import pkg as _C__client__\nclass C:\n    def run(self):\n        return _C__client__\n";
        let parts = lower_fixture_named(source, Some("run"));
        assert!(
            parts
                .points
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| matches!(
                    event.effect,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Static,
                        ..
                    }
                ))
        );

        let source = "class C:\n    def run(self):\n        _C__items__ = (0,)\n        return _C__items__[0]\n";
        let tree = parse(source);
        let callable = first_node_of_kind(&tree, "function_definition");
        let proofs = heap_binding_proofs(
            callable,
            source,
            &HashSet::default(),
            &HashMap::default(),
            || true,
        )
        .unwrap();
        assert!(proofs.known_sequences.contains("_C__items__"));
        assert!(!python_potential_private_slot("_C__client__", Some("_C__")));
        assert!(python_potential_private_slot("_C__client", Some("_C__")));
        assert!(python_potential_private_slot("__client", Some("_C__")));
    }

    #[test]
    #[hardwon("#17023: lexical spelling reuses the procedure class context")]
    fn procedure_private_names_match_node_context_for_deep_wide_reads() {
        for header in ["", "class _C:\n", "class ___:\n"] {
            let indent = if header.is_empty() { "" } else { "    " };
            let mut source = format!("{header}{indent}def run(__arg):\n");
            for index in 0..128 {
                let nested = format!("{}__arg{}", "(".repeat(64), ")".repeat(64));
                source.push_str(&format!("{indent}    __v{index} = {nested}\n"));
            }
            source.push_str(&format!("{indent}    return __arg, __keep__, _C__arg\n"));
            let tree = parse(&source);
            let callable = first_node_of_kind(&tree, "function_definition");
            let probe = python_semantic_name_for("__probe", callable, &source);
            let prefix =
                (probe.as_ref() != "__probe").then(|| probe.strip_suffix("probe").unwrap());
            let mut nodes = vec![callable];
            let mut names = 0;
            while let Some(node) = nodes.pop() {
                if node.kind() == "identifier" {
                    let written = &source[node.byte_range()];
                    assert_eq!(
                        python_procedure_name(written, prefix),
                        python_semantic_name(node, &source)
                    );
                    names += 1;
                }
                nodes.extend(named_children(node));
            }
            assert!(
                names >= 258,
                "fixture must exercise repeated reads and writes"
            );
        }
    }

    #[test]
    fn deep_wide_private_lexical_lowering_preserves_parameter_flow() {
        let mut source = String::from("class C:\n    def run(self, __arg):\n");
        for index in 0..32 {
            source.push_str(&format!(
                "        __v{index} = {}__arg{}\n",
                "(".repeat(24),
                ")".repeat(24)
            ));
        }
        source.push_str("        return __arg\n");
        let parts = lower_fixture_named(&source, Some("run"));
        let parameter = parts
            .values
            .iter()
            .find(|value| {
                matches!(&value.kind,
            SemanticValueKind::Parameter { name: Some(name), .. } if name.as_ref() == "_C__arg")
            })
            .expect("compiler-spelled parameter")
            .id;
        let tree = parse(&source);
        let start = source.rfind("__arg").unwrap();
        let read = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + 5)
            .unwrap();
        let read = value_for_node(&parts, read, SemanticValueKind::Temporary);
        assert!(flow_reaches(&parts, parameter, read));
    }

    #[test]
    fn procedure_private_context_tracks_nested_class_headers_and_bodies() {
        let source = "class C:\n    def outer(self):\n        class __Inner(__base):\n            def inner(self):\n                return __value\n        class ___:\n            def plain(self):\n                return __value\n";
        let tree = parse(source);
        let mut nodes = vec![tree.root_node()];
        let mut callables = Vec::new();
        let mut classes = Vec::new();
        while let Some(node) = nodes.pop() {
            if node.kind() == "function_definition" {
                callables.push(node);
            }
            if node.kind() == "class_definition" {
                classes.push(node);
            }
            nodes.extend(named_children(node));
        }
        for callable in callables {
            let probe = python_semantic_name_for("__probe", callable, source);
            let prefix =
                (probe.as_ref() != "__probe").then(|| probe.strip_suffix("probe").unwrap());
            let mut children = vec![callable.child_by_field_name("body").unwrap()];
            while let Some(node) = children.pop() {
                if node.kind() == "identifier" {
                    let name = &source[node.byte_range()];
                    assert_eq!(
                        python_procedure_name(name, prefix),
                        python_semantic_name(node, source)
                    );
                }
                if node.kind() == "class_definition" {
                    let body = node.child_by_field_name("body");
                    children.extend(
                        named_children(node)
                            .into_iter()
                            .filter(|child| Some(*child) != body),
                    );
                } else if node.kind() != "function_definition" {
                    children.extend(named_children(node));
                }
            }
        }
        assert_eq!(classes.len(), 3);
    }

    #[test]
    #[hardwon("#17023: private heap guard adds no nested-callable traversal")]
    fn private_heap_guard_preserves_nested_walk_work() {
        fn measure(count: usize) -> (usize, usize) {
            let mut source = String::from(
                "class C:\n    def run(self):\n        items = []\n        def nested():\n",
            );
            for index in 0..count {
                source.push_str(&format!("            unrelated_{index} = 0\n"));
            }
            source.push_str("        return items[0]\n");
            let tree = parse(&source);
            let callable = first_node_of_kind(&tree, "function_definition");
            let nested = callable
                .child_by_field_name("body")
                .unwrap()
                .named_child(1)
                .unwrap();
            let mut nodes = vec![nested];
            let mut nested_count = 0;
            while let Some(node) = nodes.pop() {
                nested_count += 1;
                nodes.extend(heap_occurrence_children(node));
            }
            let mut work = 0;
            let proofs = heap_binding_proofs(
                callable,
                &source,
                &HashSet::default(),
                &HashMap::default(),
                || {
                    work += 1;
                    true
                },
            )
            .unwrap();
            assert!(proofs.known_lists.contains("items"));
            (work, nested_count)
        }
        let (small_work, small_nodes) = measure(1);
        let (large_work, large_nodes) = measure(64);
        // The existing occurrence and capture walks each inspect these nodes;
        // private-slot discovery must not introduce a third nested walk.
        assert_eq!(large_work - small_work, 2 * (large_nodes - small_nodes));
    }

    #[test]
    #[hardwon("#17023: raw-name heap proofs must not certify private alias slots")]
    fn private_slots_do_not_seed_raw_heap_proofs() {
        let source = "class C:\n    def run(self):\n        __items = (0,)\n        _C__items = other\n        return __items[0]\n";
        let tree = parse(source);
        let class = tree.root_node().named_child(0).unwrap();
        let callable = required_field(class, "body")
            .unwrap()
            .named_child(0)
            .unwrap();
        let proofs = heap_binding_proofs(
            callable,
            source,
            &HashSet::default(),
            &HashMap::default(),
            || true,
        )
        .unwrap();
        assert!(!proofs.known_sequences.contains("__items"));
        assert!(!proofs.known_sequences.contains("_C__items"));
    }

    #[test]
    fn comprehension_target_flow_is_distinct_from_the_enclosing_parameter() {
        let source = "def run(item):\n    return [item for item in ('local',)]\n";
        let parts = lower_fixture_named(source, Some("run"));
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let function = tree.root_node().named_child(0).unwrap();
        let comprehension = required_field(function, "body")
            .unwrap()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        assert_eq!(comprehension.kind(), "list_comprehension");
        let body = required_field(comprehension, "body").unwrap();
        let target = required_field(comprehension.named_child(1).unwrap(), "left").unwrap();
        let parameter = parts
            .values
            .iter()
            .find(|value| matches!(value.kind, SemanticValueKind::Parameter { ordinal: 0, .. }))
            .unwrap()
            .id;
        let target = value_for_node(&parts, target, SemanticValueKind::Local);
        let body = value_for_node(&parts, body, SemanticValueKind::Temporary);
        assert!(flow_reaches(&parts, target, body));
        assert!(!flow_reaches(&parts, parameter, body));
    }

    fn value_for_node(
        parts: &ProcedureSemanticsParts,
        node: Node<'_>,
        expected_kind: SemanticValueKind,
    ) -> ValueId {
        parts
            .values
            .iter()
            .find(|value| {
                value.kind == expected_kind
                    && parts
                        .source_mappings
                        .get(value.source.index())
                        .is_some_and(|mapping| {
                            let span =
                                brokk_bifrost_analysis::analyzer::test_support::source_mapping_span(
                                    mapping,
                                );
                            span.start_byte() as usize == node.start_byte()
                                && span.end_byte() as usize == node.end_byte()
                        })
            })
            .map(|value| value.id)
            .unwrap_or_else(|| {
                panic!(
                    "missing {:?} value for {} at {}..{}",
                    expected_kind,
                    node.kind(),
                    node.start_byte(),
                    node.end_byte()
                )
            })
    }

    fn flow_reaches(parts: &ProcedureSemanticsParts, source: ValueId, target: ValueId) -> bool {
        brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
            source,
            target,
            |current, pending| {
                for event in parts.points.iter().flat_map(|point| point.events.iter()) {
                    if let SemanticEffect::ValueFlow {
                        source: flow_source,
                        target: flow_target,
                        ..
                    } = &event.effect
                        && *flow_source == current
                    {
                        pending.push(*flow_target);
                    }
                }
            },
        )
    }

    #[test]
    #[hardwon(
        "#2317: Nested arithmetic must carry source flow through both operators while excluding an equal-valued unrelated literal"
    )]
    fn nested_arithmetic_flows_into_result_without_targeting_literal() {
        let source =
            "def compute(value):\n    result = (value * 3) + 7\n    safe = 7\n    return result\n";
        let parts = lower_fixture(source);

        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar is valid");
        let tree = parser.parse(source, None).expect("fixture parses");
        let function = tree
            .root_node()
            .named_child(0)
            .expect("function definition is present");
        let body = function
            .child_by_field_name("body")
            .expect("function body is present");
        let assignment_statement = body
            .named_child(0)
            .expect("computed assignment statement is present");
        assert_eq!(assignment_statement.kind(), "expression_statement");
        let assignment =
            first_named_child(assignment_statement).expect("computed assignment is present");
        let outer = assignment
            .child_by_field_name("right")
            .expect("outer operator is present");
        let parenthesized = outer
            .child_by_field_name("left")
            .expect("parenthesized operand is present");
        let inner = parenthesized
            .named_child(0)
            .expect("inner operator is present");
        let source_value = inner
            .child_by_field_name("left")
            .expect("source operand is present");
        let safe_statement = body
            .named_child(1)
            .expect("unrelated constant assignment statement is present");
        assert_eq!(safe_statement.kind(), "expression_statement");
        let safe_assignment =
            first_named_child(safe_statement).expect("unrelated constant assignment is present");
        let unrelated_literal = safe_assignment
            .child_by_field_name("right")
            .expect("unrelated literal is present");

        let source_value = value_for_node(&parts, source_value, SemanticValueKind::Temporary);
        let inner = value_for_node(&parts, inner, SemanticValueKind::Temporary);
        let parenthesized = value_for_node(&parts, parenthesized, SemanticValueKind::Temporary);
        let outer = value_for_node(&parts, outer, SemanticValueKind::Temporary);
        let unrelated_literal = value_for_node(
            &parts,
            unrelated_literal,
            SemanticValueKind::UnsignedInteger(7),
        );
        let (flows, assignments) = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .fold(
                (Vec::new(), Vec::new()),
                |(mut flows, mut assignments), event| {
                    match &event.effect {
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source,
                            target,
                        } => flows.push((*source, *target)),
                        SemanticEffect::Assignment { target, value } => {
                            assignments.push((*value, *target))
                        }
                        _ => {}
                    }
                    (flows, assignments)
                },
            );

        assert!(flows.contains(&(source_value, inner)));
        assert!(assignments.contains(&(inner, parenthesized)));
        assert!(flows.contains(&(parenthesized, outer)));
        assert!(flows.iter().all(|(_, target)| *target != unrelated_literal));
    }

    #[test]
    fn unpacking_assignment_publishes_rhs_values_in_target_order() {
        let source = "def swap(left, right):\n    left, right = right, left\n    return left\n";
        let parts = lower_fixture_named(source, Some("swap"));
        let tree = parse(source);
        let function = first_node_of_kind(&tree, "function_definition");
        let body = function.child_by_field_name("body").expect("function body");
        let assignment =
            first_assignment_with_left_kind(body, "pattern_list", Some("expression_list"));
        let left = assignment
            .child_by_field_name("left")
            .expect("assignment target");
        let right = assignment
            .child_by_field_name("right")
            .expect("assignment source");
        let targets = named_children(left);
        let sources = named_children(right);
        assert_eq!(targets.len(), 2);
        assert_eq!(sources.len(), 2);
        let parameters = function
            .child_by_field_name("parameters")
            .expect("function parameters");
        let parameters = named_children(parameters);
        let target_left = value_for_node(
            &parts,
            parameters[0],
            SemanticValueKind::Parameter {
                ordinal: 0,
                multiplicity: FormalMultiplicity::One,
                name: Some("left".into()),
                passing_mode: FormalParameterPassingMode::PositionalOrNamed,
            },
        );
        let target_right = value_for_node(
            &parts,
            parameters[1],
            SemanticValueKind::Parameter {
                ordinal: 1,
                multiplicity: FormalMultiplicity::One,
                name: Some("right".into()),
                passing_mode: FormalParameterPassingMode::PositionalOrNamed,
            },
        );
        let source_right = value_for_node(&parts, sources[0], SemanticValueKind::Temporary);
        let source_left = value_for_node(&parts, sources[1], SemanticValueKind::Temporary);
        let assignments = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .filter_map(|event| match event.effect {
                SemanticEffect::Assignment { target, value } => Some((target, value)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(assignments.contains(&(target_left, source_right)));
        assert!(assignments.contains(&(target_right, source_left)));

        // Nested boundaries must keep captured literal sources paired with
        // their leaves; a starred middle does not displace the suffix.
        let source = "def unpack():\n    first, (second, *rest, last), tail = 1, (2, 3, 4, 5), 6\n    return tail\n";
        let parts = lower_fixture_named(source, Some("unpack"));
        let binding_name = |id: ValueId| {
            let value = &parts.values[id.index()];
            if value.kind != SemanticValueKind::Local {
                return None;
            }
            let span = brokk_bifrost_analysis::analyzer::test_support::source_mapping_span(
                &parts.source_mappings[value.source.index()],
            );
            Some(&source[span.start_byte() as usize..span.end_byte() as usize])
        };
        let assignments = parts
            .points
            .iter()
            .flat_map(|point| &point.events)
            .filter_map(|event| match event.effect {
                SemanticEffect::Assignment { target, value } => {
                    binding_name(target).map(|name| (name, value))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let literal_writes = assignments
            .iter()
            .filter_map(|(name, value)| match parts.values[value.index()].kind {
                SemanticValueKind::UnsignedInteger(value) => Some((*name, value)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            literal_writes,
            [("first", 1), ("second", 2), ("last", 5), ("tail", 6)]
        );
        let rest = assignments
            .iter()
            .find(|(name, _)| *name == "rest")
            .expect("the starred target is still assigned")
            .1;
        assert_eq!(
            parts.values[rest.index()].kind,
            SemanticValueKind::LanguageDefined(PYTHON_UNKNOWN_UNPACK_ELEMENT.into())
        );
    }

    #[test]
    fn runtime_unpacking_publishes_ordered_index_loads() {
        let parts = lower_fixture_named(
            "def unpack():\n    first, second = make()\n    return first\n",
            Some("unpack"),
        );
        let result = parts
            .call_sites
            .iter()
            .find(|call| call.normal_result_values().next().is_some())
            .and_then(|call| call.normal_result_values().next())
            .expect("make() has a normal result");
        let mut loads = parts
            .points
            .iter()
            .flat_map(|point| &point.events)
            .filter_map(|event| {
                let SemanticEffect::MemoryLoad {
                    location,
                    result: loaded,
                    ..
                } = event.effect
                else {
                    return None;
                };
                let MemoryLocationKind::Index {
                    base,
                    constant_index,
                    ..
                } = parts.memory_locations[location.index()].kind
                else {
                    return None;
                };
                (base == result).then_some((constant_index, loaded))
            })
            .collect::<Vec<_>>();
        loads.sort_unstable_by_key(|(index, _)| *index);
        assert_eq!(
            loads.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
            [Some(0), Some(1)]
        );
        let assigned = parts
            .points
            .iter()
            .flat_map(|point| &point.events)
            .filter_map(|event| match event.effect {
                SemanticEffect::Assignment { value, .. } => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(loads.iter().all(|(_, value)| assigned.contains(value)));
    }

    fn range_is_non_empty(source: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar must load");
        let tree = parser
            .parse(source, None)
            .expect("Python source must parse");
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call"
                && node
                    .child_by_field_name("function")
                    .is_some_and(|function| node_text(source, function) == Some("range"))
            {
                return non_empty_python_range(source, node);
            }
            stack.extend(named_children(node).into_iter().rev());
        }
        panic!("range call missing from Python fixture");
    }

    #[test]
    #[hardwon(
        "#2318: Only a parsed range with a positive literal extent can prove the first loop iteration; zero and dynamic extents stay unproven"
    )]
    fn literal_range_shape_proves_non_empty_first_iteration() {
        assert!(range_is_non_empty("for item in range(3):\n    pass\n"));
        assert!(!range_is_non_empty("for item in range(0):\n    pass\n"));
        assert!(!range_is_non_empty("for item in range(limit):\n    pass\n"));
    }

    fn parse(source: &str) -> tree_sitter::Tree {
        brokk_bifrost_python::declarations::parse_python_tree(source).expect("Python source parses")
    }

    fn first_node_of_kind<'tree>(tree: &'tree tree_sitter::Tree, kind: &str) -> Node<'tree> {
        first_node_of_kind_in(tree.root_node(), kind)
    }

    fn first_node_of_kind_in<'tree>(root: Node<'tree>, kind: &str) -> Node<'tree> {
        brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(
            root, kind,
        )
        .unwrap_or_else(|| panic!("missing {kind} node"))
    }

    fn first_assignment_with_left_kind<'tree>(
        root: Node<'tree>,
        left_kind: &str,
        right_kind: Option<&str>,
    ) -> Node<'tree> {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.kind() == "assignment"
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| left.kind() == left_kind)
                && right_kind.is_none_or(|kind| {
                    node.child_by_field_name("right")
                        .is_some_and(|right| right.kind() == kind)
                })
            {
                return node;
            }
            stack.extend(named_children(node).into_iter().rev());
        }
        panic!("missing assignment with {left_kind} left");
    }

    #[test]
    #[hardwon(
        "022c638dab56: One prepared source shares field evidence across procedures, but a changed source with a dynamic hook must not reuse the previous proof"
    )]
    fn file_instance_proofs_are_shared_and_scoped_to_the_prepared_source() {
        let proven_source = r#"class Holder:
    def __init__(self):
        self.value = 0

def first():
    item = Holder()
    return item.value

def second():
    item = Holder()
    return item.value
"#;
        let edited_source = r#"class Holder:
    def __init__(self):
        self.value = 0
    def __getattribute__(self, name):
        return object.__getattribute__(self, name)

def first():
    item = Holder()
    return item.value
"#;
        let lowerer = fixture_lowerer();
        let proven = lower_fixture_all_with(&lowerer, proven_source);
        let edited = lower_fixture_all_with(&lowerer, edited_source);
        fn named<'a>(
            procedures: &'a [ProcedureSemanticsParts],
            name: &str,
        ) -> &'a ProcedureSemanticsParts {
            procedures
                .iter()
                .find(|parts| {
                    parts
                        .locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap_or_else(|| panic!("missing lowered procedure {name}"))
        }
        let field_load = |parts: &ProcedureSemanticsParts| {
            parts
                .points
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::MemoryLoad {
                            kind: MemoryAccessKind::Field,
                            ..
                        }
                    )
                })
        };
        let descriptor_gap = |parts: &ProcedureSemanticsParts| {
            parts.gaps.iter().any(|gap| {
                gap.detail.as_ref()
                    == "descriptor or special-method invocation requires type refinement"
            })
        };

        for name in ["first", "second"] {
            let parts = named(&proven, name);
            assert!(field_load(parts), "{name} must lower its field read");
            assert!(
                !descriptor_gap(parts),
                "{name} must consume the class proof"
            );
        }
        let edited_first = named(&edited, "first");
        assert!(
            field_load(edited_first),
            "edited read still lowers a field load"
        );
        assert!(
            descriptor_gap(edited_first),
            "a proof from the previous prepared source must not survive an edit"
        );
    }

    #[test]
    fn defaults_are_saved_values_not_callee_calls_or_allocations() {
        let source = "class Token:\n    pass\ndef target(x=Token(), *, items=[]):\n    return x\n";
        let parts = lower_fixture_named(source, Some("target"));
        let defaults = parts
            .values
            .iter()
            .filter_map(|value| match value.kind {
                SemanticValueKind::DefaultArgument { ordinal } => Some(ordinal),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(defaults, [0, 1]);
        assert!(
            parts.call_sites.is_empty(),
            "defaults are not evaluated by calling target"
        );
        assert!(
            parts.allocations.is_empty(),
            "a mutable default is not fresh on each call"
        );
    }

    #[test]
    fn enclosing_inventory_preserves_shadowing_and_explicit_global_resolution() {
        for (declaration, proven) in [("", false), ("        global Holder\n", true)] {
            let source = format!(
                "class Holder:\n    def __init__(self):\n        self.value = 0\ndef outer(Holder):\n    def inner():\n{declaration}        Holder()\n"
            );
            let parts = lower_fixture_named(&source, Some("inner"));
            let [call] = parts.call_sites.as_slice() else {
                panic!("inner must contain exactly one call")
            };
            assert_eq!(
                matches!(
                    call.declared_targets,
                    CallableTargetResolution::Proven(CallableTarget::Local(_))
                ),
                proven,
                "{source}: {:?}",
                call.declared_targets
            );
        }
    }

    #[test]
    fn exception_subclass_requires_inert_class_body() {
        let supported = "class FlowException(Exception):\n    # inert\n    pass\n";
        let supported_tree = parse(supported);
        let supported_class = first_node_of_kind(&supported_tree, "class_definition");
        assert!(class_field_proof(supported_class, supported, true, false).is_some());

        let executable = "class FlowException(Exception):\n    register_hook()\n";
        let executable_tree = parse(executable);
        let executable_class = first_node_of_kind(&executable_tree, "class_definition");
        assert!(class_field_proof(executable_class, executable, true, false).is_none());

        let executable_with_initializer = "class FlowException(Exception):\n    def __init__(self):\n        self.value = 0\n    register_hook()\n";
        let executable_with_initializer_tree = parse(executable_with_initializer);
        let executable_with_initializer_class =
            first_node_of_kind(&executable_with_initializer_tree, "class_definition");
        assert!(
            class_field_proof(
                executable_with_initializer_class,
                executable_with_initializer,
                true,
                false
            )
            .is_none()
        );
    }

    #[test]
    fn module_wildcard_import_does_not_prove_exception_builtin() {
        let source = r#"from providers import *

class FlowException(Exception):
    pass

def run():
    flow = FlowException()
    try:
        raise flow
    except FlowException as caught:
        return caught
"#;
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let clause = first_node_of_kind(&tree, "except_clause");
        let (_, binder) = precise_except_shape(clause).expect("except binder shape");
        let binder_value = value_for_node(&parts, binder, SemanticValueKind::Local);

        assert_except_type_evaluation_gap(&parts);
        assert!(
            !parts
                .points
                .iter()
                .flat_map(|point| point.events.iter())
                .any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::ValueFlow { target, .. } if target == binder_value
                    )
                })
        );
    }

    #[test]
    #[hardwon(
        "#2311: A conditional initializer write combined with custom attribute dispatch must not yield a closed instance-field proof"
    )]
    fn dynamic_hooks_and_conditional_fields_remain_unproven() {
        let source = "class Holder:\n    def __init__(self):\n        if ready():\n            self.value = 0\n    def __getattribute__(self, name):\n        return object.__getattribute__(self, name)\n";
        let tree = parse(source);
        let class = first_node_of_kind(&tree, "class_definition");
        assert!(class_field_proof(class, source, true, false).is_none());
    }

    #[test]
    fn closed_list_load_proofs_reject_escapes_and_expanded_initialization() {
        for (source, closed) in [
            ("def run():\n    values = [1]\n    return values[0]\n", true),
            (
                "def run():\n    values = [1]\n    alias = values\n    return alias[0]\n",
                true,
            ),
            (
                "def run(mutate):\n    values = [1]\n    mutate(values)\n    return values[0]\n",
                false,
            ),
            (
                "def run(mutate):\n    values = [1]\n    for n in (0, 1):\n        item = values[0]\n        mutate(values)\n",
                false,
            ),
            (
                "def run():\n    values = [*(1,)]\n    return values[0]\n",
                false,
            ),
            (
                "def run():\n    values = [1, 2]\n    del values[0]\n    return values[0]\n",
                false,
            ),
            ("def run(values):\n    return values[0]\n", false),
        ] {
            let tree = parse(source);
            let callable = first_node_of_kind(&tree, "function_definition");
            let spans = closed_sequence_load_spans(callable, source, || true).unwrap();
            assert_eq!(!spans.is_empty(), closed, "{source}: {spans:?}");
            assert!(closed_sequence_load_spans(callable, source, || false).is_none());
        }
    }

    #[test]
    fn local_list_identifier_inventory_matches_prior_scope_and_target_rules() {
        let source = "def run(item, other):\n    plain = 'fixed'\n    values = []\n    values.append(item)\n    def nested(item=item):\n        return item\n    fn = lambda: other\n    a = [item for item in other]\n    b = {item for item in other}\n    c = {item: other for item in other}\n    d = (item for item in other)\n    class Inner:\n        member = other\n    result = values[0]\n    return result\n";
        let tree = parse(source);
        let callable = first_node_of_kind(&tree, "function_definition");
        let (nodes, names) = local_list_inventory(callable, source, 4096).unwrap();
        assert!(local_list_inventory(callable, source, nodes.len()).is_some());
        assert!(local_list_inventory(callable, source, nodes.len() - 1).is_none());
        for node in nodes
            .iter()
            .copied()
            .filter(|node| node.kind() == "identifier")
        {
            let Some(name) = node_text(source, node) else {
                continue;
            };
            let same_name = || {
                nodes.iter().copied().filter(|other| {
                    other.kind() == "identifier" && node_text(source, *other) == Some(name)
                })
            };
            let nested = same_name().any(|occurrence| {
                let mut parent = occurrence.parent();
                while let Some(current) = parent {
                    if current == callable {
                        return false;
                    }
                    if local_list_nested_scope(current) {
                        return true;
                    }
                    parent = current.parent();
                }
                false
            });
            let prior_targets_inert = same_name()
                .filter(|occurrence| occurrence.start_byte() < node.start_byte())
                .all(|occurrence| {
                    occurrence.parent().is_some_and(|assignment| {
                        assignment.kind() == "assignment"
                            && assignment
                                .child_by_field_name("left")
                                .is_some_and(|left| left.id() == occurrence.id())
                            && assignment
                                .child_by_field_name("right")
                                .is_some_and(|value| local_list_inert_value(value, source))
                    })
                });
            let facts = &names[name];
            assert_eq!(facts.occurrences, same_name().count(), "{name}");
            assert_eq!(facts.nested, nested, "{name}");
            assert_eq!(
                local_list_safe_target(node, &names, source, &|_, _| true),
                !nested && prior_targets_inert,
                "{name}"
            );
        }
    }

    #[test]
    fn local_list_repeated_operands_respect_nested_name_uses() {
        let appends = "    values.append(item)\n".repeat(24);
        for (nested, expected) in [
            ("", true),
            ("    def inner():\n        return item\n", false),
            ("    def inner(item):\n        return item\n", false),
            ("    fn = lambda: item\n", false),
            ("    result2 = [item for item in ()]\n", false),
            ("    result2 = {item for item in ()}\n", false),
            ("    result2 = {item: item for item in ()}\n", false),
            ("    result2 = (item for item in ())\n", false),
        ] {
            let source = format!(
                "def run(item):\n    values = []\n{appends}    result = values[0]\n{nested}    return result\n"
            );
            let tree = parse(&source);
            let callable = first_node_of_kind(&tree, "function_definition");
            let (calls, reads, writes) = direct_local_list_operations(
                callable,
                &source,
                &PythonFrameAccessImports::default(),
                |_, _| true,
            );
            if expected {
                assert_eq!(
                    (calls.len(), reads.len(), writes.len()),
                    (24, 1, 0),
                    "{source}"
                );
            } else {
                assert!(
                    calls.is_empty() && reads.is_empty() && writes.is_empty(),
                    "{source}"
                );
            }
        }
    }

    #[test]
    fn local_list_proof_accepts_only_closed_function_local_lifetimes() {
        let safe = "def run(item):\n    values = []\n    values.append(item)\n    values.append('safe')\n    removed = values.pop(0)\n    result = values[0]\n    return result\n";
        let tree = parse(safe);
        let function = first_node_of_kind(&tree, "function_definition");
        let (calls, reads, writes) = direct_local_list_operations(
            function,
            safe,
            &PythonFrameAccessImports::default(),
            |_, _| true,
        );
        assert_eq!((calls.len(), reads.len(), writes.len()), (3, 1, 0));

        let cases = [
            safe.replace("values.pop(0)", "values.pop(True)"),
            safe.replace("values.pop(0)", "values.pop(item)"),
            safe.replace("values.pop(0)", "values.pop(9)"),
            safe.replace("values.pop(0)", "values.pop(-1)"),
            safe.replace("values.pop(0)", "values.pop(index=0)"),
            safe.replace("values.append(item)", "values.append(object=item)"),
            safe.replace("values.append(item)", "values.append(*item)"),
            safe.replace("values.append(item)", "values.append(item, item)"),
            safe.replace("    values.append(item)", "    alias = values\n    alias = []\n    values.append(item)"),
            safe.replace("    values.append(item)", "    alias = values\n    mutate(alias)\n    values.append(item)"),
            safe.replace("    values.append(item)", "    mutate(values)\n    values.append(item)"),
            safe.replace("    values.append(item)", "    for _ in item:\n        values.append(item)"),
            safe.replace("    values.append(item)", "    if item:\n        values.append(item)"),
            safe.replace("    values.append(item)", "    values.append(change(values))"),
            safe.replace("    values.append(item)", "    alias = values\n    values.append(change(alias))"),
            safe.replace("removed = values.pop(0)", "alias = values\n    alias = values.pop(0)"),
            safe.replace("result = values[0]", "alias = values\n    alias = values[0]\n    result = alias"),
            safe.replace("result = values[0]", "observe(values[0])\n    result = values[0]"),
            safe.replace("    values.append(item)", "    values.pop(0)\n    values.append(item)"),
            safe.replace("    values.append(item)", "    del values\n    values.append(item)"),
            safe.replace("    values.append(item)", "    with item as values:\n        pass\n    values.append(item)"),
            safe.replace("    values.append(item)", "    for values in item:\n        pass\n    values.append(item)"),
            safe.replace("    values.append(item)", "    if (values := item):\n        pass\n    values.append(item)"),
            safe.replace("    values.append(item)", "    try:\n        pass\n    except Exception as values:\n        pass\n    values.append(item)"),
            safe.replace("    values.append(item)", "    match item:\n        case values:\n            pass\n    values.append(item)"),
            safe.replace("    values.append(item)", "    def nested():\n        return values\n    values.append(item)"),
            safe.replace("    values.append(item)", "    f = lambda: values\n    values.append(item)"),
            safe.replace("    values.append(item)", "    f = [values for _ in ()]\n    values.append(item)"),
            safe.replace("    values.append(item)", "    f = [item for _ in ()]\n    values.append(item)"),
            safe.replace("    values.append(item)", "    breakpoint()\n    values.append(item)"),
            safe.replace("    values.append(item)", "    sys._getframe()\n    values.append(item)"),
            safe.replace("    values.append(item)", "    get = locals\n    values.append(item)"),
            safe.replace("    values = []", "    global values\n    values = []"),
            safe.replace("values[0]", "values[0,]"),
            safe.replace("values.pop(0)", "values.pop(0, 1)"),
            safe.replace("item", "ｉtem"),
            format!("# coding: utf-7\n{safe}"),
        ];
        for source in cases {
            let tree = parse(&source);
            let function = first_node_of_kind(&tree, "function_definition");
            let (calls, reads, writes) = direct_local_list_operations(
                function,
                &source,
                &PythonFrameAccessImports::default(),
                |_, _| true,
            );
            assert!(
                calls.is_empty() && reads.is_empty() && writes.is_empty(),
                "{source}"
            );
        }
        let module = "values = []\nvalues.append('x')\nresult = values[0]\n";
        let tree = parse(module);
        let (calls, reads, writes) = direct_local_list_operations(
            tree.root_node(),
            module,
            &PythonFrameAccessImports::default(),
            |_, _| true,
        );
        assert!(calls.is_empty() && reads.is_empty() && writes.is_empty());
    }

    #[test]
    fn local_list_guarded_arm_retains_exact_calls() {
        let source = "def run(choice, item):\n    result = None\n    if choice:\n        values = []\n        values.append(item)\n        values.append('safe')\n        result = values.pop(0)\n    return result\n";
        let parts = lower_fixture_named(source, Some("run"));
        assert_eq!(parts.call_sites.len(), 3);
        assert_eq!(parts.certified_calls().len(), 3);
        assert!(
            parts
                .call_sites
                .iter()
                .all(|call| parts.certified_call(call.id).is_some())
        );
    }

    #[test]
    fn local_list_exact_calls_materialize_as_valid_artifact() {
        let source = "def source():\n    return 'input'\n\ndef observe(value):\n    pass\n\ndef run():\n    values = []\n    alias = values\n    alias.append(source())\n    alias.append('safe')\n    removed = values.pop(0)\n    observe(alias[0])\n\ndef overwrite(value):\n    values = []\n    values.append(value)\n    values[0] = 'fixed'\n    result = values.pop()\n    return result\n";
        let lowerer = fixture_lowerer();
        let procedures = lower_fixture_all_with(&lowerer, source);
        let run = procedures
            .iter()
            .find(|parts| {
                parts
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("run")
            })
            .expect("run procedure");
        assert_eq!(run.call_sites.len(), 5);
        assert_eq!(run.certified_calls().len(), 3);
        assert_eq!(
            run.call_sites
                .iter()
                .filter(|call| run.certified_call(call.id).is_none())
                .count(),
            2,
            "ordinary source and observe calls must remain absent from the sparse table"
        );
        assert_eq!(
            procedures
                .iter()
                .map(|parts| parts.certified_indexed_writes().len())
                .sum::<usize>(),
            1
        );
        let locator = &procedures[0].locator;
        let identity = lowerer.identity();
        let key = SemanticArtifactKey::new(
            locator.mount(),
            locator.path().clone(),
            locator.language(),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(source.as_bytes()),
            },
            identity.adapter,
            SemanticIrVersion::current(),
            identity.configuration,
            identity.dependencies,
        );
        SemanticArtifact::try_new(key, lowerer.capabilities(), procedures)
            .expect("certified list calls and indexed write form a valid semantic artifact");
    }

    #[test]
    fn local_list_candidate_scan_restricts_blocks_and_is_bounded() {
        for (source, expected) in [
            ("def run(x):\n    values = []\n    values.append(x)\n", true),
            (
                "def run(x):\n    values = ['safe']\n    result = values[0]\n",
                true,
            ),
            (
                "def run(x):\n    values = ['safe']\n    values[0] = x\n",
                true,
            ),
            (
                "def run(x):\n    if x:\n        values = []\n        values.append(x)\n",
                true,
            ),
            (
                "def run(x):\n    if x:\n        pass\n    else:\n        values = []\n        values.append(x)\n",
                true,
            ),
            ("def run(x):\n    values = []\n    return x\n", false),
            ("def run(x):\n    values = []\n    other.append(x)\n", false),
            (
                "def run(x):\n    values = []\n    result = other[0]\n",
                false,
            ),
            (
                "def run(x):\n    def inner():\n        values = []\n        values.append(x)\n    return x\n",
                false,
            ),
            (
                "def run(x):\n    while x:\n        values = []\n        values.append(x)\n",
                false,
            ),
        ] {
            let tree = parse(source);
            let callable = first_node_of_kind(&tree, "function_definition");
            let body = callable.child_by_field_name("body").unwrap();
            assert_eq!(
                has_local_list_candidate(body, source, 4096, 32),
                expected,
                "{source}"
            );
            assert!(
                !has_local_list_candidate(body, source, 1, 32),
                "the scan must honor its node cap"
            );
        }
    }

    #[test]
    fn local_list_indexed_write_certifies_only_unconditional_owned_slots() {
        for source in [
            "def run(param):\n    values = []\n    values.append(param)\n    values[0] = 'fixed'\n    result = values[0]\n    return result\n",
            "def run(param):\n    values = ['old']\n    values[0] = param\n    result = values[0]\n    return result\n",
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            let [certificate] = parts.certified_indexed_writes() else {
                panic!("expected one owned indexed store: {source}");
            };
            assert_eq!(certificate.index(), 0);
            let allocation = &parts.allocations[certificate.allocation().index()];
            assert_eq!(allocation.kind, AllocationKind::Object);
            assert!(parts.points.iter().flat_map(|point| &point.events).any(|event| {
                matches!(event.effect, SemanticEffect::MemoryStore { location, kind: MemoryAccessKind::Index, .. }
                    if location == certificate.location())
            }));
            let MemoryLocationKind::Index {
                index: Some(index_value),
                constant_index: Some(0),
                identity: IndexedLocationIdentity::Element,
                ..
            } = parts.memory_locations[certificate.location().index()].kind
            else {
                panic!("certificate must name the exact constant element: {source}");
            };
            assert!(matches!(
                parts.values[index_value.index()].kind,
                SemanticValueKind::UnsignedInteger(0)
            ));
            assert!(
                parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .any(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::MemoryLoad {
                                kind: MemoryAccessKind::Index,
                                ..
                            }
                        )
                    })
            );
        }
        for source in [
            "def run(param, choice):\n    if choice:\n        values = ['old']\n        values[0] = param\n        result = values[0]\n",
            "def run(param, choice):\n    values = ['old']\n    if choice:\n        values[0] = param\n    result = values[0]\n",
            "def run(param, choice):\n    while choice:\n        values = ['old']\n        values[0] = param\n        result = values[0]\n",
            "def run(param):\n    values = ['old']\n    alias = values\n    values[0] = param\n    result = values[0]\n",
            "def run(param):\n    values = ['old']\n    values[0] = param\n    alias = values\n    result = values[0]\n",
            "def run(param):\n    values = ['old']\n    unknown(values)\n    values[0] = param\n    result = values[0]\n",
            "def run(param):\n    values = ['old']\n    values[1] = param\n    result = values[0]\n",
            "def run(param, choice):\n    values = ['old']\n    values[choice] = param\n    result = values[0]\n",
            "def run(param):\n    values = ['old']\n    values[-1] = param\n    result = values[0]\n",
            "def run(param):\n    values = ['old']\n    values = ['new']\n    values[0] = param\n    result = values[0]\n",
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            assert!(
                parts.certified_indexed_writes().is_empty(),
                "unsafe owned store: {source}"
            );
        }

        let source = "def run(param, choice):\n    if choice:\n        values = []\n        values.append(param)\n        values[0] = 'fixed'\n        result = values[0]\n";
        let parts = lower_fixture_named(source, Some("run"));
        assert!(
            parts.certified_indexed_writes().is_empty(),
            "guarded store must never be certified"
        );
        assert!(
            parts
                .call_sites
                .iter()
                .any(|call| parts.certified_call(call.id).is_some()),
            "guarded append keeps its exact call disposition"
        );
    }

    #[test]
    fn local_list_unproven_calls_remain_ordinary() {
        for source in [
            "def run(values, item):\n    values.append(item)\n",
            "def run(item):\n    global values\n    values = []\n    values.append(item)\n",
            "def run(item):\n    values = []\n    breakpoint()\n    values.append(item)\n",
            "def run(item):\n    values = []\n    values.append(item)\n    alias = values\n    return alias\n",
            "def run(item):\n    values = []\n    values.append(item)\n    result = values.pop(True)\n",
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            let append = parts
                .call_sites
                .iter()
                .find(|call| {
                    let span = parts.source_mappings[call.source.index()]
                        .locator
                        .anchor()
                        .span();
                    &source[span.start_byte() as usize..span.end_byte() as usize]
                        == "values.append(item)"
                })
                .expect("append must remain a call");
            assert!(parts.certified_call(append.id).is_none(), "{source}");
        }
    }

    #[test]
    fn local_list_append_remains_certified_after_unused_alias() {
        let source =
            "def run(item):\n    values = []\n    values.append(item)\n    alias = values\n";
        let parts = lower_fixture_named(source, Some("run"));
        let [append] = parts.call_sites.as_slice() else {
            panic!("append must remain a call");
        };
        assert_eq!(
            parts
                .certified_call(append.id)
                .expect("closed append")
                .form(),
            ClosedCallTransferForm::StoreArgument { slot: 0 }
        );
    }

    #[test]
    fn local_list_certified_calls_keep_bound_operands_and_unbound_argument_exit() {
        let source = "def run(choice):\n    if choice:\n        item = 'value'\n    values = []\n    values.append(item)\n    removed = values.pop()\n    return removed\n";
        let parts = lower_fixture_named(source, Some("run"));
        assert_eq!(parts.call_sites.len(), 2);
        let append = &parts.call_sites[0];
        let pop = &parts.call_sites[1];
        let append_certificate = parts
            .certified_call(append.id)
            .expect("append must carry its closed transfer");
        let pop_certificate = parts
            .certified_call(pop.id)
            .expect("pop must carry its closed transfer");
        assert_eq!(
            append_certificate.builtin(),
            ClosedCallBuiltin::PythonListAppend
        );
        assert_eq!(pop_certificate.builtin(), ClosedCallBuiltin::PythonListPop);
        assert_eq!(
            append_certificate.form(),
            ClosedCallTransferForm::StoreArgument { slot: 0 }
        );
        assert_eq!(
            pop_certificate.form(),
            ClosedCallTransferForm::RemoveSlot { slot: 0, len: 1 }
        );
        assert!(append.receiver.is_some() && pop.receiver.is_some());
        assert_eq!(append.arguments.len(), 1);
        assert!(pop.arguments.is_empty());
        assert!(append.result.is_some() && pop.result.is_some());
        assert!(append.thrown.is_some() && pop.thrown.is_some());
        let tree = parse(source);
        let mut pending = vec![tree.root_node()];
        let append_node = loop {
            let node = pending.pop().expect("append call exists");
            if node.kind() == "call" && node_text(source, node) == Some("values.append(item)") {
                break node;
            }
            pending.extend(named_children(node));
        };
        let receiver_node =
            required_field(required_field(append_node, "function").unwrap(), "object").unwrap();
        let argument_node = call_arguments(append_node)[0];
        let receiver = value_for_node(&parts, receiver_node, SemanticValueKind::Temporary);
        let argument = value_for_node(&parts, argument_node, SemanticValueKind::Temporary);
        assert_eq!(append.receiver, Some(receiver));
        assert_eq!(append.arguments[0].value, argument);
        let read_point = |value| {
            parts
                .points
                .iter()
                .find(|point| {
                    point.events.iter().any(|event| {
            matches!(event.effect, SemanticEffect::ValueFlow { target, .. } if target == value)
        })
                })
                .expect("operand read")
                .id
        };
        let receiver_point = read_point(receiver);
        let argument_point = read_point(argument);
        let reaches = |from, to| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point),
                    )
                },
            )
        };
        assert!(reaches(receiver_point, argument_point));
        assert!(reaches(argument_point, append.point));
        let failure = parts
            .control_edges
            .iter()
            .find(|edge| {
                edge.source_point == argument_point && edge.kind == ControlEdgeKind::Exceptional
            })
            .expect("unbound argument has a direct exceptional edge");
        assert!(!reaches(failure.target_point, append.point));
        assert!(parts.points.iter().flat_map(|point| &point.events).all(|event| {
            !matches!(event.effect, SemanticEffect::MemoryStore { value, .. } if value == argument)
        }), "the call owns the argument-to-slot transfer");
    }

    #[test]
    fn local_list_store_preserves_unbound_rhs_exception_before_store() {
        let source = "def run(choice):\n    if choice:\n        item = 'value'\n    values = ['safe']\n    values[0] = item\n    result = values[0]\n    return result\n\ndef caller():\n    try:\n        run(False)\n    except UnboundLocalError:\n        return 7\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let mut pending = vec![tree.root_node()];
        let mut assignment = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "assignment" && node_text(source, node) == Some("values[0] = item") {
                assignment = Some(node);
                break;
            }
            pending.extend(named_children(node));
        }
        let assignment = assignment.expect("indexed assignment");
        let rhs = required_field(assignment, "right").unwrap();
        let rhs_value = value_for_node(&parts, rhs, SemanticValueKind::Temporary);
        let store = parts.points.iter().find(|point| point.events.iter().any(|event| matches!(event.effect, SemanticEffect::MemoryStore { value, .. } if value == rhs_value))).expect("certified store").id;
        assert!(!parts.gaps.iter().any(|gap| gap.detail.as_ref()
            == "subscription special-method invocation requires type refinement"));
        let read_point = parts.points.iter().find(|point| point.events.iter().any(|event| matches!(event.effect, SemanticEffect::ValueFlow { target, .. } if target == rhs_value))).expect("RHS local read").id;
        let exception = parts
            .control_edges
            .iter()
            .find(|edge| {
                edge.kind == ControlEdgeKind::Exceptional && edge.source_point == read_point
            })
            .expect("RHS local read has its own exceptional edge");
        assert_eq!(
            parts
                .control_edges
                .iter()
                .filter(|edge| edge.kind == ControlEdgeKind::Exceptional
                    && edge.source_point == read_point)
                .count(),
            1
        );
        let assignment_span =
            brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node(assignment);
        assert!(
            !parts
                .control_edges
                .iter()
                .any(|edge| edge.kind == ControlEdgeKind::Exceptional && {
                    let point = &parts.points[edge.source_point.index()];
                    brokk_bifrost_analysis::analyzer::test_support::source_mapping_span(
                        &parts.source_mappings[point.source.index()],
                    ) == assignment_span
                }),
            "the assignment does not add a second exceptional edge"
        );
        let exceptional_exit = parts
            .points
            .iter()
            .find(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::ExceptionalExit))
            })
            .unwrap()
            .id;
        let reaches = |from, to| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point),
                    )
                },
            )
        };
        assert!(reaches(exception.target_point, exceptional_exit));
        assert!(
            !reaches(exception.target_point, store),
            "RHS failure bypasses store"
        );

        let caller = lower_fixture_named(source, Some("caller"));
        let call = caller
            .call_sites
            .iter()
            .find(|call| call.exceptional_continuation.target().is_some())
            .expect("caller call has exceptional continuation");
        let normal_exit = caller
            .points
            .iter()
            .find(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::NormalExit))
            })
            .unwrap()
            .id;
        assert!(
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                call.exceptional_continuation.target().unwrap(),
                normal_exit,
                |point, pending| pending.extend(
                    caller
                        .control_edges
                        .iter()
                        .filter(|edge| edge.source_point == point)
                        .map(|edge| edge.target_point)
                )
            ),
            "caller handler receives the exceptional return"
        );
    }

    #[test]
    fn closed_tuple_load_proofs_preserve_immutable_boundaries() {
        for (source, closed) in [
            (
                "def run():\n    values = (1, 2)\n    return values[0]\n",
                true,
            ),
            (
                "def run():\n    values = (1, 2)\n    alias = values\n    return alias[0]\n",
                true,
            ),
            (
                "def run():\n    values = (*(1,), 2)\n    return values[0]\n",
                false,
            ),
            (
                "def run():\n    values = (1, 2)\n    values[0] = 3\n    return values[0]\n",
                false,
            ),
            (
                "def run():\n    values = (1, 2)\n    del values[0]\n    return values[0]\n",
                false,
            ),
            (
                "def run():\n    values = (1, 2)\n    values[0] += 3\n    return values[0]\n",
                false,
            ),
            (
                "def run():\n    values = CustomTuple((1, 2))\n    return values[0]\n",
                false,
            ),
            ("def run(values):\n    return values[0]\n", false),
        ] {
            let tree = parse(source);
            let callable = first_node_of_kind(&tree, "function_definition");
            let spans = closed_sequence_load_spans(callable, source, || true).unwrap();
            assert_eq!(!spans.is_empty(), closed, "{source}: {spans:?}");
        }
    }

    #[test]
    fn tuple_mutation_evaluates_operands_in_order_and_stops_later_targets() {
        let source = "def check():\n    (left(),)[index()] = holder().value = rhs()\n    after()\n";
        let parts = lower_fixture_named(source, Some("check"));
        let mut current = parts
            .points
            .iter()
            .find(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::Entry))
            })
            .expect("entry")
            .id;
        let mut visited = HashSet::default();
        let mut calls = Vec::new();
        let mut threw = false;
        loop {
            assert!(
                visited.insert(current),
                "straight-line fixture must not cycle"
            );
            let point = &parts.points[current.index()];
            for event in &point.events {
                match event.effect {
                    SemanticEffect::Invoke { call_site } => {
                        let call = &parts.call_sites[call_site.index()];
                        let span = parts.source_mappings[call.source.index()]
                            .locator
                            .anchor()
                            .span();
                        calls.push(&source[span.start_byte() as usize..span.end_byte() as usize]);
                    }
                    SemanticEffect::Throw { .. } => {
                        threw = true;
                        assert!(!point.events.iter().any(|event| matches!(
                            event.effect,
                            SemanticEffect::MemoryStore { .. }
                        )));
                    }
                    _ => {}
                }
            }
            let successors = parts
                .control_edges
                .iter()
                .filter(|edge| edge.source_point == current && edge.kind == ControlEdgeKind::Normal)
                .collect::<Vec<_>>();
            match successors.as_slice() {
                [] => break,
                [edge] => current = edge.target_point,
                _ => panic!("fixture has one normal continuation: {successors:?}"),
            }
        }
        assert!(threw, "the tuple store must abort");
        assert_eq!(calls, ["rhs()", "left()", "index()"]);
    }

    #[test]
    #[hardwon(
        "#2311: A value returned by an unresolved call cannot seed closed list or class-instance heap proofs"
    )]
    fn unknown_root_does_not_gain_heap_proof() {
        let source = "def run():\n    values = external()\n    sink(values[0])\n";
        let tree = parse(source);
        let callable = first_node_of_kind(&tree, "function_definition");
        let class_names = HashSet::default();
        let fields = HashMap::default();
        let HeapBindingProofs {
            known_lists,
            known_instances,
            ..
        } = heap_binding_proofs(callable, source, &class_names, &fields, || true).unwrap();
        assert!(known_lists.is_empty());
        assert!(known_instances.is_empty());
    }

    #[test]
    #[hardwon(
        "#2311: AST-selected indexes accept bounded decimal integer spellings while rejecting signs, other bases, names, floats, and overflow"
    )]
    fn list_index_proof_accepts_only_bounded_decimal_integers() {
        let cases = [
            ("values[0]", Some(0)),
            ("values[00]", Some(0)),
            ("values[1]", Some(1)),
            ("values[01]", Some(1)),
            ("values['0']", None),
            ("values[1.0]", None),
            ("values[index]", None),
            ("values[-1]", None),
            ("values[0x1]", None),
            ("values[1_0]", None),
            ("values[18446744073709551616]", None),
        ];
        for (source, expected) in cases {
            let tree = parse(source);
            let subscript = first_node_of_kind(&tree, "subscript");
            let index = subscript
                .child_by_field_name("subscript")
                .expect("subscript index");
            assert_eq!(
                is_structural_constant_index(source, index),
                expected,
                "{source}"
            );
        }
    }

    fn numeric_literal_kind(literal: &str) -> (&'static str, Option<SemanticValueKind>) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar is valid");
        let tree = parser.parse(literal, None).expect("literal parses");
        let statement = tree.root_node().named_child(0).expect("one statement");
        assert_eq!(statement.kind(), "expression_statement", "{literal}");
        let node = statement.named_child(0).expect("one expression");
        assert!(!node.has_error(), "{literal}");
        (node.kind(), python_numeric_literal_kind(literal, node))
    }

    #[test]
    fn numeric_literals_publish_exact_typed_constants() {
        use SemanticValueKind::{FloatingPoint, SignedInteger, UnsignedInteger};
        let float = |value: f64| {
            Some(FloatingPoint {
                bits: value.to_bits(),
            })
        };
        for (literal, expected) in [
            ("10", Some(UnsignedInteger(10))),
            ("0", Some(UnsignedInteger(0))),
            ("00", Some(UnsignedInteger(0))),
            ("1_000", Some(UnsignedInteger(1000))),
            ("0x_fF", Some(UnsignedInteger(255))),
            ("0O17", Some(UnsignedInteger(15))),
            ("0b1010", Some(UnsignedInteger(10))),
            (
                "340282366920938463463374607431768211455",
                Some(UnsignedInteger(u128::MAX)),
            ),
            ("-5", Some(SignedInteger(-5))),
            ("-0", Some(UnsignedInteger(0))),
            (
                "-170141183460469231731687303715884105728",
                Some(SignedInteger(i128::MIN)),
            ),
            ("1.5", float(1.5)),
            ("1_0.2_5", float(10.25)),
            ("5.", float(5.0)),
            (".5", float(0.5)),
            ("1e3", float(1000.0)),
            ("2.5E-1", float(0.25)),
            ("0.1", float(0.1)),
            // Round half to even: 2^53 + 1 lies halfway between two doubles.
            ("9007199254740993.0", float(9_007_199_254_740_992.0)),
            ("-2.5", float(-2.5)),
            ("-0.0", float(-0.0)),
            // Unbounded Python integers beyond the represented payload.
            ("340282366920938463463374607431768211456", None),
            ("-170141183460469231731687303715884105729", None),
            // Complex, non-finite, and Python 2 spellings.
            ("1j", None),
            ("1.5J", None),
            ("-1j", None),
            ("1e400", None),
            ("010", None),
            ("10L", None),
            // Only a direct minus on a literal.
            ("+5", None),
            ("--5", None),
        ] {
            assert_eq!(numeric_literal_kind(literal).1, expected, "{literal}");
        }
        // The grammar spells an imaginary number as its real-literal token
        // with a suffix, not as a separate node kind.
        assert_eq!(numeric_literal_kind("1j").0, "integer");
        assert_eq!(numeric_literal_kind("1.5j").0, "float");
    }

    fn value_text(parts: &ProcedureSemanticsParts, source: &str, value: ValueId) -> String {
        brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
            &parts.source_mappings[parts.values[value.index()].source.index()],
            source,
        )
        .to_owned()
    }

    /// Describe every guard of `f`'s single `if` condition.
    fn condition_guards(condition: &str) -> Vec<String> {
        let source = format!("def f(x, y, o):\n    if {condition}:\n        pass\n");
        let parts = lower_fixture_named(&source, Some("f"));
        let text = |value: ValueId| value_text(&parts, &source, value);
        let constant = |value: ValueId| match parts.values[value.index()].kind {
            SemanticValueKind::UnsignedInteger(value) => value.to_string(),
            SemanticValueKind::SignedInteger(value) => value.to_string(),
            SemanticValueKind::FloatingPoint { bits } => format!("{:?}", f64::from_bits(bits)),
            ref kind => kind.label().to_owned(),
        };
        parts
            .guard_facts
            .iter()
            .map(|guard| {
                let subject = guard.subject.map(text).unwrap_or_default();
                match guard.predicate {
                    GuardPredicate::OrderedIntegerComparison {
                        relation,
                        constant: value,
                    } => format!("int {subject} {} {}", relation.label(), constant(value)),
                    GuardPredicate::OrderedFloatComparison {
                        relation,
                        constant: value,
                    } => format!("float {subject} {} {}", relation.label(), constant(value)),
                    GuardPredicate::ConstantEquality {
                        negated,
                        constant: value,
                    } => format!(
                        "{} {subject} {}",
                        if negated { "ne" } else { "eq" },
                        constant(value)
                    ),
                    GuardPredicate::NanComparison { nan_on_true } => {
                        format!("nan {subject} {nan_on_true}")
                    }
                    GuardPredicate::Truthy { value } => format!("truthy {}", text(value)),
                    predicate => predicate.label().to_owned(),
                }
            })
            .collect()
    }

    #[test]
    fn numeric_comparisons_publish_ordered_equality_and_nan_guards() {
        for (condition, expected) in [
            ("x < 5", vec!["int x less_than 5"]),
            ("5 > x", vec!["int x less_than 5"]),
            ("x >= -3", vec!["int x greater_than_or_equal -3"]),
            ("-3 <= x", vec!["int x greater_than_or_equal -3"]),
            ("x > 2.5", vec!["float x greater_than 2.5"]),
            ("0.0 >= x", vec!["float x less_than_or_equal 0.0"]),
            (
                "0 < x <= 10.5",
                vec!["int x greater_than 0", "float x less_than_or_equal 10.5"],
            ),
            ("x == 0x1F", vec!["eq x 31"]),
            ("-1 != x", vec!["ne x -1"]),
            ("x == 1.5", vec!["eq x 1.5"]),
            ("x != x", vec!["nan x true"]),
            ("x == x", vec!["nan x false"]),
            ("x <= x", vec!["nan x false"]),
            ("x >= x", vec!["nan x false"]),
            // Strict self-order and pairs without a plain name and a typed
            // numeric literal stay opaque.
            ("x < x", vec!["opaque"]),
            ("x < y", vec!["opaque"]),
            ("x < 1j", vec!["opaque"]),
            ("x == 1j", vec!["opaque"]),
            (
                "x < 340282366920938463463374607431768211456",
                vec!["opaque"],
            ),
            ("x is 5", vec!["opaque"]),
            ("x is not 5", vec!["opaque"]),
            ("o.x < 5", vec!["opaque"]),
            ("x == 'a'", vec!["opaque"]),
            ("x in 5", vec!["opaque"]),
            ("x < 2 + 3", vec!["opaque"]),
            // Boolean structure yields one decision per leaf.
            ("not x", vec!["truthy x"]),
            ("not x < 5", vec!["int x less_than 5"]),
            (
                "x < 5 and y > 2.5",
                vec!["int x less_than 5", "float y greater_than 2.5"],
            ),
            ("x or y", vec!["truthy x", "truthy y"]),
        ] {
            assert_eq!(condition_guards(condition), expected, "{condition}");
        }
    }

    #[test]
    #[hardwon(
        "#2394: a proven Python builtin str call left loop-carried taint analysis incomplete"
    )]
    fn proven_builtin_str_call_flows_argument_to_result_without_a_call_site() {
        let source = "def convert(value):\n    result = str(value)\n    return result\n";
        let parts = lower_fixture(source);

        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar is valid");
        let tree = parser.parse(source, None).expect("fixture parses");
        let function = tree
            .root_node()
            .named_child(0)
            .expect("function definition is present");
        let body = function
            .child_by_field_name("body")
            .expect("function body is present");
        let assignment_statement = body
            .named_child(0)
            .expect("str assignment statement is present");
        let assignment =
            first_named_child(assignment_statement).expect("str assignment is present");
        let call = assignment
            .child_by_field_name("right")
            .expect("str call is present");
        assert_eq!(call.kind(), "call");
        let argument = call
            .child_by_field_name("arguments")
            .expect("str argument list is present")
            .named_child(0)
            .expect("str argument is present");

        let argument_value = value_for_node(&parts, argument, SemanticValueKind::Temporary);
        let result_value = value_for_node(&parts, call, SemanticValueKind::Temporary);
        assert!(
            flow_reaches(&parts, argument_value, result_value),
            "a proven builtin str call must flow its argument to the call result"
        );
        assert!(
            parts.call_sites.is_empty(),
            "a proven builtin str call must not retain an unresolved call site"
        );
        assert!(
            !parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::DynamicDispatch),
            "a proven builtin str call must not publish a dispatch gap"
        );
    }

    #[test]
    #[hardwon("#21280: rebound initializer receiver falsely proved instance fields")]
    fn rebound_initializer_has_no_field_proof() {
        for annotation in ["", "    x: Widget\n"] {
            let source = format!(
                "class C:\n{annotation}    def __init__(self, other):\n        self = other\n        self.x = Widget()\n"
            );
            let tree = parse(&source);
            let class = first_node_of_kind(&tree, "class_definition");
            assert!(class_field_proof(class, &source, true, false).is_none());
        }
    }

    #[test]
    #[hardwon("#21280: nested shadowing must not withdraw initializer field proof")]
    fn stable_initializer_keeps_field_proof() {
        for annotation in ["", "    x: Widget\n"] {
            for body in [
                "pass",
                "self: Other",
                "def inner(self):\n            self = other",
                "def inner():\n            global self\n            self = other",
            ] {
                let source = format!(
                    "class C:\n{annotation}    def __init__(self, other):\n        {body}\n        self.x = Widget()\n"
                );
                let tree = parse(&source);
                let class = first_node_of_kind(&tree, "class_definition");
                let (_, fields) =
                    class_field_proof(class, &source, true, false).expect("stable receiver proof");
                assert!(fields.contains("x"), "{source}");
            }
        }
    }

    #[test]
    #[hardwon("#21280: private-mangled receiver rebinding aliases share one lexical slot")]
    fn private_rebound_initializer_has_no_field_proof() {
        for (receiver, binding) in [("__self", "_C__self"), ("_C__self", "__self")] {
            let source = format!(
                "class C:\n    def __init__({receiver}, other):\n        {binding} = other\n        {receiver}.x = Widget()\n"
            );
            let tree = parse(&source);
            let class = first_node_of_kind(&tree, "class_definition");
            assert!(
                class_field_proof(class, &source, true, false).is_none(),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#21280: canonical receiver and scoped nonlocal prove safe initializer fields")]
    fn canonical_receiver_and_scoped_nonlocal_field_proof() {
        for source in [
            "class C:\n    def __init__(\u{ff53}\u{ff45}\u{ff4c}\u{ff46}):\n        caf\u{e9} = 1\n        self.x = Widget()\n",
            "class C:\n    def __init__(self):\n        def inner(self):\n            def deeper():\n                nonlocal self\n        self.x = Widget()\n",
        ] {
            let tree = parse(source);
            let class = first_node_of_kind(&tree, "class_definition");
            assert!(
                class_field_proof(class, source, true, false)
                    .unwrap()
                    .1
                    .contains("x"),
                "{source}"
            );
        }
        let source = "class \u{ff23}:\n    def __init__(_C__self, other):\n        __self = other\n        _C__self.x = Widget()\n";
        let tree = parse(source);
        assert!(
            class_field_proof(
                first_node_of_kind(&tree, "class_definition"),
                source,
                true,
                false
            )
            .is_none()
        );
    }

    #[test]
    #[hardwon(
        "#21280: prefix declaration remains searchable when whole initializer proof is unavailable"
    )]
    fn receiver_prefix_is_searchable_without_whole_initializer_proof() {
        use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
        let source = "class C:\n    def __init__(self, other):\n        self.x = 1\n        self = other\n        self.y = 2\n";
        let tree = parse(source);
        assert!(
            class_field_proof(
                first_node_of_kind(&tree, "class_definition"),
                source,
                true,
                false
            )
            .is_none()
        );
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("prefix.py"), source).unwrap();
        let analyzer =
            PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        analyzer
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let x = analyzer.search_definitions("x", true);
        let y = analyzer.search_definitions("y", true);
        assert!(x.iter().any(|unit| unit.short_name() == "C.x"), "{x:?}");
        assert!(!y.iter().any(|unit| unit.short_name() == "C.y"), "{y:?}");
    }

    #[test]
    #[hardwon("#21280: failed and duplicate class proofs must poison the bare class name")]
    fn duplicate_class_names_never_publish_a_field_proof() {
        let rejected = "class C:\n    def __init__(self, other):\n        self = other\n        self.x = Widget()\n";
        let local = "def make():\n    class C:\n        def __init__(self):\n            self.x = Widget()\n";
        let valid = "class C:\n    def __init__(self):\n        self.x = Widget()\n";
        let nfkc_local = "def make():\n    class \u{ff23}:\n        def __init__(self):\n            self.x = Widget()\n";
        let proof = |source: &str| {
            let prepared = PreparedSyntaxTree::new(
                PreparedSyntaxSource::Exact(Arc::<str>::from(source)),
                parse(source),
                compute_line_starts(source),
                LanguageDialect::Standard(Language::Python),
                PreparedSourceOrigin::Disk,
            );
            instance_field_proofs(&prepared, source, true, false)
        };
        let unique = proof(valid);
        assert!(
            unique.get("C").is_some_and(|fields| fields.contains("x")),
            "{unique:?}"
        );
        for source in [
            format!("{rejected}{local}"),
            format!("{local}{rejected}"),
            format!("{valid}{valid}{valid}"),
            format!("{rejected}{nfkc_local}"),
        ] {
            let proofs = proof(&source);
            assert!(
                !proofs.contains_key("C") && !proofs.contains_key("\u{ff23}"),
                "{source}: {proofs:?}"
            );
        }
    }

    #[test]
    #[hardwon("#21280: parenthesized annotation is not a receiver write or nested local")]
    fn parenthesized_receiver_annotations_respect_scope() {
        for (body, stable) in [
            ("(self): Other\n        self.x = Widget()", true),
            ("((self)): Other\n        self.x = Widget()", true),
            ("(self): Other = other\n        self.x = Widget()", false),
            (
                "def inner():\n            (self): Other\n            def deeper():\n                nonlocal self\n                self = other\n        self.x = Widget()",
                false,
            ),
            (
                "def inner():\n            ((self)): Other\n            def deeper():\n                nonlocal self\n                self = other\n        self.x = Widget()",
                false,
            ),
            (
                "def inner():\n            self: Other\n            def deeper():\n                nonlocal self\n                self = other\n        self.x = Widget()",
                true,
            ),
        ] {
            let source = format!("class C:\n    def __init__(self, other):\n        {body}\n");
            let tree = parse(&source);
            let class = first_node_of_kind(&tree, "class_definition");
            assert_eq!(
                class_field_proof(class, &source, true, false).is_some(),
                stable,
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#2311: Python safe initializer field writes lost precise heap-flow evidence")]
    fn simple_initializer_proves_direct_instance_field() {
        let source = "class Holder:\n    def __init__(self):\n        self.value = 0\n";
        let tree = parse(source);
        let class = first_node_of_kind(&tree, "class_definition");
        let (name, fields) =
            class_field_proof(class, source, true, false).expect("simple class proof");
        assert_eq!(&*name, "Holder");
        assert!(fields.contains("value"));
    }

    #[test]
    #[hardwon(
        "de529ad127f9: safe Python constructor receiver stores kept false descriptor and exception gaps"
    )]
    fn proven_initializer_receiver_store_has_no_dynamic_attribute_gap() {
        let source = "class Holder:\n    def __init__(self):\n        self.value = 0\n";
        let parts = lower_fixture_named(source, Some("__init__"));

        assert_eq!(parts.kind, ProcedureKind::Constructor);
        assert!(!parts.gaps.iter().any(|gap| {
            gap.detail
                .contains("descriptor or special-method invocation")
                || (gap.capability == SemanticCapability::ExceptionalControlFlow
                    && gap.detail.contains("assignment"))
        }));
    }

    #[test]
    #[hardwon("#17421: comprehension captures incorrectly loaded module import slots")]
    fn comprehension_target_does_not_use_import_slot() {
        for source in [
            "import y\nimport z\nfs = [lambda: (y, z) for y in ys]\n",
            "import y\nimport z\ndef outer(): return [lambda: (y, z) for y in ys]\n",
        ] {
            let parts = lower_fixture_all(source)
                .into_iter()
                .find(|p| p.kind == ProcedureKind::Lambda)
                .unwrap();
            assert_eq!(
                parts
                    .memory_locations
                    .iter()
                    .filter(|location| matches!(location.kind, MemoryLocationKind::Static { .. }))
                    .count(),
                1,
                "{source}"
            );
        }
        let parts =
            lower_fixture_named("import T\nimport z\ndef f[T](): return (T, z)\n", Some("f"));
        assert_eq!(
            parts
                .memory_locations
                .iter()
                .filter(|location| matches!(location.kind, MemoryLocationKind::Static { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn generic_owner_global_directive_uses_module_import() {
        let source = "import T\ndef f[T]():\n    global T\n    return lambda: T\n";
        let parts = lower_fixture_all(source)
            .into_iter()
            .find(|p| p.kind == ProcedureKind::Lambda)
            .unwrap();
        assert_eq!(
            parts
                .memory_locations
                .iter()
                .filter(|location| matches!(location.kind, MemoryLocationKind::Static { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn enclosing_scope_imports_in_iterables_and_generic_defaults() {
        let sources = [
            "import y\nfs = [y for y in (lambda: y)()]\n",
            "import y\nfs = [x for x in (lambda: y)()]\n",
            "import T\ndef f[T](x=lambda: T): pass\n",
            "import Foo\ndef f[T: (lambda: Foo)()](): pass\n",
            "import T\ndef outer[T]():\n    def f[U](x=lambda: T): pass\n",
            "import T\ndef f[T, U: (lambda: T)()](): pass\n",
            "import y\nfs = [[lambda: y for x in xs] for y in ys]\n",
            "import y\nfs = [[lambda: y for x in xs] for z in zs]\n",
        ];
        let counts: Vec<_> = sources
            .iter()
            .map(|source| {
                let parts = lower_fixture_all(source)
                    .into_iter()
                    .find(|p| p.kind == ProcedureKind::Lambda)
                    .unwrap();
                parts
                    .memory_locations
                    .iter()
                    .filter(|location| matches!(location.kind, MemoryLocationKind::Static { .. }))
                    .count()
            })
            .collect();
        assert_eq!(counts, [1, 1, 1, 1, 0, 0, 0, 1], "{sources:?}");
    }

    #[test]
    #[hardwon("de529ad127f9: a direct module class call did not resolve to its local constructor")]
    fn proven_module_class_call_names_its_local_constructor() {
        let source = "class Holder:\n    def __init__(self):\n        self.value = 0\n\ndef run():\n    Holder()\n";
        let parts = lower_fixture_named(source, Some("run"));
        let [call] = parts.call_sites.as_slice() else {
            panic!("run must contain exactly one constructor call")
        };

        assert!(matches!(
            call.declared_targets,
            CallableTargetResolution::Proven(CallableTarget::Local(_))
        ));
        assert!(
            parts
                .allocations
                .iter()
                .any(|allocation| allocation.result == call.result.expect("constructor result"))
        );
    }

    #[test]
    #[hardwon("#17023: private exact catches require the entire try body to be a single raise")]
    fn private_exact_handler_rejects_other_throws() {
        for (body, exact) in [
            ("            raise error\n", true),
            (
                "            if flag:\n                raise Error()\n            raise error\n",
                false,
            ),
            ("            unknown()\n            raise error\n", false),
            ("            raise error from None\n", false),
        ] {
            let source = format!(
                "class Error(Exception):\n    pass\nclass C:\n    def run(self, flag):\n        _C__caught = 0\n        error = Error()\n        try:\n{body}        except Error as __caught:\n            return _C__caught\n"
            );
            let parts = lower_fixture_named(&source, Some("run"));
            assert_eq!(
                parts.gaps.iter().any(|gap| gap
                    .detail
                    .contains("exception object bound by an imprecise handler")),
                !exact,
                "{source}"
            );
            let unknown = parts.values.iter().any(|value| matches!(&value.kind,
                SemanticValueKind::LanguageDefined(kind) if kind.as_ref() == "python.unknown_caught_exception"));
            assert_eq!(unknown, !exact, "{source}");
        }
    }

    #[test]
    #[hardwon("#17023: private exact handlers require a proven exception class")]
    fn private_handler_requires_builtin_exception_subclass() {
        for (declaration, class_name, exact) in [
            (
                "class Plain:\n    def __init__(self):\n        self.field = 0\n",
                "Plain",
                false,
            ),
            ("class Error(Exception):\n    pass\n", "Error", true),
            (
                "Exception = object\nclass Error(Exception):\n    pass\n",
                "Error",
                false,
            ),
        ] {
            let source = format!(
                "{declaration}class C:\n    def run(self):\n        _C__err = 0\n        error = {class_name}()\n        try:\n            raise error\n        except {class_name} as __err:\n            return _C__err\n"
            );
            let parts = lower_fixture_named(&source, Some("run"));
            let tree = parse(&source);
            if class_name == "Plain" {
                assert!(
                    class_field_proof(
                        first_node_of_kind(&tree, "class_definition"),
                        &source,
                        true,
                        true
                    )
                    .is_some(),
                    "plain class must have the field proof that triggered the bug"
                );
            }
            let thrown = first_node_of_kind(&tree, "raise_statement")
                .named_child(0)
                .unwrap();
            let start = source.rfind("_C__err").unwrap();
            let read = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + "_C__err".len())
                .unwrap();
            let thrown = value_for_node(&parts, thrown, SemanticValueKind::Temporary);
            let read = value_for_node(&parts, read, SemanticValueKind::Temporary);
            assert_eq!(flow_reaches(&parts, thrown, read), exact, "{source}");
            assert_eq!(
                parts.gaps.iter().any(|gap| gap
                    .detail
                    .contains("exception object bound by an imprecise handler")),
                !exact,
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#17023: imprecise private exception binders replace prior values")]
    fn private_imprecise_handlers_overwrite_alias_with_unknown() {
        let sources = [
            "class __Error(Exception):\n    pass\nclass _C__Error(Exception):\n    pass\nclass C:\n    def run(self):\n        __err = 0\n        error = __Error()\n        try:\n            raise error\n        except __Error as __err:\n            return _C__err\n",
            "class __Error(Exception):\n    pass\nclass _C__Error(Exception):\n    pass\nclass C:\n    def run(self):\n        _C__err = 0\n        error = _C__Error()\n        try:\n            raise error\n        except _C__Error as _C__err:\n            return __err\n",
            "class Error(Exception):\n    pass\nclass C:\n    def run(self, Error):\n        __err = 0\n        error = Error()\n        try:\n            raise error\n        except Error as __err:\n            return _C__err\n",
            "class Error(Exception):\n    pass\nclass C:\n    def run(self):\n        __err = 0\n        error = Error()\n        try:\n            raise error\n        except ValueError as __err:\n            return _C__err\n        except Error as _C__err:\n            return __err\n",
        ];
        for (index, source) in sources.iter().enumerate() {
            let parts = lower_fixture_named(source, Some("run"));
            let unknowns: Vec<_> = parts.values.iter().filter(|value| matches!(&value.kind,
                SemanticValueKind::LanguageDefined(kind) if kind.as_ref() == "python.unknown_caught_exception"))
                .map(|value| value.id).collect();
            assert_eq!(unknowns.len(), if index == 3 { 2 } else { 1 }, "{source}");
            for unknown in unknowns {
                assert!(
                    parts
                        .points
                        .iter()
                        .flat_map(|point| &point.events)
                        .any(|event| matches!(event.effect,
                    SemanticEffect::Assignment { value, .. } if value == unknown)),
                    "{source}"
                );
                assert!(
                    parts
                        .gaps
                        .iter()
                        .any(|gap| gap.subject == SemanticGapSubject::Value(unknown)
                            && gap.capability == SemanticCapability::LocalFlow),
                    "{source}"
                );
            }
            assert!(
                parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .any(|event| matches!(
                        event.effect,
                        SemanticEffect::ValueUse {
                            kind: ValueUseKind::Unbind,
                            ..
                        }
                    )),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#17023: private exception aliases are unbound at every handler exit")]
    fn private_except_alias_cleanup_and_rebinding() {
        for (alias, read) in [("__err", "_C__err"), ("_C__err", "__err")] {
            for tail in ["return {read}", "{read} = 3\n        return {read}"] {
                let tail = tail.replace("{read}", read);
                let source = format!(
                    "class Error(Exception):\n    pass\nclass C:\n    def run(self):\n        {read} = 1\n        before = {alias}\n        error = Error()\n        try:\n            raise error\n        except Error as {alias}:\n            inside = {read}\n        {tail}\n"
                );
                let parts = lower_fixture_named(&source, Some("run"));
                let tree = parse(&source);
                let start = source.rfind(read).unwrap();
                let node = tree
                    .root_node()
                    .named_descendant_for_byte_range(start, start + read.len())
                    .unwrap();
                let result = value_for_node(&parts, node, SemanticValueKind::Temporary);
                let binding = parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .find_map(|event| match event.effect {
                        SemanticEffect::ValueFlow { source, target, .. } if target == result => {
                            Some(source)
                        }
                        _ => None,
                    })
                    .expect("read uses canonical local slot");
                assert!(parts.points.iter().flat_map(|point| &point.events).any(|event| matches!(event.effect,
                    SemanticEffect::ValueUse { kind: ValueUseKind::Unbind, value } if value == binding)), "{source}");
                assert!(
                    !parts
                        .gaps
                        .iter()
                        .any(|gap| gap.detail.contains("clears exception aliases")),
                    "{source}"
                );
            }
        }
        let source = "class Error(Exception):\n    pass\nclass C:\n    def run(self):\n        error = Error()\n        try:\n            raise error\n        except Error as __err:\n            first = _C__err\n        try:\n            raise error\n        except Error as _C__err:\n            return __err\n";
        let parts = lower_fixture_named(source, Some("run"));
        let unbinds = parts
            .points
            .iter()
            .flat_map(|point| &point.events)
            .filter(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::ValueUse {
                        kind: ValueUseKind::Unbind,
                        ..
                    }
                )
            })
            .count();
        assert!(unbinds >= 2, "each handler has its own cleanup");
        let tree = parse(source);
        let start = source.rfind("__err").unwrap();
        let node = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + "__err".len())
            .unwrap();
        let read = value_for_node(&parts, node, SemanticValueKind::Temporary);
        assert!(
            !parts
                .gaps
                .iter()
                .any(|gap| gap.subject == SemanticGapSubject::Value(read)
                    && gap.detail.contains("clears exception aliases"))
        );
        // A continue leaves the handler and must execute cleanup before the
        // next iteration; a return also leaves through the cleanup router.
        for abrupt in ["continue", "return __err"] {
            let source = format!(
                "class Error(Exception):\n    pass\nclass C:\n    def run(self):\n        while True:\n            error = Error()\n            try:\n                raise error\n            except Error as __err:\n                {abrupt}\n"
            );
            let parts = lower_fixture_named(&source, Some("run"));
            let count = parts
                .points
                .iter()
                .flat_map(|point| &point.events)
                .filter(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::ValueUse {
                            kind: ValueUseKind::Unbind,
                            ..
                        }
                    )
                })
                .count();
            // The normal-exit point is emitted independently; a second unbind
            // must be materialized for the abrupt cleanup route.
            assert!(count >= 2, "missing abrupt cleanup: {source}");
        }
    }

    #[test]
    #[hardwon("#17023: private exception binders route into their canonical local slot")]
    fn private_except_binder_preserves_exception_object_flow() {
        for (previous, alias, read, reached) in [
            ("", "__err", "__err", true),
            ("", "__err", "_C__err", true),
            ("", "_C__err", "__err", true),
            ("        _C__err = 0\n", "__err", "_C__err", true),
            ("        __err = 0\n", "_C__err", "__err", true),
            ("        other = 0\n", "__err", "other", false),
            ("", "caught", "caught", true),
        ] {
            let source = format!(
                "class Error(Exception):\n    pass\nclass C:\n    def run(self):\n{previous}        error = Error()\n        try:\n            raise error\n        except Error as {alias}:\n            return {read}\n"
            );
            let parts = lower_fixture_named(&source, Some("run"));
            let tree = parse(&source);
            let thrown = first_node_of_kind(&tree, "raise_statement")
                .named_child(0)
                .unwrap();
            let start = source.rfind(read).unwrap();
            let result = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + read.len())
                .unwrap();
            let thrown = value_for_node(&parts, thrown, SemanticValueKind::Temporary);
            let result = value_for_node(&parts, result, SemanticValueKind::Temporary);
            assert_eq!(flow_reaches(&parts, thrown, result), reached, "{source}");
        }
        let source = "class Error(Exception):\n    pass\nclass C:\n    def run(self):\n        global __err\n        error = Error()\n        try:\n            raise error\n        except Error as _C__err:\n            return __err\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let thrown = first_node_of_kind(&tree, "raise_statement")
            .named_child(0)
            .unwrap();
        let start = source.rfind("__err").unwrap();
        let result = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + "__err".len())
            .unwrap();
        assert!(!flow_reaches(
            &parts,
            value_for_node(&parts, thrown, SemanticValueKind::Temporary),
            value_for_node(&parts, result, SemanticValueKind::Temporary)
        ));
        assert!(
            parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::Captures)
        );
    }

    #[test]
    fn mismatched_except_handler_remains_incomplete() {
        let source = r#"class FlowException(Exception):
    pass
class OtherException(Exception):
    pass

def run(source):
    flow = FlowException()
    flow.value = source
    try:
        raise flow
    except OtherException as caught:
        return caught.value
"#;
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let clause = first_node_of_kind(&tree, "except_clause");
        let (_, binder) = precise_except_shape(clause).expect("mismatched handler shape");
        let binder_value = value_for_node(&parts, binder, SemanticValueKind::Local);

        assert_except_type_evaluation_gap(&parts);
        assert!(
            !parts
                .points
                .iter()
                .flat_map(|point| point.events.iter())
                .any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::ValueFlow { target, .. } if target == binder_value
                    )
                })
        );
    }

    fn assert_except_type_evaluation_gap(parts: &ProcedureSemanticsParts) {
        assert!(parts.gaps.iter().any(|gap| {
            gap.capability == SemanticCapability::ExceptionalControlFlow
                && gap.kind == SemanticGapKind::Unknown
                && gap.detail.contains("except-clause type evaluation")
        }));
    }

    #[test]
    #[hardwon(
        "#2394: a workspace function shadowing builtin str inherited its builtin taint identity"
    )]
    fn rebound_str_keeps_the_generic_call_path() {
        let source = "def str(value):\n    return value\n\n\ndef convert(value):\n    result = str(value)\n    return result\n";
        let parts = lower_fixture_named(source, Some("convert"));

        assert!(
            !parts.call_sites.is_empty(),
            "a rebound str keeps the generic call site"
        );
        assert!(
            parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::DynamicDispatch),
            "a rebound str keeps the honest dispatch gap"
        );
    }

    #[test]
    // Review case for #16963: Locals() exposed the container without naming it.
    fn frame_exposure_disables_syntactic_freshness() {
        let source = "def run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    locals()['d']['clean'] = locals()['d']['dirty']\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(marked, "{source}");
    }

    #[test]
    // Review case for #16963: R15 fix review: a function-body alias `return locals` escaped the
    // file-wide frame screen.
    fn function_body_frame_alias_and_builtins_locals_fail_closed() {
        for source in [
            "def helper(param):\n    return locals\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    helper()()['d']['clean'] = helper()()['d']['dirty']\n    return d['clean']\n",
            "s = builtins.locals\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    return d['clean']\n",
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            let tree = parse(source);
            let literal = first_node_of_kind(&tree, "dictionary");
            let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
            let marked = parts
                .points
                .iter()
                .flat_map(|point| point.events.iter())
                .any(|event| {
                    matches!(
                        &event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source,
                            target,
                        } if *source == literal_value && *source != *target
                    )
                });
            assert!(marked, "{source}");
        }
    }

    #[test]
    fn imported_builtins_attribute_use_keeps_other_functions_fresh() {
        let source = "import builtins\n\ndef other():\n    return builtins.len([])\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(
            !marked,
            "a builtins attribute use in another function must not close this one: {source}"
        );
    }

    #[test]
    fn ordinary_frame_named_local_does_not_close_syntactic_freshness() {
        let source = "stack = []\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(
            !marked,
            "a plain local named stack must not close the guard: {source}"
        );
    }

    #[test]
    // Review case for #16963: `scope = b.locals` through an import alias of builtins escaped the
    // frame screen.
    fn builtins_import_alias_attribute_escape_fails_closed() {
        let source = "import builtins as b\nscope = b.locals\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(marked, "{source}");
    }

    #[test]
    // Review case for #16963: A fullwidth module-level alias of vars escaped the frame screen.
    fn fullwidth_module_alias_disables_syntactic_freshness() {
        let source = "scope = \u{ff56}\u{ff41}\u{ff52}\u{ff53}\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(marked, "{source}");
    }

    #[test]
    // Review case for #16963: A fullwidth import alias of locals bound `scope` past the frame
    // screen.
    fn fullwidth_import_alias_disables_syntactic_freshness() {
        let source = "from builtins import locals as \u{ff53}\u{ff43}\u{ff4f}\u{ff50}\u{ff45}\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    scope()['d']['clean'] = param\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(marked, "{source}");
    }

    #[test]
    // Review case for #16963: Widening the frame-read names made a call to a function named `stack`
    // a LocalFlow gap.
    fn frame_object_names_publish_no_local_flow_gap() {
        for source in [
            "def stack(items):\n    return items\n\nresult = stack([1])\n",
            "def stack(items):\n    return items\n\ndef run(items):\n    return stack(items)\n",
        ] {
            let procedures = lower_fixture_all(source);
            assert!(procedures.len() >= 2, "{source}");
            for parts in &procedures {
                assert!(
                    !parts
                        .gaps
                        .iter()
                        .any(|gap| gap.capability == SemanticCapability::LocalFlow),
                    "{source}: {:?}",
                    parts.gaps
                );
            }
        }
        let parts = lower_fixture_named("def run():\n    return locals()\n", Some("run"));
        assert!(
            parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::LocalFlow),
            "locals() keeps its frame-read gap"
        );
    }

    #[test]
    // Review case for #16963: A module-level alias `scope = locals` let a fresh dict be written
    // through the frame.
    fn frame_access_alias_disables_syntactic_freshness() {
        let source = "scope = locals\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    scope()['d']['clean'] = scope()['d']['dirty']\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(marked, "{source}");
    }

    #[test]
    // Review case for #16963: A module-level builtins alias bypassed the frame screen.
    fn imported_frame_alias_disables_syntactic_freshness() {
        let source = "from builtins import locals as scope\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    scope()['d']['clean'] = scope()['d']['dirty']\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(marked, "{source}");
    }

    #[test]
    // Review case for #16963: Inspect.currentframe().f_locals aliased the container without naming
    // it.
    fn frame_locals_proxy_exposure_disables_syntactic_freshness() {
        let source = "import inspect\n\ndef run(param):\n    d = {'clean': 'safe', 'dirty': param}\n    inspect.currentframe().f_locals['d']['clean'] = inspect.currentframe().f_locals['d']['dirty']\n    return d['clean']\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let literal = first_node_of_kind(&tree, "dictionary");
        let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
        let marked = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *source == literal_value && *source != *target
                )
            });
        assert!(marked, "{source}");
    }

    #[test]
    // Review case for #16963: NFKC and class-private spellings escaped the identifier guard.
    fn non_ascii_and_private_identifiers_disable_syntactic_freshness() {
        for source in [
            "def run(param):\n    d = {'keyA': 'safe'}\n    \u{ff44} = d\n    return d['keyA']\n",
            "class C:\n    def run(self, param):\n        __d = {'keyA': 'safe'}\n        d = __d\n        return d['keyA']\n",
        ] {
            let parts = lower_fixture_named(source, Some("run"));
            let tree = parse(source);
            let literal = first_node_of_kind(&tree, "dictionary");
            let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
            let marked = parts
                .points
                .iter()
                .flat_map(|point| point.events.iter())
                .any(|event| {
                    matches!(
                        &event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source,
                            target,
                        } if *source == literal_value && *source != *target
                    )
                });
            assert!(marked, "{source}");
        }
    }

    #[test]
    // Review case for #16963: Comparison operand flows targeted the guard subject.
    fn comparison_operand_flows_target_the_result() {
        let source = "def run(x):\n    return x == 0\n";
        let parts = lower_fixture_named(source, Some("run"));
        let tree = parse(source);
        let comparison = first_node_of_kind(&tree, "comparison_operator");
        let result = value_for_node(&parts, comparison, SemanticValueKind::Temporary);
        let flows = parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .filter_map(|event| match &event.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target,
                } => Some((*source, *target)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(flows.len() >= 2, "{flows:?}");
        assert!(
            flows.iter().all(|(_, target)| *target == result),
            "operand flows must target the comparison result: {flows:?}"
        );
        assert!(
            flows.iter().all(|(source, target)| source != target),
            "a guard-subject self flow is not an operand dependence: {flows:?}"
        );
    }

    #[test]
    // Review case for #16963: A global, nonlocal or tuple-key reference escaped the syntactic
    // guard.
    fn syntactic_guard_marks_non_fresh_dict_literals() {
        for (source, procedure, expected) in [
            (
                "saved = {}\n\ndef run(param):\n    global saved\n    d = {'keyA': 'safe'}\n    saved = d\n    return d['keyA']\n",
                "run",
                true,
            ),
            (
                "def outer(param):\n    saved = {}\n\n    def inner():\n        nonlocal saved\n        d = {'keyA': 'safe'}\n        saved = d\n        return d['keyA']\n\n    return inner()\n",
                "inner",
                true,
            ),
            (
                "class Holder:\n    def __getitem__(self, key):\n        return key\n\ndef run(param):\n    d = {'keyA': 'safe'}\n    obj = Holder()\n    obj[0, d]\n    return d['keyA']\n",
                "run",
                true,
            ),
            (
                "saved = {}\n\ndef run(param):\n    global saved\n    d = ({'keyA': 'safe'})\n    saved = d\n    return d['keyA']\n",
                "run",
                true,
            ),
            (
                "def run(param):\n    d = ({'keyA': 'safe'})\n    return d['keyA']\n",
                "run",
                true,
            ),
            (
                "def run(param):\n    d = {'keyA': 'safe'}\n    return d['keyA']\n",
                "run",
                false,
            ),
        ] {
            let parts = lower_fixture_named(source, Some(procedure));
            let tree = parse(source);
            // The module or outer scope may hold an earlier literal; the
            // selected procedure's literal is the last dictionary in source
            // order.
            let mut literal = None;
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                if node.kind() == "dictionary"
                    && literal.is_none_or(|best: Node<'_>| node.start_byte() > best.start_byte())
                {
                    literal = Some(node);
                }
                stack.extend(named_children(node));
            }
            let literal = literal.expect("dictionary literal");
            let literal_value = value_for_node(&parts, literal, SemanticValueKind::Temporary);
            let marked = parts
                .points
                .iter()
                .flat_map(|point| point.events.iter())
                .any(|event| {
                    matches!(
                        &event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source,
                            target,
                        } if *source == literal_value && *source != *target
                    )
                });
            assert_eq!(marked, expected, "{source}");
        }
    }
}

#[cfg(test)]
mod structural_dependency_tests {
    use super::*;

    #[test]
    fn python_structural_identity_preserves_model_dependencies() {
        let plain = DependencyFingerprint::hash_bytes(b"no-intrafile-dependencies");
        let model_a = DependencyFingerprint::hash_bytes(b"model-a");
        let model_b = DependencyFingerprint::hash_bytes(b"model-b");
        let base = StructuralFormatIdentity::new(61, None);
        let a = StructuralFormatIdentity::new(61, Some([1; 32]));
        for legacy in [plain, model_a, model_b] {
            let before = python_identity_for_format(legacy, base);
            let old = SemanticAdapterIdentity::for_adapter(
                "python",
                adapter_version(),
                b"python-intrafile-execution-defaults-v1",
                legacy,
            );
            assert_eq!(before.adapter, old.adapter);
            assert_eq!(before.configuration, old.configuration);
            assert_eq!(before.dependencies, old.dependencies);
            let changed = python_identity_for_format(legacy, a).dependencies;
            assert_ne!(changed, legacy);
            assert_ne!(
                legacy,
                python_identity_for_format(legacy, StructuralFormatIdentity::new(62, None))
                    .dependencies
            );
        }
        assert_ne!(
            python_identity_for_format(model_a, a).dependencies,
            python_identity_for_format(model_b, a).dependencies
        );
        assert_eq!(
            PythonSemanticLowerer.identity().dependencies,
            python_identity_for_format(plain, structural_format_identity(Language::Python))
                .dependencies
        );
        assert_eq!(
            policy_lowering_identity_for_dependencies(model_a).dependencies,
            python_identity_for_format(model_a, structural_format_identity(Language::Python))
                .dependencies
        );
    }
}
