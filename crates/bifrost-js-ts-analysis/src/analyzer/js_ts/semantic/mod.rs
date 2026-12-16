//! JavaScript, JSX, TypeScript, and TSX lowering into the shared executable-semantics IR.

use brokk_bifrost_analysis::analyzer::semantic::{inventory::*, lowering::*};
use brokk_bifrost_core::analyzer::tree_walk::children_by_field_name;
use tree_sitter::Node;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_with_nodes;

use brokk_bifrost_analysis::analyzer::semantic::cfg::CleanupRegionId;

use brokk_bifrost_analysis::analyzer::semantic::cfg::CompletionKind;

use brokk_bifrost_analysis::analyzer::semantic::cfg::CompletionRequest;

use brokk_bifrost_analysis::analyzer::semantic::cfg::CompletionRoute;

use brokk_bifrost_analysis::analyzer::semantic::cfg::ProcedureCfgBuilder;

use brokk_bifrost_analysis::analyzer::semantic::cfg::ScopeBinding;

use brokk_bifrost_analysis::analyzer::semantic::cfg::ScopeFrameId;

use brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer;

use brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity;

use brokk_bifrost_analysis::analyzer::semantic::structural_identity::StructuralNodeIndex;

use brokk_bifrost_analysis::analyzer::semantic::structural_identity::StructuralNodeIndexOutcome;

use brokk_bifrost_analysis::analyzer::semantic::*;

use brokk_bifrost_analysis::analyzer::store::structural_vocabulary::{
    StructuralFormatIdentity, structural_format_identity,
};

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::tree_walk::WalkControl;

use brokk_bifrost_core::analyzer::tree_walk::try_walk_named_tree_preorder;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::structural::{JAVASCRIPT_STRUCTURAL_SPEC, TYPESCRIPT_STRUCTURAL_SPEC};
use brokk_bifrost_js_ts::syntax::{
    JsTsImportBinder, JsTsLexicalBindingIndex, compute_import_binder, decoded_identifier,
    is_js_ts_binding_name_kind, pattern_binder_identifiers, static_member_receiver,
    ts_type_wrapper_operand, write_target_binder_identifiers,
};
use brokk_bifrost_js_ts::ts_owners::ts_unwrap_expression;

/// The javascript adapter lever (#11570): `levers/javascript-adapter.tokens`. Add a line there
/// when a change alters the semantics this lowerer publishes for unchanged
/// source; see `.agents/docs/cache-identity-levers.md`.
fn javascript_adapter_version() -> &'static [u8] {
    brokk_bifrost_core::lever_label!("javascript-value-semantics", "javascript-adapter.tokens")
        .as_bytes()
}
/// The typescript adapter lever (#11570): `levers/typescript-adapter.tokens`. Add a line there
/// when a change alters the semantics this lowerer publishes for unchanged
/// source; see `.agents/docs/cache-identity-levers.md`.
fn typescript_adapter_version() -> &'static [u8] {
    brokk_bifrost_core::lever_label!("typescript-value-semantics", "typescript-adapter.tokens")
        .as_bytes()
}

#[derive(Debug, Clone, Copy)]
enum JsTsSemanticFlavor {
    JavaScript,
    TypeScript,
}

impl JsTsSemanticFlavor {
    const fn language(self) -> Language {
        match self {
            Self::JavaScript => Language::JavaScript,
            Self::TypeScript => Language::TypeScript,
        }
    }

    const fn adapter_name(self) -> &'static str {
        match self {
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
        }
    }

    fn adapter_version(self) -> &'static [u8] {
        match self {
            Self::JavaScript => javascript_adapter_version(),
            Self::TypeScript => typescript_adapter_version(),
        }
    }

    const fn configuration(self) -> &'static [u8] {
        match self {
            Self::JavaScript => b"javascript-intrafile-execution-defaults-v1",
            Self::TypeScript => b"typescript-intrafile-execution-defaults-v1",
        }
    }
}

#[doc(hidden)]
pub struct JsTsSemanticLowerer {
    flavor: JsTsSemanticFlavor,
}

impl JsTsSemanticLowerer {
    pub(crate) const fn javascript() -> Self {
        Self {
            flavor: JsTsSemanticFlavor::JavaScript,
        }
    }

    #[doc(hidden)]
    pub const fn typescript() -> Self {
        Self {
            flavor: JsTsSemanticFlavor::TypeScript,
        }
    }
}

// JavaScript previously had no structural-facts input. Preserve its exact
// rollout fingerprint while rotating after a local or global format change.
fn javascript_structural_dependency(format: StructuralFormatIdentity) -> DependencyFingerprint {
    format.dependency_fingerprint_with_legacy(
        b"bifrost.javascript-semantic.structural-facts-dependency.v1",
        DependencyFingerprint::hash_bytes(b"no-intrafile-dependencies"),
    )
}

impl ProgramSemanticsLowerer for JsTsSemanticLowerer {
    fn identity(&self) -> SemanticAdapterIdentity {
        let dependencies = match self.flavor {
            JsTsSemanticFlavor::JavaScript => {
                javascript_structural_dependency(structural_format_identity(Language::JavaScript))
            }
            JsTsSemanticFlavor::TypeScript => structural_format_identity(Language::TypeScript)
                .dependency_fingerprint(
                    b"bifrost.typescript-semantic.structural-facts-dependency.v1",
                ),
        };
        SemanticAdapterIdentity {
            adapter: AdapterSemanticsVersion::hash_bytes(
                self.flavor.adapter_name(),
                self.flavor.adapter_version(),
            )
            .expect("adapter name is non-empty"),
            configuration: ConfigurationFingerprint::hash_bytes(self.flavor.configuration()),
            dependencies,
        }
    }

    fn capabilities(&self) -> SemanticCapabilities {
        js_ts_capabilities()
    }

    fn lower(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        _memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError> {
        if prepared.dialect().language() != self.flavor.language() {
            return Err(SemanticProviderError::invalid_identity(format!(
                "{} semantic lowerer received {} syntax",
                self.flavor.adapter_name(),
                prepared.dialect()
            )));
        }
        let (procedure_inventory, mut initial_work, mut inventory_work) =
            match enumerate_procedures(file, prepared, budget, cancellation)? {
                ProcedureEnumeration::Complete {
                    value,
                    initial_work,
                    inventory_work,
                } => (value, initial_work, inventory_work),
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
        let JsTsProcedureInventory {
            mut specs,
            lexical_bindings,
            require_unbound_write,
            module_binding_is_unstable,
            has_direct_eval,
            has_with_statement,
            name_inventory,
            has_escaped_identifier,
            unsafe_receiver_bindings,
            unsafe_receiver_names,
            callable_bindings,
        } = procedure_inventory;
        if relay_receiver_capture_demand(&mut specs, cancellation).is_err() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: inventory_work,
            });
        }
        for index in 0..specs.len() {
            if cancellation.is_cancelled() {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: inventory_work,
                });
            }
            let parent = specs[index]
                .lexical_parent
                .and_then(|parent| specs.get(parent.index()));
            let can_capture_receiver = parent.is_some_and(|parent| {
                parent.captures_receiver || procedure_owns_receiver(parent.kind, parent.properties)
            });
            specs[index].captures_receiver &= can_capture_receiver;
        }
        // A surviving capture ultimately reads the receiver of the nearest
        // non-lambda ancestor, so that owner must publish its receiver formal
        // even when its own body never reads `this` directly.
        for index in 0..specs.len() {
            if !specs[index].captures_receiver {
                continue;
            }
            let Some(parent) = specs[index].lexical_parent else {
                continue;
            };
            let parent = parent.index();
            if specs[parent].kind != ProcedureKind::Lambda
                && procedure_owns_receiver(specs[parent].kind, specs[parent].properties)
            {
                specs[parent].owns_receiver = true;
            }
        }
        if cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: inventory_work,
            });
        }
        let procedure_targets = specs
            .iter()
            .map(|spec| {
                (
                    spec.callable.id(),
                    NestedProcedureTarget {
                        id: spec.id,
                        direct_invocation_supported: !spec.properties.is_async
                            && !spec.properties.is_generator
                            && spec.omitted_captures.is_empty(),
                        receiver_capture_destination: spec
                            .captures_receiver
                            .then_some(RECEIVER_CAPTURE_DESTINATION),
                        captures: spec
                            .captures
                            .iter()
                            .map(|capture| capture.binding)
                            .collect(),
                    },
                )
            })
            .collect::<HashMap<_, _>>();
        let imports = compute_import_binder(prepared.source(), prepared.tree());
        let structural_node_index = {
            let max_work_items = budget
                .limits()
                .nested_entries
                .saturating_sub(inventory_work.nested_entries);
            let spec: &dyn brokk_bifrost_core::analyzer::structural::spec::StructuralSpec =
                match prepared.dialect().language() {
                    Language::JavaScript => &JAVASCRIPT_STRUCTURAL_SPEC,
                    _ => &TYPESCRIPT_STRUCTURAL_SPEC,
                };
            match StructuralNodeIndex::for_source(
                spec,
                prepared,
                max_work_items,
                budget,
                cancellation,
            )? {
                StructuralNodeIndexOutcome::Complete { index, work_items } => {
                    let work = SemanticWork {
                        nested_entries: work_items,
                        ..SemanticWork::default()
                    };
                    initial_work = initial_work.conservative_add(work);
                    inventory_work = inventory_work.conservative_add(work);
                    Some(index)
                }
                StructuralNodeIndexOutcome::Exceeded { minimum_work_items } => {
                    let work = inventory_work.conservative_add(SemanticWork {
                        nested_entries: minimum_work_items,
                        ..SemanticWork::default()
                    });
                    let exceeded = budget
                        .check_admission(work)
                        .expect_err("structural minimum exceeds its remaining semantic budget");
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work,
                    });
                }
                StructuralNodeIndexOutcome::Cancelled => {
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: inventory_work,
                    });
                }
            }
        };
        if cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: inventory_work,
            });
        }
        let module_member_writes =
            brokk_bifrost_js_ts::syntax::JsTsModuleMemberWriteMemo::default();
        let mut bound_capture_targets = HashSet::default();
        lower_procedure_batch(
            &specs,
            initial_work,
            budget,
            cancellation,
            |spec, staged_budget, cancellation| {
                let capture_binding_expected = bound_capture_targets.contains(&spec.id);
                let lowered = lower_procedure(
                    prepared,
                    spec,
                    &procedure_targets,
                    &callable_bindings,
                    &imports,
                    &lexical_bindings,
                    &name_inventory,
                    require_unbound_write,
                    module_binding_is_unstable,
                    has_direct_eval,
                    has_with_statement,
                    has_escaped_identifier,
                    &unsafe_receiver_bindings,
                    &unsafe_receiver_names,
                    &module_member_writes,
                    structural_node_index.as_ref(),
                    capture_binding_expected,
                    staged_budget,
                    cancellation,
                )?;
                bound_capture_targets
                    .extend(lowered.0.captures.iter().map(|capture| capture.target));
                Ok(lowered)
            },
        )
    }
}

const fn procedure_owns_receiver(kind: ProcedureKind, properties: ProcedureProperties) -> bool {
    // A synthetic frame is the module body: `this` at file scope is the
    // module's own binding, not a receiver formal of the frame.
    !properties.is_synthetic
        && (matches!(kind, ProcedureKind::Initializer)
            || (!properties.is_static
                && matches!(
                    kind,
                    ProcedureKind::Method | ProcedureKind::Constructor | ProcedureKind::Function
                )))
}

fn js_ts_capabilities() -> SemanticCapabilities {
    let mut builder =
        brokk_bifrost_analysis::analyzer::semantic::capabilities::tree_sitter_adapter_capabilities(
        );
    for capability in [
        SemanticCapability::GeneratorSuspension,
        SemanticCapability::AsyncSuspendResume,
        // Partial: only reads of namespace import bindings lower as static
        // loads; other module-scope names stay producer-less values.
        SemanticCapability::StaticMemory,
    ] {
        builder = builder.partial(capability);
    }
    builder.build()
}

pub(super) mod constant_string_selector;
mod constants;
mod control;
mod inventory;
pub(super) mod syntax;
#[cfg(test)]
mod tests;
mod values;

use crate::analyzer::js_ts::semantic::control::lower_procedure;

use crate::analyzer::js_ts::semantic::inventory::JsTsProcedureInventory;

use crate::analyzer::js_ts::semantic::inventory::LexicalCallableTarget;

use crate::analyzer::js_ts::semantic::inventory::NestedProcedureTarget;

use crate::analyzer::js_ts::semantic::inventory::ProcedureEnumeration;

use crate::analyzer::js_ts::semantic::inventory::ProcedureSpec;

use crate::analyzer::js_ts::semantic::inventory::enumerate_procedures;

pub(crate) use crate::analyzer::js_ts::semantic::syntax::PROCEDURE_SYNTAX_ROLES;

type TsLoweringError = ProcedureLoweringError;

type EdgeTarget = ControlTarget;

#[derive(Debug, Clone, Copy)]
enum Work<'tree> {
    Statement {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    LabeledStatement {
        node: Node<'tree>,
        label: &'tree str,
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
    ChainedExpression {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        skip: EdgeTarget,
    },
    Condition {
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        true_target: Option<ValueId>,
        false_target: Option<ValueId>,
    },
}

impl<'tree> Work<'tree> {
    const fn condition(
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        true_target: Option<ValueId>,
        false_target: Option<ValueId>,
    ) -> Self {
        Self::Condition {
            node,
            entry,
            when_true,
            when_false,
            scope,
            true_target,
            false_target,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CleanupRegion<'tree> {
    id: CleanupRegionId,
    body: Node<'tree>,
    outer_scope: ScopeFrameId,
}

#[derive(Clone)]
struct EntryIteration {
    receiver: ValueId,
    fields: Vec<SemanticLocator>,
}

type ElementFieldLocators = HashMap<Box<str>, SemanticLocator>;
type ArrayElementFields = HashMap<u64, ElementFieldLocators>;

struct LoweringContext<'tree, 'targets> {
    prepared: &'tree PreparedSyntaxTree,
    imports: &'targets JsTsImportBinder,
    lexical_bindings: &'targets JsTsLexicalBindingIndex,
    name_inventory: &'targets constants::NameInventory,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    session: ProcedureLoweringSession<'targets>,
    expression_values: HashMap<usize, ValueId>,
    constant_index_values: HashMap<u64, ValueId>,
    parameters: HashMap<Box<str>, ValueId>,
    formal_patterns: HashMap<usize, (Node<'tree>, Option<ValueId>)>,
    formal_binders: HashSet<ValueId>,
    formal_range: Option<(usize, usize)>,
    locals: HashMap<Box<str>, Vec<LocalBinding>>,
    receiver: Option<ValueId>,
    captured_receiver: Option<ValueId>,
    captured_bindings: HashMap<Range, ValueId>,
    omitted_capture_inputs: HashMap<Range, ValueId>,
    module_read_occurrences: HashSet<usize>,
    module_const_reads: HashSet<usize>,
    parentless: bool,
    module_body: bool,
    module_member_writes: &'targets brokk_bifrost_js_ts::syntax::JsTsModuleMemberWriteMemo,
    require_unbound_write: bool,
    module_binding_is_unstable: bool,
    has_direct_eval: bool,
    has_with_statement: bool,
    has_escaped_identifier: bool,
    unsafe_receiver_bindings: &'targets std::collections::HashSet<Range>,
    unsafe_receiver_names: &'targets std::collections::HashSet<String>,
    procedure_targets: &'targets HashMap<usize, NestedProcedureTarget>,
    callable_bindings: &'targets HashMap<Range, LexicalCallableTarget>,
    direct_eval_scope: Option<Node<'tree>>,
    abruptness: HashMap<usize, bool>,
    cleanups: Vec<CleanupRegion<'tree>>,
    catch_binders: HashMap<ProgramPointId, ValueId>,
    catch_binder_scopes: HashMap<ValueId, (usize, usize)>,
    plain_object_locals: HashMap<ValueId, PlainObjectLocal>,
    plain_object_fields: HashMap<ValueId, HashMap<Box<str>, SemanticLocator>>,
    array_locals: HashMap<ValueId, ArrayLocal>,
    /// Stable field locators for each element of a proven, non-escaping array
    /// literal. The outer key is the allocation root so declaration aliases
    /// retain the same element identity.
    array_element_fields: HashMap<ValueId, ArrayElementFields>,
    /// The static location each namespace import binding read in this
    /// procedure loads, keyed by the import binder's range.
    namespace_import_locations: HashMap<Range, MemoryLocationId>,
}

struct LocalBinding {
    binding: Range,
    scope: brokk_bifrost_js_ts::syntax::JsTsLexicalBindingScope,
    value: ValueId,
}

fn lexical_capture_destination(
    captures_receiver: bool,
    capture_index: usize,
) -> Result<MemoryLocationId, TsLoweringError> {
    brokk_bifrost_analysis::analyzer::semantic::lowering::lexical_capture_destination(
        captures_receiver,
        capture_index,
        "JS/TS",
    )
}

/// A local whose value is a proven allocation for the binding's whole extent:
/// the initializer is a supported literal or built-in allocation, and every
/// use of the name in the procedure is a non-`__proto__` member-access base
/// outside call-callee position, a whole-value call argument, or another
/// recognized structured use, so no alias, capture, rebind, or prototype
/// mutation exists that could install an accessor or a proxy behind a
/// property access this local's `escapes_after` bound admits.
#[derive(Clone, Copy)]
struct PlainObjectLocal {
    /// The local value assigned by the proven allocation declaration. Aliases
    /// retain this root so their field locators remain identical.
    root: ValueId,
    /// Node id of the declaration statement's parent. A property access is
    /// established only when this node is among its ancestors, so control
    /// cannot reach the access without first executing the declarator.
    declaration_parent: usize,
    /// End byte of the declarator; accesses before it may observe the
    /// binding uninitialized.
    available_after: usize,
    /// Start byte of the first whole-value consumption of this allocation
    /// root, when the procedure has one. A callee that receives the object can
    /// install an accessor or a proxy on it, so only an access that ends
    /// before this byte is still proven.
    escapes_after: Option<usize>,
}

/// A local binding whose value is a non-escaping array literal allocation.
/// The allocation root is shared by direct declaration aliases, so indexed
/// accesses through those aliases retain one identity only while the root is
/// proven not to be rebound, captured, or used through another operation.
struct ArrayLocal {
    /// The allocation root shared by direct declaration aliases.
    root: ValueId,
    declaration_parent: usize,
    available_after: usize,
    /// Start byte of the first whole-value consumption of this allocation
    /// root. See [`PlainObjectLocal::escapes_after`].
    escapes_after: Option<usize>,
}

#[cfg(test)]
mod structural_dependency_tests {
    use super::*;

    #[test]
    fn lowerers_use_their_semantic_languages_format() {
        let expected = structural_format_identity(Language::TypeScript)
            .dependency_fingerprint(b"bifrost.typescript-semantic.structural-facts-dependency.v1");
        assert_eq!(
            JsTsSemanticLowerer::typescript().identity().dependencies,
            expected
        );
        assert_eq!(
            JsTsSemanticLowerer::javascript().identity().dependencies,
            javascript_structural_dependency(structural_format_identity(Language::JavaScript))
        );
    }

    #[test]
    fn javascript_preserves_rollout_baseline_and_rotates_on_format_change() {
        use brokk_bifrost_analysis::analyzer::store::structural_vocabulary::structural_format_identity_from_tokens;
        let make = |global, tokens| {
            structural_format_identity_from_tokens(global, "javascript", tokens).unwrap()
        };
        let legacy = DependencyFingerprint::hash_bytes(b"no-intrafile-dependencies");
        assert_eq!(javascript_structural_dependency(make(61, "")), legacy);
        let a = javascript_structural_dependency(make(
            61, "1-first
",
        ));
        let b = javascript_structural_dependency(make(
            61,
            "2-second
",
        ));
        assert_ne!(a, legacy);
        assert_ne!(a, b);
        assert_ne!(
            a,
            javascript_structural_dependency(make(
                62, "1-first
"
            ))
        );
        assert_ne!(legacy, javascript_structural_dependency(make(62, "")));
        let ts = structural_format_identity(Language::TypeScript)
            .dependency_fingerprint(b"bifrost.typescript-semantic.structural-facts-dependency.v1");
        assert_eq!(
            JsTsSemanticLowerer::typescript().identity().dependencies,
            ts
        );
    }
}
