//! Java lowering into the language-neutral executable-semantics IR.
//!
//! This module deliberately interprets tree-sitter nodes and fields directly.
//! Graph construction, abrupt-completion routing, cleanup specialization, and
//! physical adjacency storage remain owned by the shared semantic substrate.

use brokk_bifrost_core::analyzer::tree_walk::children_by_field_name;

use brokk_bifrost_semantic::analyzer::semantic::inventory::*;
use brokk_bifrost_semantic::analyzer::semantic::lowering::*;

use tree_sitter::Node;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_with_nodes;
use brokk_bifrost_analysis::analyzer::semantic::cfg::{
    CleanupRegionId, CompletionKind, CompletionRequest, CompletionRoute, ProcedureCfgBuilder,
    ScopeBinding, ScopeFrameId,
};

use brokk_bifrost_semantic::analyzer::semantic::service::ProgramSemanticsLowerer;

use brokk_bifrost_semantic::analyzer::semantic::service::SemanticAdapterIdentity;

use brokk_bifrost_analysis::analyzer::semantic::structural_identity::StructuralNodeIndex;

use brokk_bifrost_analysis::analyzer::semantic::structural_identity::StructuralNodeIndexOutcome;

use brokk_bifrost_analysis::analyzer::semantic::*;

use brokk_bifrost_analysis::analyzer::store::structural_vocabulary::structural_format_identity;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::tree_walk::WalkControl;

use brokk_bifrost_core::analyzer::tree_walk::try_walk_named_tree_preorder;

use crate::analyzer::JavaAnalyzer;
use crate::analyzer::jvm::field_identity::UniqueDeclarations;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC;

/// The java adapter lever (#11570): `levers/java-adapter.tokens`. Add a line there
/// when a change alters the semantics this lowerer publishes for unchanged
/// source; see `.agents/docs/cache-identity-levers.md`.
fn adapter_version() -> &'static [u8] {
    brokk_bifrost_core::lever_label!("java-value-semantics", "java-adapter.tokens").as_bytes()
}

impl_program_semantics_provider!(JavaAnalyzer, JavaSemanticLowerer);

pub(crate) struct JavaSemanticLowerer;

impl ProgramSemanticsLowerer for JavaSemanticLowerer {
    fn identity(&self) -> SemanticAdapterIdentity {
        SemanticAdapterIdentity {
            adapter: AdapterSemanticsVersion::hash_bytes("java", adapter_version())
                .expect("adapter name is non-empty"),
            configuration: ConfigurationFingerprint::hash_bytes(
                b"java-intrafile-execution-defaults-v1",
            ),
            dependencies: structural_format_identity(Language::Java)
                .dependency_fingerprint(b"bifrost.java-semantic.structural-facts-dependency.v1"),
        }
    }

    fn capabilities(&self) -> SemanticCapabilities {
        java_capabilities()
    }

    fn lower(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        _memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError> {
        let (mut specs, mut initial_work, inventory_work) =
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
            let can_capture_receiver = specs[index]
                .lexical_parent
                .and_then(|parent| specs.get(parent.index()))
                .is_some_and(|parent| {
                    parent.captures_receiver
                        || (!parent.properties.is_static
                            && matches!(
                                parent.kind,
                                ProcedureKind::Method
                                    | ProcedureKind::Constructor
                                    | ProcedureKind::Initializer
                            ))
                });
            specs[index].captures_receiver &= can_capture_receiver;
        }
        let procedure_targets = specs
            .iter()
            .map(|spec| {
                (
                    spec.callable.id(),
                    NestedProcedureTarget {
                        id: spec.id,
                        captures: spec.captures.clone(),
                        captures_incomplete: spec.captures_incomplete,
                        receiver_capture_destination: spec
                            .captures_receiver
                            .then_some(RECEIVER_CAPTURE_DESTINATION),
                    },
                )
            })
            .collect::<HashMap<_, _>>();

        let remaining = budget
            .limits()
            .nested_entries
            .saturating_sub(inventory_work.nested_entries);
        let structural_node_index = match StructuralNodeIndex::for_source(
            &JAVA_STRUCTURAL_SPEC,
            prepared,
            remaining,
            budget,
            cancellation,
        )? {
            StructuralNodeIndexOutcome::Complete { index, work_items } => {
                let work = SemanticWork {
                    nested_entries: work_items,
                    ..SemanticWork::default()
                };
                initial_work = initial_work.conservative_add(work);
                index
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
        };
        let declaration_inventory = values::java_declaration_inventory(prepared);
        lower_procedure_batch(
            &specs,
            initial_work,
            budget,
            cancellation,
            |spec, staged_budget, cancellation| {
                lower_procedure(
                    prepared,
                    spec,
                    &procedure_targets,
                    &structural_node_index,
                    &declaration_inventory,
                    staged_budget,
                    cancellation,
                )
            },
        )
    }
}

fn java_capabilities() -> SemanticCapabilities {
    brokk_bifrost_analysis::analyzer::semantic::capabilities::tree_sitter_adapter_capabilities()
        .complete(SemanticCapability::SwitchFacts)
        .partial(SemanticCapability::StaticMemory)
        .build()
}

mod constants;
mod control;
mod inventory;
mod numeric;
mod syntax;
pub(crate) use syntax::declaration_container_kind;
#[cfg(test)]
mod tests;
mod values;

use crate::analyzer::java::semantic::control::lower_procedure;

use crate::analyzer::java::semantic::inventory::NestedProcedureTarget;

use crate::analyzer::java::semantic::inventory::ProcedureEnumeration;

use crate::analyzer::java::semantic::inventory::ProcedureSpec;

use crate::analyzer::java::semantic::inventory::enumerate_procedures;

type JavaLoweringError = ProcedureLoweringError;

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
    Condition {
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
    },
}

impl<'tree> Work<'tree> {
    const fn statement(
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Self {
        Self::Statement {
            node,
            entry,
            next,
            scope,
        }
    }

    const fn expression(
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Self {
        Self::Expression {
            node,
            entry,
            next,
            scope,
        }
    }

    const fn condition(
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Self {
        Self::Condition {
            node,
            entry,
            when_true,
            when_false,
            scope,
        }
    }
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
    /// The implicit close of one try-with-resources resource. `statement` is
    /// the try statement, which anchors the cleanup points, and `value` is the
    /// resource's value expression, whose value the close releases.
    OpaqueResource {
        statement: Node<'tree>,
        value: Node<'tree>,
    },
    OpaqueMonitor(Node<'tree>),
}

impl<'tree> CleanupBody<'tree> {
    const fn source_node(self) -> Node<'tree> {
        match self {
            Self::Statement(node)
            | Self::OpaqueResource {
                statement: node, ..
            }
            | Self::OpaqueMonitor(node) => node,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JavaSwitchArmKind {
    Group,
    Rule,
}

struct JavaSwitchArm<'tree> {
    node: Node<'tree>,
    labels: Vec<Node<'tree>>,
    body: Vec<Node<'tree>>,
    kind: JavaSwitchArmKind,
}

struct LoweringContext<'tree, 'targets> {
    prepared: &'tree PreparedSyntaxTree,
    structural_node_index: &'targets StructuralNodeIndex,
    session: ProcedureLoweringSession<'targets>,
    return_type: Option<Node<'tree>>,
    expression_values: HashMap<usize, ValueId>,
    /// Invocation points retained until write conversions and body coverage
    /// have both been classified; no gap is emitted for an ineligible body.
    deferred_invocation_points: Vec<(Node<'tree>, ProgramPointId)>,
    constant_index_values: HashMap<Box<str>, ValueId>,
    /// The file's declaration inventory, built once per file by `lower`
    /// and shared read-only by every procedure. Building it walks the whole
    /// file, so a per-procedure build costs procedures x file nodes.
    field_declaration_anchors:
        &'targets UniqueDeclarations<(usize, Box<str>), values::FieldDeclarationAnchor<'tree>>,
    source_type_nodes: &'targets HashMap<(usize, Box<str>), Option<Node<'tree>>>,
    type_name_roots: &'targets HashSet<Box<str>>,
    source_method_nodes: &'targets HashMap<(usize, Box<str>), Option<Node<'tree>>>,
    has_static_import: bool,
    boolean_claim_cache: std::cell::RefCell<HashMap<usize, bool>>,
    non_throwing_concat_nodes: HashSet<usize>,
    modifier_coverage: control::JavaModifierCoverage,
    local_types: HashMap<ValueId, Box<str>>,
    local_type_nodes: HashMap<ValueId, Node<'tree>>,
    /// Effectively final `int`, `long`, `char`, `String` and `var` locals
    /// whose initializer is a constant (see `constants::JavaConstant`), with
    /// that value. Such a local holds the value at every read, so a condition
    /// over these locals can be decided at lowering time (see
    /// `LoweringContext::constant_truth`).
    constant_locals: HashMap<ValueId, constants::JavaConstant>,
    /// Locals with an initializer, in declaration order, that
    /// `evaluate_constant_locals` tries once the writes are known: the value
    /// binding, its declarator and its declared type.
    constant_local_candidates: Vec<(ValueId, Node<'tree>, Option<Node<'tree>>)>,
    array_values: HashSet<ValueId>,
    non_null_values: HashSet<ValueId>,
    written_bindings: HashSet<ValueId>,
    catch_binders: HashMap<ProgramPointId, ValueId>,
    /// The value of each switch expression in this procedure, keyed by the
    /// point its `yield` completions end at. A `yield` resolves its
    /// completion route and reads the result it feeds from here.
    yield_results: HashMap<ProgramPointId, ValueId>,
    /// Query-local filter for pattern spellings in this file. The shared
    /// lexical resolver proves each reference; missing value establishments
    /// and record-component extraction keep explicit gaps.
    pattern_variable_names: &'targets HashSet<Box<str>>,
    parameters: HashMap<Box<str>, ValueId>,
    locals: HashMap<Box<str>, Vec<LocalBinding>>,
    /// The per-procedure, per-field-name "virtual local" carrier #2573's
    /// implicit-field mechanism mints lazily; see the `values` submodule's
    /// own `implicit_field_carrier` method for the full doc comment.
    implicit_field_values: HashMap<Box<str>, ValueId>,
    receiver: Option<ValueId>,
    captured_receiver: Option<ValueId>,
    procedure_targets: &'targets HashMap<usize, NestedProcedureTarget<'tree>>,
    cleanups: Vec<CleanupRegion<'tree>>,
}

struct LocalBinding {
    declaration_start: usize,
    visible_from: usize,
    scope_start: usize,
    scope_end: usize,
    value: ValueId,
}

fn java_capture_destination(
    captures_receiver: bool,
    index: usize,
) -> Result<MemoryLocationId, JavaLoweringError> {
    brokk_bifrost_semantic::analyzer::semantic::lowering::lexical_capture_destination(
        captures_receiver,
        index,
        "Java",
    )
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::store::semantic_ir::{
        PreparedSemanticIr, SemanticIrLoweringOutcome, SemanticIrMountScope, insert_semantic_ir_tx,
        semantic_ir_producer_epoch,
    };
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    fn lower_call_control_fixture(source: &str) -> Vec<ProcedureSemanticsParts> {
        let source: Arc<str> = source.into();
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("C.java", source.as_ref())
            .build();
        let file = fixture.file("C.java");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source.as_ref(), None).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::clone(&source)),
            tree,
            compute_line_starts(&source),
            LanguageDialect::for_path(Language::Java, file.rel_path()),
            PreparedSourceOrigin::Disk,
        );
        match JavaSemanticLowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &CancellationToken::default(),
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap()
        {
            SemanticOutcome::Complete { value, .. } => value,
            other => panic!("fixture lowering must complete: {other:?}"),
        }
    }

    #[test]
    #[hardwon("#17795: boolean operator results were consumed without a definition after #17532")]
    fn boolean_results_have_strict_temporary_coverage() {
        let source = r#"class Fixture {
  void run(Object value, int first, int second, boolean a, boolean b) {
    boolean comparison = first < second;
    boolean equal = first == second;
    boolean negated = !a;
    boolean conjunction = a && b;
    boolean disjunction = a || b;
    boolean instance = value instanceof String;
    if (first < second) { use(comparison); }
    if (value instanceof String text) { use(text); }
    use(equal, negated, conjunction, disjunction, instance);
  }
}"#;
        let parts = lower_call_control_fixture(source);
        let run = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("run"))
            .unwrap();
        assert!(run.values.iter().any(|value| matches!(
            &value.kind,
            SemanticValueKind::LanguageDefined(name) if name.as_ref() == "java.boolean_operator_result"
        )));
        assert!(
            run.strict_temporary_census().is_empty(),
            "{:?}",
            run.strict_temporary_census()
        );
    }

    // bc50d09688cd: overload binding restarted the expression budget, so
    // alternating nested calls evaded the depth limit.
    #[test]
    fn nested_overload_arguments_fail_closed() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;

        let source = "class R {} class Api { R open(int n) { return null; } int id(int n) { return n; } int pick(int n) { return n; } int pick(long n) { return 0; } } class C { R f(Api api) { R r = api.open(api.id(api.pick(api.id(1)))); return r; } }";
        let outer = "api.open(api.id(api.pick(api.id(1))))";
        let start = source.find(outer).unwrap();
        let parts = lower_call_control_fixture(source);
        assert!(
            parts.iter().any(|procedure| procedure
                .footprint_coverage
                .residual_conversions
                .iter()
                .any(|site| site.start == start
                    && site.end == start + outer.len()
                    && site.kind == ResidualConversionKind::Call)),
            "outer call must be a deferred obligation"
        );

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("C.java", source)
            .build();
        let file = fixture.file("C.java");
        let workspace = fixture
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        assert!(
            workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation)
                )
                .unwrap()
                .available_value()
                .is_some()
        );
        let analyzer = workspace.analyzer();
        let java =
            brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<JavaAnalyzer>(
                analyzer,
            )
            .unwrap();
        let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
        let scope =
            AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let outer_call = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + outer.len())
            .unwrap();
        assert!(matches!(
            super::super::call_conversion::a2_resolve_source_invocation_type(
                java,
                scope.token(),
                packs.clone(),
                &file,
                outer_call,
                source,
            ),
            Some(Err(ConversionUnknown::UnsupportedConversion))
        ));
        let overloaded = "api.pick(api.id(1))";
        let start = source.find(overloaded).unwrap();
        let call = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + overloaded.len())
            .unwrap();
        assert!(matches!(
            super::super::call_conversion::a2_resolve_source_invocation_type(
                java,
                scope.token(),
                packs.clone(),
                &file,
                call,
                source,
            ),
            Some(Err(_))
        ));
        cancellation.cancel();
        let cancelled_scope = AnalyzerQueryScope::with_cancellation(java, &cancellation);
        assert!(matches!(
            super::super::call_conversion::a2_resolve_source_invocation_type(
                java,
                cancelled_scope.token(),
                packs,
                &file,
                outer_call,
                source,
            ),
            Some(Err(ConversionUnknown::Cancelled))
        ));
    }

    #[test]
    #[hardwon("#12650: Java lowering rebuilt the whole-file declaration inventory per procedure")]
    fn declaration_inventory_work_does_not_grow_with_procedure_count() {
        // Each method has an instanceof pattern, so pattern lookups run in
        // every procedure. The inventory walks the whole file, so it is built
        // once per file and its node count follows the file, not the
        // procedure count times the file.
        let mut measured = Vec::new();
        for methods in [200, 400, 800] {
            let mut source = String::from("class C {\n");
            for index in 0..methods {
                source.push_str(&format!(
                    "  int m{index}(Object o) {{ if (o instanceof String s) {{ return s.length(); }} return {index}; }}\n"
                ));
            }
            source.push_str("}\n");
            values::INVENTORY_BUILDS.with(|builds| builds.set(0));
            values::INVENTORY_NODES.with(|nodes| nodes.set(0));
            let parts = lower_call_control_fixture(&source);
            assert_eq!(parts.len(), methods, "one procedure per method");
            let builds = values::INVENTORY_BUILDS.with(|builds| builds.get());
            let nodes = values::INVENTORY_NODES.with(|nodes| nodes.get());
            measured.push((methods, builds, nodes));
        }
        assert!(
            measured.iter().all(|(_, builds, _)| *builds == 1),
            "{measured:?}"
        );
        // Doubling the methods roughly doubles the file's nodes; allow slack
        // for the class declaration and header.
        for pair in measured.windows(2) {
            let (_, _, small) = pair[0];
            let (_, _, large) = pair[1];
            assert!(large <= small * 2 + 10, "{measured:?}");
        }
    }

    #[test]
    #[hardwon("#9550: real Java calls had no adapter admission regression case")]
    fn call_control_real_direct_call_is_admitted() {
        let parts = lower_call_control_fixture(
            "class C { static void f(R x) { g(x); } static void g(R x) {} } class R {}",
        );
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .unwrap();
        assert_eq!(
            f.call_control_coverage.admission,
            Ok(()),
            "{:#?}",
            f.call_control_coverage.branches
        );
        assert!(
            f.call_control_coverage
                .branches
                .iter()
                .any(|b| b.kind == CallControlKind::ExplicitCall
                    && b.disposition == CallControlDisposition::Represented)
        );
    }

    /// Call/control admission of every procedure named `f` in `source`.
    fn admission_of_f(
        source: &str,
    ) -> Vec<Result<(), brokk_bifrost_semantic::analyzer::semantic::FootprintRefusal>> {
        lower_call_control_fixture(source)
            .iter()
            .filter(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .map(|p| p.call_control_coverage.admission)
            .collect()
    }

    /// `body` as the body of `R f(boolean c, R r)` beside a resource type `R`
    /// and a helper type `A` with no initialization code.
    fn direct_control_source(body: &str) -> String {
        format!(
            "class R {{ R() {{}} }} \
             class A {{ static R open() {{ return null; }} static void close(R r) {{}} \
             static void take(String s) {{}} static int n() {{ return 0; }} }} \
             class C {{ R f(boolean c, R r) {{ {body} }} }}"
        )
    }

    #[test]
    fn direct_control_shapes_are_admitted() {
        let mut failures = Vec::new();
        for body in [
            "R x = new R(); return x;",
            "A.close(null); return null;",
            "Ext.close(r); return r;",
            "return new R();",
            "if (c) { A.close(r); } return r;",
            "if (r != null) { A.close(r); } return r;",
            "if (null == r) { return r; } else { A.close(r); } return r;",
            "try { A.take(\"s\"); } finally { A.close(r); } return r;",
        ] {
            let admission = admission_of_f(&direct_control_source(body));
            if admission != vec![Ok(())] {
                failures.push(format!("{body}: {admission:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn direct_control_refused_shapes_stay_refused() {
        let mut failures = Vec::new();
        for body in [
            // A conversion that can box, unbox or cast. A method call result
            // is claimed as a deferrable residual conversion (#14261) but its
            // coverage stays refused until the workspace proves the callee's
            // declared return type needs no caller-side checkcast (#14259).
            "R x = open(); return x;",
            "R x = A.open(); return x;",
            "R x = Ext.open(); return x;",
            "return A.open();",
            "String s = A.name(); return r;",
            "int x = A.n(); return null;",
            "Object o = A.open(); return null;",
            "Integer i = A.n(); return null;",
            "Comparable<R> k = A.open(); return null;",
            "var v = open(); return null;",
            "R q[] = open(); return null;",
            "java.util.List<R> l = open(); return null;",
            "java.io.Closeable z = open(); return null;",
            "Object o = new R(); return null;",
            // Deferred execution, anonymous classes, array creation.
            "A.take(() -> 1); return null;",
            "A.take(R::toString); return null;",
            "new R() {}; return null;",
            "R[] a = new R[1]; return null;",
            "new <String>R(); return null;",
            "r.new Inner(); return null;",
            "new R<String>(); return null;",
            // A condition that unboxes or computes.
            "Boolean b = null; if (b) { return r; } return null;",
            "if (r.ok()) { return r; } return null;",
            "if (c && r != null) { return r; } return null;",
            "if (r == r) { return r; } return null;",
            "String s = \"a\" + r; return null;",
            // A receiver that may be a variable.
            "x.close(); return null;",
        ] {
            let admission = admission_of_f(&direct_control_source(body));
            if !matches!(admission.as_slice(), [Err(_)]) {
                failures.push(format!("{body}: {admission:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn call_result_reference_targets_defer_their_conversion() {
        use brokk_bifrost_semantic::analyzer::semantic::FootprintRefusal;

        // A call result stored into a plain reference target is claimed and
        // kept as a query-time residual conversion (#14261). The stored
        // coverage stays refused, but with the deferrable typed reason so the
        // workspace stage can discharge it.
        for body in [
            "R x = A.open(); return x;",
            "return A.open();",
            "R x = null; x = A.open(); return x;",
            "Object o = A.open(); return null;",
            "R x = open(); return x;",
            "R x = Ext.open(); return x;",
        ] {
            let admission = admission_of_f(&direct_control_source(body));
            assert_eq!(
                admission,
                vec![Err(FootprintRefusal::DeferredCallResultConversion)],
                "{body}"
            );
        }
        // Targets the deferral does not claim: primitives, `var`, arrays and
        // generics keep the anonymous unaccounted-node refusal.
        for body in [
            "int x = A.n(); return null;",
            "var v = A.open(); return null;",
            "R q[] = A.open(); return null;",
            "java.util.List<R> l = A.open(); return null;",
            "R q = null; q[0] = A.open(); return null;",
        ] {
            let admission = admission_of_f(&direct_control_source(body));
            assert_eq!(
                admission,
                vec![Err(FootprintRefusal::UnaccountedSourceNode)],
                "{body}"
            );
        }
    }

    #[hardwon("#17208: processor annotations must not be swallowed as declaration syntax")]
    #[test]
    fn audited_method_annotations_are_admitted_and_other_annotations_refused() {
        for annotation in [
            "@Override",
            "@Deprecated",
            "@SuppressWarnings(\"unused\")",
            "@SafeVarargs",
            "@FunctionalInterface",
            "@java.lang.Override",
            "@java.lang.Deprecated(since = \"9\", forRemoval = true)",
            "@SuppressWarnings({\"unused\", SOME_CONSTANT})",
        ] {
            let source = format!("class C {{ {annotation} int f(int x) {{ return x; }} }}");
            assert_eq!(admission_of_f(&source), vec![Ok(())], "{source}");
        }
        for source in [
            "class C { @SneakyThrows int f(int x) { return x; } }",
            "class C { @lombok.NonNull int f(int x) { return x; } }",
            "import lombok.Override; class C { @Override int f(int x) { return x; } }",
            "import static p.Annotations.Override; class C { @Override int f(int x) { return x; } }",
            "@interface Override {} class C { @Override int f(int x) { return x; } }",
            "class C { @SuppressWarnings(\"a\" + \"b\") int f(int x) { return x; } }",
            "class C { @SuppressWarnings(\"a\".CONSTANT) int f(int x) { return x; } }",
            "class C { @SuppressWarnings(value = @Other) int f(int x) { return x; } }",
            "class C { int f(@Deprecated int x) { return x; } }",
            "class C { int f(int x) { @Deprecated int y = 1; return x; } }",
            "class C { @Override synchronized int f(int x) { return x; } }",
            "class C { @java.lang.Override int f(int x) { return x; } \
             static class java { static class lang { @interface Override {} } } }",
            "import p.java; class C { @java.lang.Override int f(int x) { return x; } }",
        ] {
            assert!(
                matches!(admission_of_f(source).as_slice(), [Err(_)]),
                "{source}"
            );
        }
        assert_eq!(
            admission_of_f(
                "@interface Override {} class C { @java.lang.Override int f(int x) { return x; } }"
            ),
            vec![Ok(())]
        );
    }

    #[hardwon("#17208: annotation eligibility repeatedly traversed the same subtree")]
    #[test]
    fn annotation_coverage_proof_work_is_linear() {
        let mut counts = Vec::new();
        for size in [40, 80] {
            let values = vec!["\"unused\""; size].join(", ");
            let source = format!("class C {{ @SuppressWarnings({{{values}}}) void f() {{}} }}");
            control::ANNOTATION_PROOF_WORK.with(|count| count.set(0));
            assert_eq!(admission_of_f(&source), vec![Ok(())], "size={size}");
            counts.push(control::ANNOTATION_PROOF_WORK.with(|count| count.get()));
        }
        assert!(
            counts[0] >= 40 && counts[1] <= counts[0] * 2 + 20,
            "{counts:?}"
        );
    }

    #[hardwon("#17208: incompatible catch types were admitted without a compatibility proof")]
    #[test]
    fn catch_type_compatibility_stays_refused() {
        for source in [
            "class C { void f() { try {} catch (Exception e) {} } }",
            "class C { void f() { try {} catch (Throwable e) {} } }",
            "class C { void f() { try {} catch (A | B e) {} } }",
            "class C { void f() { try {} catch (A a) {} catch (B b) {} } }",
            "class C { void f() { try { throw new IllegalStateException(); } catch (IllegalArgumentException e) {} } }",
        ] {
            assert!(
                matches!(admission_of_f(source).as_slice(), [Err(_)]),
                "{source}"
            );
        }
    }

    #[hardwon("#17208: nullable throw operands were admitted without the throw-null exception")]
    #[test]
    fn throw_claim_requires_its_operand_to_be_accounted_for() {
        assert_eq!(
            admission_of_f("class C { void f() { throw new IllegalStateException(); } }"),
            vec![Ok(())]
        );
        for source in [
            "class C { void f() { throw null; } }",
            "class C { void f(Exception e) { throw e; } }",
            "class C { void f(C c) { throw c.exception; } }",
            "class C { void f() { throw make(); } }",
            "class C { void f(Exception e) { throw (Exception) e; } }",
            "class C { void f(boolean b, Exception e) { throw b ? e : null; } }",
            "class C { void f() { throw new IllegalStateException() {}; } }",
        ] {
            assert!(
                matches!(admission_of_f(source).as_slice(), [Err(_)]),
                "{source}"
            );
        }
    }

    #[hardwon("#17208: implicit-this field loads prevented call/control coverage")]
    #[test]
    fn implicit_field_claim_requires_own_non_generic_field() {
        assert_eq!(
            admission_of_f("class C { String field; String f() { return field; } }"),
            vec![Ok(())]
        );
        for source in [
            "class C<T> { T field; Object f() { return field; } }",
            "class B { String field; } class C extends B { String f() { return field; } }",
            "class C { String field; String f(C other) { return other.field; } }",
        ] {
            assert!(
                matches!(admission_of_f(source).as_slice(), [Err(_)]),
                "{source}"
            );
        }
    }

    #[hardwon("#17208: represented this-field stores prevented call/control coverage")]
    #[test]
    fn field_store_claim_requires_own_non_generic_field() {
        for assignment in ["field = true;", "this.field = true;"] {
            let source = format!("class C {{ boolean field; void f() {{ {assignment} }} }}");
            assert_eq!(admission_of_f(&source), vec![Ok(())], "{assignment}");
        }
        for assignment in ["field += 1;", "this.field += 1;"] {
            let source = format!("class C {{ int field; void f() {{ {assignment} }} }}");
            assert_eq!(admission_of_f(&source), vec![Ok(())], "{assignment}");
        }
        for source in [
            "class C<T> { T field; void f(T x) { field = x; } }",
            "class C { boolean field; void f(C other) { other.field = true; } }",
            "class C { String field; void f() { field += \"x\"; } }",
        ] {
            assert!(
                matches!(admission_of_f(source).as_slice(), [Err(_)]),
                "{source}"
            );
        }
    }

    #[hardwon("#17208: primitive boolean negation prevented call/control coverage")]
    #[test]
    fn boolean_negation_requires_a_primitive_operand() {
        for source in [
            "class C { boolean f(boolean b) { return !b; } }",
            "class C { boolean f(boolean b) { if (!b) { return true; } return false; } }",
            "class C { boolean f(boolean b) { return !!b; } }",
            "class C { boolean flag; boolean f() { return !flag; } }",
            "class C { boolean approved() { return true; } boolean f() { return !approved(); } }",
            "class C { boolean f(int x) { return !(x < 3); } }",
            "class C { boolean f(Object x) { return !(x == null); } }",
            "class C { boolean f(Object x) { return !(x instanceof String); } }",
            "interface I {} class C implements I { boolean approved(String s) { return true; } boolean f(String s) { return !approved(s); } }",
        ] {
            assert_eq!(admission_of_f(source), vec![Ok(())], "{source}");
        }
        for source in [
            "class C { boolean f(Boolean b) { return !b; } }",
            "class C { boolean f(String s) { return !s.startsWith(\"x\"); } }",
            "class C { Boolean approved() { return null; } boolean f() { return !approved(); } }",
            "import static X.approved; class C { boolean approved(int x) { return true; } boolean f() { return !approved(); } }",
            "class C { boolean f(Integer x) { return !(x < 3); } }",
            "class C { boolean approved(Integer x) { return true; } boolean f() { return !approved(1); } }",
            "class C { boolean approved(int x) { return true; } boolean f(Integer x) { return !approved(x); } }",
            "class C { boolean f(int x) { return x < 3; } }",
            "class C { boolean f(Object x) { return x instanceof String; } }",
        ] {
            assert!(
                matches!(admission_of_f(source).as_slice(), [Err(_)]),
                "{source}"
            );
        }
    }

    #[hardwon("#17208: admitted Java operators invented exceptional exits")]
    #[test]
    fn admitted_boolean_operators_do_not_add_exceptional_edges() {
        let lower = |source: &str| {
            lower_call_control_fixture(source)
                .into_iter()
                .find(|parts| parts.locator.declaration().last_segment_name() == Some("f"))
                .expect("f procedure")
        };
        let operator_points = |parts: &ProcedureSemanticsParts, source: &str, expression: &str| {
            parts
                .points
                .iter()
                .filter(|point| {
                    brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
                        &parts.source_mappings[point.source.index()],
                        source,
                    ) == expression
                })
                .map(|point| point.id)
                .collect::<Vec<_>>()
        };
        for (source, expressions) in [
            (
                "class C { boolean f(boolean b) { return !b; } }",
                &["!b"][..],
            ),
            (
                "class C { void f(Object x) { if (x == null) {} } }",
                &["x == null"][..],
            ),
            (
                "class C { boolean f(int x) { return !(x < 3); } }",
                &["!(x < 3)", "x < 3"][..],
            ),
            (
                "class C { boolean f(Object x) { return !(x instanceof String); } }",
                &["!(x instanceof String)", "x instanceof String"][..],
            ),
            (
                "class C { String f(int n, boolean b) { return \"value=\" + n + b; } }",
                &["\"value=\" + n + b", "\"value=\" + n"][..],
            ),
            (
                "class C { String f(int n) { return 1 + n + \"x\"; } }",
                &["1 + n + \"x\"", "1 + n"][..],
            ),
            (
                "class C { int field; String f(int n) { return \"value=\" + n + field; } }",
                &["\"value=\" + n + field", "\"value=\" + n"][..],
            ),
        ] {
            let parts = lower(source);
            assert_eq!(parts.call_control_coverage.admission, Ok(()), "{source}");
            for expression in expressions {
                let points = operator_points(&parts, source, expression);
                assert!(!points.is_empty(), "missing {expression}: {source}");
                assert!(
                    !parts.control_edges.iter().any(|edge| {
                        points.contains(&edge.source_point)
                            && edge.kind == ControlEdgeKind::Exceptional
                    }),
                    "operator {expression} has an exceptional edge: {source}"
                );
            }
        }

        // R2 field reads and R5 stores on this never dereference a nullable
        // receiver. Primitive compound operations need no unboxing call.
        for source in [
            "class C { int field; int f() { return field; } }",
            "class C { Object field; Object f() { return field; } }",
            "class C { Object field; void f(Object x) { field = x; } }",
            "class C { int field; void f() { field = 1; } }",
            "class C { int field; void f() { this.field = 1; } }",
            "class C { int field; void f() { field += 1; } }",
            "class C { int field; void f() { this.field += 1; } }",
            "class C { int field; void f() { field -= 1; } }",
            "class C { int field; void f() { field *= 2; } }",
            "class C { int field; void f() { field <<= 1; } }",
            "class C { int field; void f() { field >>= 1; } }",
            "class C { int field; void f() { field >>>= 1; } }",
            "class C { int field; void f() { field &= 1; } }",
            "class C { int field; void f() { field |= 1; } }",
            "class C { int field; void f() { field ^= 1; } }",
            "class C { boolean field; void f(boolean x) { field &= x; } }",
            "class C { boolean field; void f(boolean x) { field |= x; } }",
            "class C { boolean field; void f(boolean x) { field ^= x; } }",
            "class C { int field; void f() { field /= 2; } }",
            "class C { int field; void f() { field %= 2; } }",
            "class C { float field; void f(float x) { field /= x; } }",
        ] {
            let parts = lower(source);
            assert_eq!(parts.call_control_coverage.admission, Ok(()), "{source}");
            assert!(
                !parts
                    .control_edges
                    .iter()
                    .any(|edge| edge.kind == ControlEdgeKind::Exceptional),
                "unexpected exceptional edge: {source}"
            );
        }

        // Unknown integral divisors can throw even on an admitted field store.
        for (source, expression) in [
            (
                "class C { int field; void f(int n) { field /= n; } }",
                "field /= n",
            ),
            (
                "class C { int field; void f(int n) { field %= n; } }",
                "field %= n",
            ),
        ] {
            let parts = lower(source);
            assert_eq!(parts.call_control_coverage.admission, Ok(()), "{source}");
            let points = operator_points(&parts, source, expression);
            assert!(!points.is_empty(), "missing {expression}: {source}");
            assert!(
                parts
                    .control_edges
                    .iter()
                    .any(|edge| points.contains(&edge.source_point)
                        && edge.kind == ControlEdgeKind::Exceptional),
                "exception lost: {source}"
            );
        }

        let source = "class C { boolean m() { return true; } boolean f() { return !m(); } }";
        let parts = lower(source);
        assert_eq!(parts.call_control_coverage.admission, Ok(()));
        let points = operator_points(&parts, source, "!m()");
        assert!(!points.is_empty());
        assert!(
            !parts
                .control_edges
                .iter()
                .any(|edge| points.contains(&edge.source_point)
                    && edge.kind == ControlEdgeKind::Exceptional)
        );
        let call = parts
            .call_sites
            .iter()
            .find(|call| {
                brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
                    &parts.source_mappings[call.source.index()],
                    source,
                ) == "m()"
            })
            .expect("m call");
        assert!(
            parts
                .control_edges
                .iter()
                .any(|edge| edge.source_point == call.point
                    && edge.kind == ControlEdgeKind::Exceptional),
            "call exception was lost"
        );

        // A concat with a call operand is not proved by R8. Its operand
        // remains separately lowered and keeps its own exceptional edge.
        let source = "class C { int m() { return 1; } String f() { return \"value=\" + m(); } }";
        let parts = lower(source);
        assert!(parts.call_control_coverage.admission.is_err());
        let call = parts
            .call_sites
            .iter()
            .find(|call| {
                brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
                    &parts.source_mappings[call.source.index()],
                    source,
                ) == "m()"
            })
            .expect("concat operand call");
        assert!(
            parts
                .control_edges
                .iter()
                .any(|edge| edge.source_point == call.point
                    && edge.kind == ControlEdgeKind::Exceptional),
            "concat operand exception was lost"
        );

        for (source, expression) in [
            ("class C { int f(int a, int b) { return a + b; } }", "a + b"),
            ("class C { int f(int a, int b) { return a / b; } }", "a / b"),
            ("class C { boolean f(Boolean b) { return !b; } }", "!b"),
        ] {
            let parts = lower(source);
            assert!(parts.call_control_coverage.admission.is_err(), "{source}");
            let points = operator_points(&parts, source, expression);
            assert!(!points.is_empty(), "missing {expression}: {source}");
            assert!(
                parts
                    .control_edges
                    .iter()
                    .any(|edge| points.contains(&edge.source_point)
                        && edge.kind == ControlEdgeKind::Exceptional),
                "exception lost: {source}"
            );
        }
    }

    #[hardwon("#17208: call-free string concatenation prevented call/control coverage")]
    #[test]
    fn literal_string_concatenation_refuses_object_operands() {
        let source = "class C { String f(int n, boolean b) { return \"value=\" + n + b; } }";
        assert_eq!(admission_of_f(source), vec![Ok(())]);
        let source = "class C { String f(Object o) { return \"value=\" + o; } }";
        assert!(matches!(admission_of_f(source).as_slice(), [Err(_)]));
        let source = "class String {} class A { static void take(java.lang.String s) {} } class C { void f(String s) { A.take(\"value=\" + s); } }";
        assert!(matches!(admission_of_f(source).as_slice(), [Err(_)]));
    }

    #[hardwon("#17208: nested boolean coverage proofs repeated the same suffix")]
    #[test]
    fn boolean_coverage_proof_work_is_linear() {
        let mut counts = Vec::new();
        for depth in [80, 160] {
            let source = format!(
                "class C {{ boolean f(boolean b) {{ return {}b; }} }}",
                "!".repeat(depth)
            );
            control::BOOLEAN_PROOF_NODES.with(|count| count.set(0));
            assert_eq!(admission_of_f(&source), vec![Ok(())]);
            counts.push(control::BOOLEAN_PROOF_NODES.with(|count| count.get()));
        }
        assert!(
            counts[0] >= 80 && counts[1] <= counts[0] * 2 + 2,
            "{counts:?}"
        );
    }

    #[hardwon(
        "#14259: a generic call result needing a caller checkcast was admitted without its ClassCastException edge"
    )]
    #[test]
    fn generic_call_result_with_caller_checkcast_is_not_admitted() {
        // `SB` is a non-generic subclass of `Box<String>`, so the caller's
        // signature and locals are plain types the coverage admits. `b.get()`
        // returns the erased `T`; javac checkcasts it to String in the caller,
        // which a polluted box makes throw after the callee returned, and
        // lowering has no edge for that cast. Only the call result reaching
        // the String declarator may be refused.
        let prelude = "class Box<T> { T get() { return null; } } class SB extends Box<String> {} ";
        let admission = |body: &str| {
            admission_of_f(&format!(
                "{prelude}class C {{ String f() {{ SB b = null; {body} }} }}"
            ))
        };
        // Control: the same shape without the call result is admitted, so the
        // refusal below comes from the call result alone.
        assert_eq!(
            admission("String s = null; b.get(); return s;"),
            vec![Ok(())]
        );
        let refused = admission("String s = b.get(); return s;");
        assert!(matches!(refused.as_slice(), [Err(_)]), "{refused:?}");
        // Control: `new R(..)` into its own type needs no cast and stays
        // admitted. (An in-file supertype with its own initialization rules
        // is refused by the class-initialization bound, not by this change.)
        assert_eq!(
            admission_of_f(&direct_control_source("R x = new R(); return x;")),
            vec![Ok(())]
        );
    }

    #[test]
    fn direct_control_wrapper_returns_stay_refused() {
        for (ret, body) in [
            ("Integer", "return A.n();"),
            ("Object", "return new R();"),
            ("int", "return A.n();"),
        ] {
            let source = format!(
                "class R {{}} class A {{ static int n() {{ return 0; }} }} \
                 class C {{ {ret} f() {{ {body} }} }}"
            );
            assert!(
                matches!(admission_of_f(&source).as_slice(), [Err(_)]),
                "{ret} {body}"
            );
        }
    }

    #[test]
    fn type_name_receiver_claim_respects_variables_and_initialization() {
        let mut failures = Vec::new();
        for (source, admitted) in [
            // Control: a helper type without initialization code.
            (
                "class A { static void close() {} } class C { void f() { A.close(); } }",
                true,
            ),
            // The type already executing is initialized.
            (
                "class C { static void own() {} void f() { C.own(); } }",
                true,
            ),
            // A static initializer, static field initializer, enum constants
            // or a superclass can run code at the call.
            (
                "class A { static { init(); } static void close() {} } class C { void f() { A.close(); } }",
                false,
            ),
            (
                "class A { static int n = g(); static void close() {} } class C { void f() { A.close(); } }",
                false,
            ),
            (
                "enum A { X; static void close() {} } class C { void f() { A.close(); } }",
                false,
            ),
            (
                "class B { static { init(); } } class A extends B { static void close() {} } class C { void f() { A.close(); } }",
                false,
            ),
            (
                "class A { static { init(); } } class C { void f() { new A(); } }",
                false,
            ),
            (
                "class B { static class Inner { static { init(); } } } class C extends B { void f() { new Inner(); } }",
                false,
            ),
            (
                "interface I { int X = init(); default void m() {} } class A implements I { static void close() {} } class C { void f() { A.close(); } }",
                false,
            ),
            // A name that may be a field of a supertype, a static import, a
            // local or a parameter.
            (
                "class A { static void close() {} } class B {} class C extends B { void f() { A.close(); } }",
                false,
            ),
            (
                "import static p.Q.A; class C { void f() { A.close(); } }",
                false,
            ),
            (
                "import static p.Q.*; class C { void f() { A.close(); } }",
                false,
            ),
            ("class C { void f() { A a = null; a.close(); } }", true),
            ("class C { void f(A A) { A.close(); } }", true),
            ("class C { int A; void f() { A.close(); } }", false),
        ] {
            // `a.close()` on a local, and a parameter or field named like a
            // type, are lexical or field reads, not type-name receivers; the
            // admission there is decided by other claims.
            if admission_of_f(source).iter().all(Result::is_ok) != admitted {
                failures.push(format!("{source}: expected admitted={admitted}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon("#9550: a parameter annotation call was hidden by signature ownership refusal")]
    fn call_in_parameter_annotation_refuses_scoped_coverage() {
        let source = "@interface A { int value(); } class C { static void f(@A(value = g()) R x) {} static int g() { return 1; } } class R {}";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let parts = lower_call_control_fixture(source);
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .unwrap();
        let parameter =
            brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(
                tree.root_node(),
                "formal_parameter",
            )
            .unwrap();
        let call =
            brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(
                parameter,
                "method_invocation",
            )
            .unwrap();
        assert!(
            call.start_byte() >= parameter.start_byte() && call.end_byte() <= parameter.end_byte()
        );
        assert!(f.call_control_coverage.admission.is_err());
    }

    #[test]
    #[hardwon("#7369: Java pattern captures and compound writes must retain their row provenance")]
    fn java_pattern_capture_and_static_write_rows_survive_epoch_miss_and_reopen() {
        // Java does not register a production parse-time IR writer. Publish
        // real lowering output explicitly to exercise the existing SQL codec
        // without activating a new product producer as a side effect of a fix.
        let source: Arc<str> = r#"class C {
            interface Supplier { Object get(); }
            static int count;
            static Supplier make(Object obj, int n) {
                count >>= n;
                if (obj instanceof C other) return () -> other;
                return () -> null;
            }
        }"#
        .into();
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("C.java", source.as_ref())
            .build();
        let file = fixture.file("C.java");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source.as_ref(), None).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::clone(&source)),
            tree,
            compute_line_starts(&source),
            LanguageDialect::for_path(Language::Java, file.rel_path()),
            PreparedSourceOrigin::Disk,
        );
        let lowerer = JavaSemanticLowerer;
        let cancellation = CancellationToken::default();
        let parts = match lowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &cancellation,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap()
        {
            SemanticOutcome::Complete { value, .. } => value,
            other => panic!("fixture lowering must complete: {other:?}"),
        };
        let identity = lowerer.identity();
        let content = ContentIdentity::hash_bytes(source.as_bytes());
        let key = brokk_bifrost_semantic::analyzer::semantic::service::semantic_artifact_key_from_content(
            &file, prepared.dialect(), content, None, identity.clone(),
        ).unwrap();
        let cold =
            SemanticArtifact::try_new(key.clone(), lowerer.capabilities(), parts.clone()).unwrap();
        assert!(
            cold.procedures()
                .iter()
                .any(|procedure| !procedure.captures().is_empty()),
            "real pattern capture must run"
        );
        assert!(
            cold.procedures()
                .iter()
                .flat_map(|procedure| procedure.points())
                .flat_map(|point| &point.events)
                .any(|event| matches!(
                    event.effect,
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Static,
                        ..
                    }
                )),
            "real compound static write must run"
        );
        let database = fixture.root().join("semantic-rows.sqlite");
        let epoch = semantic_ir_producer_epoch(
            brokk_bifrost_core::analyzer::model::Language::Java,
            &identity,
        );
        let rows = PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Complete { parts },
            None,
            &epoch,
            content,
            source.len(),
            Some(0),
        );
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let store = AnalyzerStore::open_persistent(&database).unwrap();
        store
            .ensure_semantic_ir_producer_epoch("java", &epoch)
            .unwrap();
        let blob_id = store.conn.execute(move |conn| {
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 1)",
                [oid.to_string()],
            )
            .unwrap();
            let blob_id = conn.last_insert_rowid();
            let tx = conn.transaction().unwrap();
            assert!(insert_semantic_ir_tx(&tx, blob_id, "java", &rows, &cancellation).unwrap());
            tx.commit().unwrap();
            blob_id
        });
        assert!(
            store
                .semantic_ir_publication(&brokk_bifrost_core::gitblob::BlobKey::unvaried(
                    oid, "java"
                ))
                .unwrap()
                .is_some()
        );
        drop(store);
        let old = SemanticAdapterIdentity {
            adapter: AdapterSemanticsVersion::hash_bytes("java", b"java-value-semantics-v30")
                .unwrap(),
            ..identity
        };
        let connection = rusqlite::Connection::open(&database).unwrap();
        assert_eq!(
            connection
                .execute(
                    "UPDATE semantic_ir_publications SET producer_epoch = ?1 WHERE blob_id = ?2",
                    rusqlite::params![
                        semantic_ir_producer_epoch(
                            brokk_bifrost_core::analyzer::model::Language::Java,
                            &old
                        ),
                        blob_id
                    ]
                )
                .unwrap(),
            1
        );
        drop(connection);
        let store = AnalyzerStore::open_persistent(&database).unwrap();
        assert!(
            store
                .semantic_ir_publication(&brokk_bifrost_core::gitblob::BlobKey::unvaried(
                    oid, "java"
                ))
                .unwrap()
                .is_none(),
            "old adapter publication must miss under current producer"
        );
        drop(store);
        // Simulate republishing identical source under the current producer,
        // then decode from a fresh store instance as a consumer would.
        let connection = rusqlite::Connection::open(&database).unwrap();
        assert_eq!(
            connection
                .execute(
                    "UPDATE semantic_ir_publications SET producer_epoch = ?1 WHERE blob_id = ?2",
                    rusqlite::params![epoch, blob_id]
                )
                .unwrap(),
            1
        );
        drop(connection);
        let store = AnalyzerStore::open_persistent(&database).unwrap();
        let publication = store
            .semantic_ir_publication(&brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"))
            .unwrap()
            .expect("current publication");
        let scope =
            SemanticIrMountScope::new(key.mount(), key.path().clone(), key.language(), content);
        let replay = SemanticArtifact::try_new(
            key,
            lowerer.capabilities(),
            store.read_semantic_ir(publication.blob_id, &scope).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cold.materialization_id(),
            replay.materialization_id(),
            "all capture, value, write, guard and evidence rows must survive the codec and remount"
        );
        assert_eq!(cold.work(), replay.work());
    }
}

#[cfg(test)]
mod structural_dependency_tests {
    use super::*;

    #[test]
    fn java_lowerer_uses_java_structural_format() {
        let expected = structural_format_identity(Language::Java)
            .dependency_fingerprint(b"bifrost.java-semantic.structural-facts-dependency.v1");
        assert_eq!(JavaSemanticLowerer.identity().dependencies, expected);
    }
}
