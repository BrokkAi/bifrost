use std::cell::RefCell;

use brokk_bifrost_analysis::analyzer::common::is_comment_kind;
use brokk_bifrost_jvm::kotlin::declarations::{
    KotlinClassLikeKind, kotlin_class_like_kind, kotlin_identifier_text,
};
use brokk_bifrost_semantic::analyzer::semantic::inventory::{
    ProcedureTreeWalkOutcome, ProcedureWalkScopes, ProcedureWalkStep,
    walk_procedure_tree_in_context,
};
use brokk_bifrost_semantic::analyzer::semantic::lowering::ContextualWork;

use crate::analyzer::kotlin::semantic::syntax::*;
use crate::analyzer::kotlin::semantic::*;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::kotlin::semantic) enum CaptureGapReason {
    RelayedLocal,
    RelayedFormal,
    ImplicitIt,
    ClassScope,
    DestructuredBinder,
    OutsideBody,
    UnmodeledNestedWrite,
}

impl CaptureGapReason {
    pub(in crate::analyzer::kotlin::semantic) fn detail(self) -> &'static str {
        match self {
            Self::RelayedLocal => {
                "a nested Kotlin closure reads a local outside its direct lexical parent"
            }
            Self::RelayedFormal => "Kotlin relayed formal capture is unsupported",
            Self::ImplicitIt => "Kotlin implicit it binding is not resolved",
            Self::ClassScope => {
                "a Kotlin closure in a class initializer reads a constructor parameter or class member"
            }
            Self::DestructuredBinder => "Kotlin destructured formal capture is unsupported",
            Self::OutsideBody => "Kotlin formal capture occurs outside the callable body",
            Self::UnmodeledNestedWrite => {
                "a nested Kotlin declaration may write an enclosing mutable local"
            }
        }
    }
}

#[derive(Clone)]
pub(in crate::analyzer::kotlin::semantic) struct ProcedureSpec<'tree> {
    pub(in crate::analyzer::kotlin::semantic) id: ProcedureId,
    pub(in crate::analyzer::kotlin::semantic) callable: Node<'tree>,
    pub(in crate::analyzer::kotlin::semantic) body: ProcedureBody<'tree>,
    pub(in crate::analyzer::kotlin::semantic) locator: SemanticLocator,
    pub(in crate::analyzer::kotlin::semantic) lexical_parent: Option<ProcedureId>,
    pub(in crate::analyzer::kotlin::semantic) kind: ProcedureKind,
    pub(in crate::analyzer::kotlin::semantic) properties: ProcedureProperties,
    pub(in crate::analyzer::kotlin::semantic) implicit_it: bool,
    pub(in crate::analyzer::kotlin::semantic) is_suspend: bool,
    pub(in crate::analyzer::kotlin::semantic) delegated: bool,
    pub(in crate::analyzer::kotlin::semantic) captures_receiver: bool,
    pub(in crate::analyzer::kotlin::semantic) captures: Box<[LexicalCaptureSpec<'tree>]>,
    pub(in crate::analyzer::kotlin::semantic) shared_bindings: Box<[(&'tree str, usize)]>,
    pub(in crate::analyzer::kotlin::semantic) ancestor_capture_gaps: Box<[CaptureGapReason]>,
    /// A name this procedure reads may be a capture or a local whose block
    /// scope the syntax does not decide.
    pub(in crate::analyzer::kotlin::semantic) capture_scope_gap: bool,
    pub(in crate::analyzer::kotlin::semantic) writes_unmodeled_mutable_local: bool,
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::kotlin::semantic) struct LexicalCaptureSpec<'tree> {
    pub(in crate::analyzer::kotlin::semantic) name: &'tree str,
    pub(in crate::analyzer::kotlin::semantic) declaration_start: usize,
    pub(in crate::analyzer::kotlin::semantic) reference: Node<'tree>,
    pub(in crate::analyzer::kotlin::semantic) mutable: bool,
    pub(in crate::analyzer::kotlin::semantic) delegated: bool,
    pub(in crate::analyzer::kotlin::semantic) formal: bool,
}

/// What a procedure executes, already classified by the inventory so control
/// lowering never has to re-ask how a Kotlin body is spelled.
#[derive(Clone, Copy)]
pub(in crate::analyzer::kotlin::semantic) enum ProcedureBody<'tree> {
    /// A `statements` list: a `{ … }` function body, `init { … }`, a lambda, a
    /// `try`'s body, or a secondary constructor's block.
    Statements(Node<'tree>),
    /// One expression whose value is the procedure's result: `= expr`, a
    /// property initializer, a property delegate, or a lambda with a tail
    /// expression.
    Expression(Node<'tree>),
    /// Executable syntax that is neither, such as an `enum_entry`'s argument
    /// list, lowered as an ordinary statement.
    Statement(Node<'tree>),
    /// `{}` — nothing to lower between entry and normal exit.
    Empty(Node<'tree>),
}

impl<'tree> ProcedureBody<'tree> {
    /// The node body-local scans (local bindings, free `this`) start from.
    pub(in crate::analyzer::kotlin::semantic) const fn scan_root(self) -> Node<'tree> {
        match self {
            Self::Statements(node)
            | Self::Expression(node)
            | Self::Statement(node)
            | Self::Empty(node) => node,
        }
    }
}

impl ReceiverCaptureSpec for ProcedureSpec<'_> {
    fn lexical_parent(&self) -> Option<ProcedureId> {
        self.lexical_parent
    }

    fn relays_receiver_capture(&self) -> bool {
        brokk_bifrost_analysis::analyzer::semantic::procedure_relays_receiver_capture(self.kind)
    }

    fn captures_receiver(&self) -> bool {
        self.captures_receiver
    }

    fn captures_receiver_mut(&mut self) -> &mut bool {
        &mut self.captures_receiver
    }
}

#[derive(Clone)]
pub(in crate::analyzer::kotlin::semantic) struct NestedProcedureTarget {
    pub(in crate::analyzer::kotlin::semantic) id: ProcedureId,
    pub(in crate::analyzer::kotlin::semantic) receiver_capture_destination:
        Option<MemoryLocationId>,
    pub(in crate::analyzer::kotlin::semantic) captures: Box<[LexicalCaptureSource]>,
    pub(in crate::analyzer::kotlin::semantic) writes_unmodeled_mutable_local: bool,
}

#[derive(Clone)]
pub(in crate::analyzer::kotlin::semantic) struct LexicalCaptureSource {
    pub(in crate::analyzer::kotlin::semantic) name: Box<str>,
    pub(in crate::analyzer::kotlin::semantic) declaration_start: usize,
    pub(in crate::analyzer::kotlin::semantic) mutable: bool,
    pub(in crate::analyzer::kotlin::semantic) formal: bool,
}

pub(in crate::analyzer::kotlin::semantic) type ProcedureEnumeration<'tree> =
    ProcedureInventoryOutcome<Vec<ProcedureSpec<'tree>>>;

use brokk_bifrost_analysis::analyzer::semantic::inventory::ProcedureInventoryPrepassStop as KotlinInventoryPrepassStop;

fn charge_kotlin_inventory_prepass(
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<(), KotlinInventoryPrepassStop> {
    brokk_bifrost_analysis::analyzer::semantic::inventory::charge_prepass(inventory, cancellation)
}

fn inventory_children<'tree>(
    node: Node<'tree>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<Vec<Node<'tree>>, KotlinInventoryPrepassStop> {
    let mut children = Vec::new();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        children.push(child);
    }
    Ok(children)
}

fn inventory_child_of_kind<'tree>(
    node: Node<'tree>,
    kind: &str,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<Option<Node<'tree>>, KotlinInventoryPrepassStop> {
    Ok(inventory_children(node, inventory, cancellation)?
        .into_iter()
        .find(|child| child.is_named() && !is_comment_kind(child.kind()) && child.kind() == kind))
}

#[derive(Clone, Copy)]
enum WriteSiteKind {
    Plain,
    Unmodeled,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct LexicalScopeId(u32);

impl LexicalScopeId {
    const ROOT: Self = Self(0);

    fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexicalScopeKind {
    File,
    Callable {
        callable_id: usize,
        procedure: Option<ProcedureId>,
        implicit_it: bool,
    },
    ConstructorHeader,
    TypeBody,
    TypeInitializer,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScopedBinderKind {
    Local {
        owner_proc: Option<ProcedureId>,
        mutable: bool,
        delegated: bool,
    },
    Formal {
        owner_proc: Option<ProcedureId>,
        owner_callable_id: usize,
        unsupported: bool,
    },
    ClassScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScopedBinder<'tree> {
    name: &'tree str,
    declaration_start: usize,
    visible_from: usize,
    kind: ScopedBinderKind,
}

struct LexicalScope<'tree> {
    parent: Option<LexicalScopeId>,
    kind: LexicalScopeKind,
    binders: HashMap<&'tree str, Vec<ScopedBinder<'tree>>>,
    undecided: HashSet<&'tree str>,
}

#[derive(Clone, Copy)]
enum ForScopeDisposition {
    Body(LexicalScopeId, usize),
    EmptyBody,
}

struct LexicalScopeTable<'tree> {
    scopes: Vec<LexicalScope<'tree>>,
    class_ctor_scopes: HashMap<usize, (LexicalScopeId, LexicalScopeId, LexicalScopeId)>,
    for_scopes: HashMap<usize, ForScopeDisposition>,
    property_facts: HashMap<usize, (bool, bool, bool)>,
}

impl<'tree> LexicalScopeTable<'tree> {
    fn new() -> Self {
        Self {
            scopes: vec![LexicalScope {
                parent: None,
                kind: LexicalScopeKind::File,
                binders: HashMap::default(),
                undecided: HashSet::default(),
            }],
            class_ctor_scopes: HashMap::default(),
            for_scopes: HashMap::default(),
            property_facts: HashMap::default(),
        }
    }

    fn add_scope(&mut self, parent: LexicalScopeId, kind: LexicalScopeKind) -> LexicalScopeId {
        let id = LexicalScopeId(u32::try_from(self.scopes.len()).expect("scope count fits in u32"));
        self.scopes.push(LexicalScope {
            parent: Some(parent),
            kind,
            binders: HashMap::default(),
            undecided: HashSet::default(),
        });
        id
    }

    fn add_binder(
        &mut self,
        scope: LexicalScopeId,
        binder: ScopedBinder<'tree>,
        #[cfg(test)] stats: &mut LexicalScopeStats,
    ) {
        #[cfg(test)]
        {
            stats.binders_stored += 1;
        }
        self.scopes[scope.index()]
            .binders
            .entry(binder.name)
            .or_default()
            .push(binder);
    }

    fn add_undecided(&mut self, scope: LexicalScopeId, name: &'tree str) {
        self.scopes[scope.index()].undecided.insert(name);
    }
}

#[cfg(test)]
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::analyzer::kotlin::semantic) struct LexicalScopeStats {
    pub(in crate::analyzer::kotlin::semantic) binders_stored: usize,
    pub(in crate::analyzer::kotlin::semantic) scope_steps: usize,
    pub(in crate::analyzer::kotlin::semantic) binder_comparisons: usize,
    pub(in crate::analyzer::kotlin::semantic) procedure_steps: usize,
    pub(in crate::analyzer::kotlin::semantic) write_sites: usize,
}

#[cfg(test)]
impl LexicalScopeStats {
    const fn new() -> Self {
        Self {
            binders_stored: 0,
            scope_steps: 0,
            binder_comparisons: 0,
            procedure_steps: 0,
            write_sites: 0,
        }
    }
}

#[cfg(not(test))]
#[derive(Clone, Copy)]
struct LexicalScopeStats;

#[cfg(not(test))]
impl LexicalScopeStats {
    const fn new() -> Self {
        Self
    }
}

#[derive(Clone, Copy)]
struct LexicalWalkContext {
    scope: LexicalScopeId,
    body_procedure: Option<ProcedureId>,
    body_has_lexical_parent: bool,
    class_init_scope: Option<LexicalScopeId>,
    pending_write: Option<WriteSiteKind>,
}

impl LexicalWalkContext {
    const ROOT: Self = Self {
        scope: LexicalScopeId::ROOT,
        body_procedure: None,
        body_has_lexical_parent: false,
        class_init_scope: None,
        pending_write: None,
    };

    fn with_scope(self, scope: LexicalScopeId) -> Self {
        Self {
            scope,
            class_init_scope: None,
            pending_write: None,
            ..self
        }
    }

    fn with_pending_write(self, pending_write: Option<WriteSiteKind>) -> Self {
        Self {
            pending_write,
            ..self
        }
    }

    fn outside_body(scope: LexicalScopeId) -> Self {
        Self {
            scope,
            body_procedure: None,
            body_has_lexical_parent: false,
            class_init_scope: None,
            pending_write: None,
        }
    }
}

#[derive(Clone, Copy)]
enum ChildScopeRouting {
    Uniform(LexicalWalkContext),
    PendingWriteTarget {
        default_ctx: LexicalWalkContext,
        target_child_id: usize,
        target_ctx: LexicalWalkContext,
    },
    ClassDeclaration {
        default_ctx: LexicalWalkContext,
        header_ctx: Option<LexicalWalkContext>,
        body_ctx: LexicalWalkContext,
    },
    ObjectLike {
        default_ctx: LexicalWalkContext,
        body_ctx: LexicalWalkContext,
    },
    EnumEntry {
        default_ctx: LexicalWalkContext,
        body_ctx: Option<LexicalWalkContext>,
        args_ctx: Option<LexicalWalkContext>,
    },
    ClassBody {
        member_scope: LexicalScopeId,
        init_scope: Option<LexicalScopeId>,
    },
    DeclarationProperty {
        member_scope: LexicalScopeId,
        init_scope: LexicalScopeId,
        init_body_proc: Option<ProcedureId>,
        init_has_lexical_parent: bool,
        init_child_id: Option<usize>,
    },
    CallableWithBody {
        header_ctx: LexicalWalkContext,
        body_ctx: LexicalWalkContext,
        body_child_id: Option<usize>,
    },
    ForStatement {
        default_ctx: LexicalWalkContext,
        body_child_id: usize,
        body_ctx: LexicalWalkContext,
    },
}

struct ReadSite<'tree> {
    procedure: ProcedureId,
    name: &'tree str,
    pos: usize,
    scope: LexicalScopeId,
    reference: Node<'tree>,
}

struct WriteSite<'tree> {
    name: &'tree str,
    pos: usize,
    scope: LexicalScopeId,
    enclosing_procedure: Option<ProcedureId>,
    body_procedure: Option<ProcedureId>,
    kind: WriteSiteKind,
}

struct InventoryWalkState<'tree> {
    scope_table: LexicalScopeTable<'tree>,
    read_sites: Vec<ReadSite<'tree>>,
    write_sites: Vec<WriteSite<'tree>>,
    pending_routing: ChildScopeRouting,
    pending_children: Vec<Node<'tree>>,
    stats: LexicalScopeStats,
}

fn inside_procedure_body_range(pos: usize, body: ProcedureBody<'_>) -> bool {
    !matches!(body, ProcedureBody::Empty(_))
        && body.scan_root().start_byte() <= pos
        && pos < body.scan_root().end_byte()
}

fn parameter_activation_end(
    param: Node<'_>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<usize, KotlinInventoryPrepassStop> {
    let mut cursor = param.walk();
    let mut after_equals = false;
    for child in param.children(&mut cursor) {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if child.kind() == "=" {
            after_equals = true;
        } else if after_equals && child.is_named() && !child.is_extra() {
            return Ok(child.end_byte());
        }
    }
    let mut sibling = param.next_sibling();
    let mut saw_equals = false;
    while let Some(next) = sibling {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if next.is_extra() || is_comment_kind(next.kind()) {
            sibling = next.next_sibling();
            continue;
        }
        if !saw_equals {
            if next.kind() == "=" {
                saw_equals = true;
                sibling = next.next_sibling();
                continue;
            }
            break;
        }
        if next.is_named() {
            return Ok(next.end_byte());
        }
        break;
    }
    Ok(param.end_byte())
}

fn is_callable_formal_parameter(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "function_value_parameters" => parent.parent().is_some_and(|owner| {
            matches!(
                owner.kind(),
                "function_declaration" | "secondary_constructor" | "anonymous_function" | "setter"
            )
        }),
        "setter" | "anonymous_function" => true,
        _ => false,
    }
}

fn enclosing_lambda_parameters<'tree>(node: Node<'tree>) -> Option<(Node<'tree>, bool)> {
    let mut ancestor = node.parent();
    let mut destructured = false;
    while let Some(parent) = ancestor {
        match parent.kind() {
            "multi_variable_declaration" => {
                destructured = true;
                ancestor = parent.parent();
            }
            "lambda_parameters" => return Some((parent, destructured)),
            _ => return None,
        }
    }
    None
}

fn identifier_is_declaration_or_non_local(
    node: Node<'_>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<bool, KotlinInventoryPrepassStop> {
    let Some(parent) = node.parent() else {
        return Ok(false);
    };
    Ok(match parent.kind() {
        "navigation_suffix" => true,
        "infix_expression" => parent
            .named_child(1)
            .is_some_and(|operator| operator.id() == node.id()),
        "value_argument" => {
            let children = inventory_children(parent, inventory, cancellation)?;
            value_argument_keyword_from_children(&children)
                .is_some_and(|keyword| keyword.id() == node.id())
        }
        "variable_declaration" | "catch_block" => {
            inventory_child_of_kind(parent, "simple_identifier", inventory, cancellation)?
                .is_some_and(|id| id.id() == node.id())
        }
        _ => false,
    })
}

#[allow(clippy::too_many_arguments)]
fn record_node_facts<'tree>(
    node: Node<'tree>,
    enclosing_procedure: Option<ProcedureId>,
    context: LexicalWalkContext,
    source: &'tree str,
    named: &[Node<'tree>],
    delegated: bool,
    state: &mut InventoryWalkState<'tree>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<(), KotlinInventoryPrepassStop> {
    let child_of = |kind: &str| named.iter().copied().find(|child| child.kind() == kind);
    if node.kind() == "simple_identifier"
        && let Some(kind) = context.pending_write
    {
        #[cfg(test)]
        {
            state.stats.write_sites += 1;
        }
        state.write_sites.push(WriteSite {
            name: kotlin_identifier_text(node, source),
            pos: node.start_byte(),
            scope: context.scope,
            enclosing_procedure,
            body_procedure: context.body_procedure,
            kind,
        });
    }

    if is_identifier_read(node.kind())
        && context.body_has_lexical_parent
        && let Some(procedure) = context.body_procedure
        && !identifier_is_declaration_or_non_local(node, inventory, cancellation)?
    {
        let name = kotlin_identifier_text(node, source);
        state.read_sites.push(ReadSite {
            procedure,
            name,
            pos: node.start_byte(),
            scope: context.scope,
            reference: node,
        });
    }

    if matches!(
        node.kind(),
        "property_declaration" | "destructuring_declaration"
    ) {
        let extension =
            node.child_by_field_name("receiver").is_some() || child_of("receiver_type").is_some();
        let mutable = child_of("binding_pattern_kind").and_then(|child| node_text(source, child))
            == Some("var");
        state
            .scope_table
            .property_facts
            .insert(node.id(), (extension, mutable, delegated));
    }
    match node.kind() {
        "class_parameter" => {
            if let Some(ctor) = node
                .parent()
                .filter(|parent| parent.kind() == "primary_constructor")
                && let Some(&(header_scope, member_scope, init_scope)) =
                    state.scope_table.class_ctor_scopes.get(&ctor.id())
                && let Some(id) = child_of("simple_identifier")
            {
                let name = kotlin_identifier_text(id, source);
                let header_binder = ScopedBinder {
                    name,
                    declaration_start: node.start_byte(),
                    visible_from: node.end_byte(),
                    kind: ScopedBinderKind::ClassScope,
                };
                state.scope_table.add_binder(
                    header_scope,
                    header_binder,
                    #[cfg(test)]
                    &mut state.stats,
                );
                let class_start = ctor
                    .parent()
                    .map_or(ctor.start_byte(), |class| class.start_byte());
                let target_scope = if child_of("binding_pattern_kind").is_some() {
                    member_scope
                } else {
                    init_scope
                };
                state.scope_table.add_binder(
                    target_scope,
                    ScopedBinder {
                        name,
                        declaration_start: node.start_byte(),
                        visible_from: class_start,
                        kind: ScopedBinderKind::ClassScope,
                    },
                    #[cfg(test)]
                    &mut state.stats,
                );
            }
        }
        "parameter" | "parameter_with_optional_type" if is_callable_formal_parameter(node) => {
            if let LexicalScopeKind::Callable {
                callable_id,
                procedure,
                ..
            } = state.scope_table.scopes[context.scope.index()].kind
                && let Some(id) = child_of("simple_identifier")
            {
                let visible_from = parameter_activation_end(node, inventory, cancellation)?;
                let name = kotlin_identifier_text(id, source);
                state.scope_table.add_binder(
                    context.scope,
                    ScopedBinder {
                        name,
                        declaration_start: node.start_byte(),
                        visible_from,
                        kind: ScopedBinderKind::Formal {
                            owner_proc: procedure,
                            owner_callable_id: callable_id,
                            unsupported: false,
                        },
                    },
                    #[cfg(test)]
                    &mut state.stats,
                );
            }
        }
        "variable_declaration" => {
            if let Some((lambda_params, destructured)) = enclosing_lambda_parameters(node) {
                if let LexicalScopeKind::Callable {
                    callable_id,
                    procedure,
                    ..
                } = state.scope_table.scopes[context.scope.index()].kind
                    && let Some(id) = child_of("simple_identifier")
                {
                    let name = kotlin_identifier_text(id, source);
                    state.scope_table.add_binder(
                        context.scope,
                        ScopedBinder {
                            name,
                            declaration_start: node.start_byte(),
                            visible_from: lambda_params.end_byte(),
                            kind: ScopedBinderKind::Formal {
                                owner_proc: procedure,
                                owner_callable_id: callable_id,
                                unsupported: destructured,
                            },
                        },
                        #[cfg(test)]
                        &mut state.stats,
                    );
                }
                return Ok(());
            }

            let owner = node.parent().and_then(|parent| {
                if parent.kind() == "multi_variable_declaration" {
                    parent.parent()
                } else {
                    Some(parent)
                }
            });

            if let Some(property) =
                owner.filter(|o| o.kind() == "property_declaration" && is_declaration_site(*o))
            {
                if let Some(body) = property
                    .parent()
                    .filter(|parent| matches!(parent.kind(), "class_body" | "enum_class_body"))
                    && !state
                        .scope_table
                        .property_facts
                        .get(&property.id())
                        .expect("property facts are recorded before its children")
                        .0
                    && let Some(id) = child_of("simple_identifier")
                {
                    let name = kotlin_identifier_text(id, source);
                    state.scope_table.add_binder(
                        context.scope,
                        ScopedBinder {
                            name,
                            declaration_start: id.start_byte(),
                            visible_from: body.start_byte(),
                            kind: ScopedBinderKind::ClassScope,
                        },
                        #[cfg(test)]
                        &mut state.stats,
                    );
                }
                return Ok(());
            }

            if let Some(for_stmt) = owner.filter(|o| o.kind() == "for_statement") {
                if let Some(ForScopeDisposition::Body(for_body_scope, visible_from)) =
                    state.scope_table.for_scopes.get(&for_stmt.id()).copied()
                {
                    if let Some(id) = child_of("simple_identifier") {
                        let name = kotlin_identifier_text(id, source);
                        state.scope_table.add_binder(
                            for_body_scope,
                            ScopedBinder {
                                name,
                                declaration_start: id.start_byte(),
                                visible_from,
                                kind: ScopedBinderKind::Local {
                                    owner_proc: context.body_procedure,
                                    mutable: false,
                                    delegated: false,
                                },
                            },
                            #[cfg(test)]
                            &mut state.stats,
                        );
                    }
                } else if !matches!(
                    state.scope_table.for_scopes.get(&for_stmt.id()),
                    Some(ForScopeDisposition::EmptyBody)
                ) && let Some(id) = child_of("simple_identifier")
                {
                    let name = kotlin_identifier_text(id, source);
                    state.scope_table.add_undecided(context.scope, name);
                }
                return Ok(());
            }

            if let Some(when_subject) = owner.filter(|o| o.kind() == "when_subject") {
                if let Some(id) = child_of("simple_identifier") {
                    let name = kotlin_identifier_text(id, source);
                    if kotlin_local_scope(id).is_some() {
                        state.scope_table.add_binder(
                            context.scope,
                            ScopedBinder {
                                name,
                                declaration_start: id.start_byte(),
                                visible_from: when_subject.end_byte(),
                                kind: ScopedBinderKind::Local {
                                    owner_proc: context.body_procedure,
                                    mutable: false,
                                    delegated: false,
                                },
                            },
                            #[cfg(test)]
                            &mut state.stats,
                        );
                    } else {
                        state.scope_table.add_undecided(context.scope, name);
                    }
                }
                return Ok(());
            }

            let visible_from = owner
                .filter(|owner| {
                    matches!(
                        owner.kind(),
                        "property_declaration" | "destructuring_declaration"
                    )
                })
                .map_or(node.end_byte(), |owner| owner.end_byte());
            let own_mutable = child_of("binding_pattern_kind")
                .and_then(|kind| node_text(source, kind))
                == Some("var");
            let owner_facts = owner
                .and_then(|owner| state.scope_table.property_facts.get(&owner.id()))
                .copied();
            let mutable = own_mutable || owner_facts.is_some_and(|facts| facts.1);
            let delegated = owner_facts.is_some_and(|facts| facts.2);
            if let Some(id) = child_of("simple_identifier") {
                let name = kotlin_identifier_text(id, source);
                if kotlin_local_scope(id).is_some() {
                    state.scope_table.add_binder(
                        context.scope,
                        ScopedBinder {
                            name,
                            declaration_start: id.start_byte(),
                            visible_from,
                            kind: ScopedBinderKind::Local {
                                owner_proc: context.body_procedure,
                                mutable,
                                delegated,
                            },
                        },
                        #[cfg(test)]
                        &mut state.stats,
                    );
                } else {
                    state.scope_table.add_undecided(context.scope, name);
                }
            }
        }
        "catch_block" => {
            if let Some(id) = child_of("simple_identifier") {
                let name = kotlin_identifier_text(id, source);
                if kotlin_local_scope(id).is_some() {
                    state.scope_table.add_binder(
                        context.scope,
                        ScopedBinder {
                            name,
                            declaration_start: id.start_byte(),
                            visible_from: id.end_byte(),
                            kind: ScopedBinderKind::Local {
                                owner_proc: context.body_procedure,
                                mutable: false,
                                delegated: false,
                            },
                        },
                        #[cfg(test)]
                        &mut state.stats,
                    );
                } else {
                    state.scope_table.add_undecided(context.scope, name);
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn class_parameter_default_child<'tree>(children: &[Node<'tree>]) -> Option<Node<'tree>> {
    let equals = children.iter().position(|child| child.kind() == "=")?;
    children
        .iter()
        .copied()
        .skip(equals + 1)
        .find(|child| child.is_named() && !is_comment_kind(child.kind()))
}

fn plan_child_routing<'tree>(
    node: Node<'tree>,
    context: LexicalWalkContext,
    allocated_procedure: Option<(ProcedureId, ProcedureBody<'tree>)>,
    has_lexical_parent: bool,
    scope_table: &mut LexicalScopeTable<'tree>,
    children: &[Node<'tree>],
    named: &[Node<'tree>],
) -> ChildScopeRouting {
    let allocated_id = allocated_procedure.map(|(id, _)| id);
    let allocated_nonempty_body = allocated_procedure
        .and_then(|(id, body)| (!matches!(body, ProcedureBody::Empty(_))).then_some(id));

    let child_of = |kind: &str| named.iter().copied().find(|child| child.kind() == kind);
    let cleared = context.with_pending_write(None);
    let pending_target = |child: Node<'tree>, kind| ChildScopeRouting::PendingWriteTarget {
        default_ctx: cleared,
        target_child_id: child.id(),
        target_ctx: cleared.with_pending_write(Some(kind)),
    };
    if matches!(node.kind(), "prefix_expression" | "postfix_expression") {
        return match unary_operand_from_named(named) {
            Some(child)
                if is_integer_update_children(children.iter().copied())
                    && matches!(
                        child.kind(),
                        "simple_identifier"
                            | "parenthesized_expression"
                            | "directly_assignable_expression"
                    ) =>
            {
                pending_target(child, WriteSiteKind::Unmodeled)
            }
            _ => ChildScopeRouting::Uniform(cleared),
        };
    }
    if node.kind() == "assignment" {
        return match assignment_parts_from_named(named) {
            Some((child, Some(_)))
                if matches!(
                    child.kind(),
                    "simple_identifier"
                        | "parenthesized_expression"
                        | "directly_assignable_expression"
                ) =>
            {
                let kind = if child.kind() == "directly_assignable_expression"
                    && !has_compound_assignment_operator(children.iter().copied())
                {
                    WriteSiteKind::Plain
                } else {
                    WriteSiteKind::Unmodeled
                };
                pending_target(child, kind)
            }
            _ => ChildScopeRouting::Uniform(cleared),
        };
    }
    if let Some(kind) = context.pending_write {
        if node.kind() == "directly_assignable_expression" {
            return match direct_assignment_head(node, children) {
                DirectAssignmentHead::Name(child) => pending_target(child, kind),
                DirectAssignmentHead::Parenthesized(child)
                | DirectAssignmentHead::PostfixUpdate(child) => {
                    pending_target(child, WriteSiteKind::Unmodeled)
                }
                DirectAssignmentHead::Other => ChildScopeRouting::Uniform(cleared),
            };
        }
        if node.kind() == "parenthesized_expression" {
            return match single_parenthesized_child(children) {
                Some(child)
                    if matches!(
                        child.kind(),
                        "simple_identifier"
                            | "parenthesized_expression"
                            | "directly_assignable_expression"
                    ) =>
                {
                    pending_target(child, WriteSiteKind::Unmodeled)
                }
                _ => ChildScopeRouting::Uniform(cleared),
            };
        }
    }
    let context = cleared;
    match node.kind() {
        "class_declaration" => {
            let member_scope = scope_table.add_scope(context.scope, LexicalScopeKind::TypeBody);
            if let Some(primary_ctor) = child_of("primary_constructor") {
                let header_scope =
                    scope_table.add_scope(context.scope, LexicalScopeKind::ConstructorHeader);
                let init_scope =
                    scope_table.add_scope(member_scope, LexicalScopeKind::TypeInitializer);
                scope_table
                    .class_ctor_scopes
                    .insert(primary_ctor.id(), (header_scope, member_scope, init_scope));
                ChildScopeRouting::ClassDeclaration {
                    default_ctx: LexicalWalkContext::outside_body(context.scope),
                    header_ctx: Some(LexicalWalkContext::outside_body(header_scope)),
                    body_ctx: LexicalWalkContext {
                        scope: member_scope,
                        body_procedure: None,
                        body_has_lexical_parent: false,
                        class_init_scope: Some(init_scope),
                        pending_write: None,
                    },
                }
            } else {
                ChildScopeRouting::ClassDeclaration {
                    default_ctx: LexicalWalkContext::outside_body(context.scope),
                    header_ctx: None,
                    body_ctx: LexicalWalkContext::outside_body(member_scope),
                }
            }
        }
        "object_declaration" | "companion_object" => {
            let member_scope = scope_table.add_scope(context.scope, LexicalScopeKind::TypeBody);
            ChildScopeRouting::ObjectLike {
                default_ctx: LexicalWalkContext::outside_body(context.scope),
                body_ctx: LexicalWalkContext::outside_body(member_scope),
            }
        }
        "object_literal" => {
            let member_scope = scope_table.add_scope(context.scope, LexicalScopeKind::TypeBody);
            ChildScopeRouting::ObjectLike {
                default_ctx: context.with_scope(context.scope),
                body_ctx: LexicalWalkContext::outside_body(member_scope),
            }
        }
        "enum_entry" => {
            let body_ctx = child_of("class_body").map(|_| {
                let member_scope = scope_table.add_scope(context.scope, LexicalScopeKind::TypeBody);
                LexicalWalkContext::outside_body(member_scope)
            });
            let args_ctx = allocated_nonempty_body.map(|id| LexicalWalkContext {
                scope: context.scope,
                body_procedure: Some(id),
                body_has_lexical_parent: has_lexical_parent,
                class_init_scope: None,
                pending_write: None,
            });
            ChildScopeRouting::EnumEntry {
                default_ctx: LexicalWalkContext::outside_body(context.scope),
                body_ctx,
                args_ctx,
            }
        }
        "class_body" | "enum_class_body" => ChildScopeRouting::ClassBody {
            member_scope: context.scope,
            init_scope: context.class_init_scope,
        },
        "property_declaration" if is_declaration_site(node) => {
            ChildScopeRouting::DeclarationProperty {
                member_scope: context.scope,
                init_scope: context.class_init_scope.unwrap_or(context.scope),
                init_body_proc: allocated_nonempty_body,
                init_has_lexical_parent: has_lexical_parent,
                init_child_id: named
                    .iter()
                    .copied()
                    .find(|child| child.kind() == "property_delegate")
                    .or_else(|| {
                        brokk_bifrost_jvm::kotlin::syntax::kotlin_property_initializer(
                            named.iter().copied(),
                        )
                    })
                    .map(|child| child.id()),
            }
        }
        "function_declaration" | "anonymous_function" | "getter" | "setter" => {
            let callable_scope = scope_table.add_scope(
                context.scope,
                LexicalScopeKind::Callable {
                    callable_id: node.id(),
                    procedure: allocated_id,
                    implicit_it: false,
                },
            );
            let body_child_id = allocated_nonempty_body
                .and_then(|_| child_of("function_body").map(|body| body.id()));
            ChildScopeRouting::CallableWithBody {
                header_ctx: LexicalWalkContext::outside_body(callable_scope),
                body_ctx: LexicalWalkContext {
                    scope: callable_scope,
                    body_procedure: allocated_nonempty_body,
                    body_has_lexical_parent: has_lexical_parent,
                    class_init_scope: None,
                    pending_write: None,
                },
                body_child_id,
            }
        }
        "secondary_constructor" | "lambda_literal" => {
            let callable_scope = scope_table.add_scope(
                context.scope,
                LexicalScopeKind::Callable {
                    callable_id: node.id(),
                    procedure: allocated_id,
                    implicit_it: node.kind() == "lambda_literal"
                        && child_of("lambda_parameters").is_none(),
                },
            );
            let body_child_id =
                allocated_nonempty_body.and_then(|_| child_of("statements").map(|body| body.id()));
            ChildScopeRouting::CallableWithBody {
                header_ctx: LexicalWalkContext::outside_body(callable_scope),
                body_ctx: LexicalWalkContext {
                    scope: callable_scope,
                    body_procedure: allocated_nonempty_body,
                    body_has_lexical_parent: has_lexical_parent,
                    class_init_scope: None,
                    pending_write: None,
                },
                body_child_id,
            }
        }
        "anonymous_initializer" => {
            let body_child_id =
                allocated_nonempty_body.and_then(|_| child_of("statements").map(|body| body.id()));
            ChildScopeRouting::CallableWithBody {
                header_ctx: LexicalWalkContext::outside_body(context.scope),
                body_ctx: LexicalWalkContext {
                    scope: context.scope,
                    body_procedure: allocated_nonempty_body,
                    body_has_lexical_parent: has_lexical_parent,
                    class_init_scope: None,
                    pending_write: None,
                },
                body_child_id,
            }
        }
        "class_parameter" if allocated_nonempty_body.is_some() => {
            let body_child_id = class_parameter_default_child(children).map(|default| default.id());
            ChildScopeRouting::CallableWithBody {
                header_ctx: LexicalWalkContext::outside_body(context.scope),
                body_ctx: LexicalWalkContext {
                    scope: context.scope,
                    body_procedure: allocated_nonempty_body,
                    body_has_lexical_parent: has_lexical_parent,
                    class_init_scope: None,
                    pending_write: None,
                },
                body_child_id,
            }
        }
        "for_statement" => {
            if let Some((_, _, Some(body))) = for_statement_parts_from_named(named) {
                let for_body_scope = scope_table.add_scope(context.scope, LexicalScopeKind::Block);
                scope_table.for_scopes.insert(
                    node.id(),
                    ForScopeDisposition::Body(for_body_scope, body.start_byte()),
                );
                ChildScopeRouting::ForStatement {
                    default_ctx: context.with_scope(context.scope),
                    body_child_id: body.id(),
                    body_ctx: context.with_scope(for_body_scope),
                }
            } else {
                if let Some((binding, iterable, None)) = for_statement_parts_from_named(named)
                    && !node.has_error()
                    && named
                        .iter()
                        .filter(|child| child.kind() != "annotation")
                        .count()
                        == 2
                    && matches!(
                        binding.kind(),
                        "variable_declaration" | "multi_variable_declaration"
                    )
                    && !iterable.is_error()
                    && !iterable.is_missing()
                {
                    scope_table
                        .for_scopes
                        .insert(node.id(), ForScopeDisposition::EmptyBody);
                }
                ChildScopeRouting::Uniform(context.with_scope(context.scope))
            }
        }
        "statements" | "control_structure_body" | "when_expression" | "when_entry" => {
            let block_scope = scope_table.add_scope(context.scope, LexicalScopeKind::Block);
            ChildScopeRouting::Uniform(context.with_scope(block_scope))
        }
        "catch_block" => {
            // `catch_block`'s scope was already opened on entry so its own parameter
            // lands inside it; its children stay in that scope.
            ChildScopeRouting::Uniform(context.with_scope(context.scope))
        }
        _ => {
            let child_ctx = if is_kotlin_nested_execution_boundary(node) {
                LexicalWalkContext::outside_body(context.scope)
            } else {
                context.with_scope(context.scope)
            };
            ChildScopeRouting::Uniform(child_ctx)
        }
    }
}

pub(in crate::analyzer::kotlin::semantic) fn enumerate_procedures<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<ProcedureEnumeration<'tree>, SemanticProviderError> {
    let (outcome, _) = enumerate_procedures_inner(file, prepared, budget, cancellation)?;
    Ok(outcome)
}

#[cfg(test)]
pub(in crate::analyzer::kotlin::semantic) fn enumerate_procedures_with_scope_stats<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<(ProcedureEnumeration<'tree>, LexicalScopeStats), SemanticProviderError> {
    enumerate_procedures_inner(file, prepared, budget, cancellation)
}

fn enumerate_procedures_inner<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<(ProcedureEnumeration<'tree>, LexicalScopeStats), SemanticProviderError> {
    let source = prepared.source();
    let root = prepared.tree().root_node();
    let mut inventory =
        ProcedureInventoryBuilder::new(file, prepared.dialect(), root, "kotlin-source", budget)?;
    let root_path = inventory.root_path();
    let walk_state = RefCell::new(InventoryWalkState {
        scope_table: LexicalScopeTable::new(),
        read_sites: Vec::new(),
        write_sites: Vec::new(),
        pending_routing: ChildScopeRouting::Uniform(LexicalWalkContext::ROOT),
        pending_children: Vec::new(),
        stats: LexicalScopeStats::new(),
    });
    let mut specs = match walk_procedure_tree_in_context(
        ContextualWork {
            item: root,
            context: LexicalWalkContext::ROOT,
        },
        root_path,
        &mut inventory,
        cancellation,
        &mut |_| {},
        &mut |_, _| {},
        |_node, children| {
            let mut state = walk_state.borrow_mut();
            let routing = state.pending_routing;
            let named = std::mem::take(&mut state.pending_children);
            for child in named.into_iter().rev() {
                let child_ctx = match routing {
                    ChildScopeRouting::Uniform(ctx) => ctx,
                    ChildScopeRouting::PendingWriteTarget {
                        default_ctx,
                        target_child_id,
                        target_ctx,
                    } => {
                        if child.id() == target_child_id {
                            target_ctx
                        } else {
                            default_ctx
                        }
                    }
                    ChildScopeRouting::ClassDeclaration {
                        default_ctx,
                        header_ctx,
                        body_ctx,
                    } => match child.kind() {
                        "primary_constructor" | "delegation_specifier" => {
                            header_ctx.unwrap_or(default_ctx)
                        }
                        "class_body" | "enum_class_body" => body_ctx,
                        _ => default_ctx,
                    },
                    ChildScopeRouting::ObjectLike {
                        default_ctx,
                        body_ctx,
                    } => {
                        if matches!(child.kind(), "class_body" | "enum_class_body") {
                            body_ctx
                        } else {
                            default_ctx
                        }
                    }
                    ChildScopeRouting::EnumEntry {
                        default_ctx,
                        body_ctx,
                        args_ctx,
                    } => match child.kind() {
                        "class_body" => body_ctx.unwrap_or(default_ctx),
                        "value_arguments" => args_ctx.unwrap_or(default_ctx),
                        _ => default_ctx,
                    },
                    ChildScopeRouting::ClassBody {
                        member_scope,
                        init_scope,
                    } => match child.kind() {
                        "anonymous_initializer" => {
                            LexicalWalkContext::outside_body(init_scope.unwrap_or(member_scope))
                        }
                        "property_declaration" => LexicalWalkContext {
                            scope: member_scope,
                            body_procedure: None,
                            body_has_lexical_parent: false,
                            class_init_scope: init_scope,
                            pending_write: None,
                        },
                        _ => LexicalWalkContext::outside_body(member_scope),
                    },
                    ChildScopeRouting::DeclarationProperty {
                        member_scope,
                        init_scope,
                        init_body_proc,
                        init_has_lexical_parent,
                        init_child_id,
                    } => {
                        if init_child_id == Some(child.id()) {
                            LexicalWalkContext {
                                scope: init_scope,
                                body_procedure: init_body_proc,
                                body_has_lexical_parent: init_has_lexical_parent,
                                class_init_scope: None,
                                pending_write: None,
                            }
                        } else {
                            LexicalWalkContext::outside_body(member_scope)
                        }
                    }
                    ChildScopeRouting::CallableWithBody {
                        header_ctx,
                        body_ctx,
                        body_child_id,
                    } => {
                        if body_child_id == Some(child.id()) {
                            body_ctx
                        } else {
                            header_ctx
                        }
                    }
                    ChildScopeRouting::ForStatement {
                        default_ctx,
                        body_child_id,
                        body_ctx,
                    } => {
                        if child.id() == body_child_id {
                            body_ctx
                        } else {
                            default_ctx
                        }
                    }
                };
                children.push_with_context(child, child_ctx);
            }
        },
        |ContextualWork {
             item: frame,
             mut context,
         },
         inventory| {
            let mut state = walk_state.borrow_mut();
            let children = match inventory_children(frame.node, inventory, cancellation) {
                Ok(children) => children,
                Err(KotlinInventoryPrepassStop::Budget(stop)) => {
                    return Ok(ProcedureWalkStep::ExceededBudget(stop));
                }
                Err(KotlinInventoryPrepassStop::Cancelled) => {
                    return Ok(ProcedureWalkStep::Cancelled);
                }
            };
            let named: Vec<_> = children
                .iter()
                .copied()
                .filter(|child| child.is_named() && !is_comment_kind(child.kind()))
                .collect();
            let child_of = |kind: &str| named.iter().copied().find(|child| child.kind() == kind);
            let implicit_it =
                frame.node.kind() == "lambda_literal" && child_of("lambda_parameters").is_none();
            let delegate_expr = if matches!(
                frame.node.kind(),
                "property_declaration" | "destructuring_declaration"
            ) {
                if let Some(delegate) = child_of("property_delegate") {
                    match inventory_children(delegate, inventory, cancellation) {
                        Ok(children) => children
                            .into_iter()
                            .find(|child| child.is_named() && !is_comment_kind(child.kind())),
                        Err(KotlinInventoryPrepassStop::Budget(stop)) => {
                            return Ok(ProcedureWalkStep::ExceededBudget(stop));
                        }
                        Err(KotlinInventoryPrepassStop::Cancelled) => {
                            return Ok(ProcedureWalkStep::Cancelled);
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if frame.node.kind() == "catch_block" {
                let catch_scope = state
                    .scope_table
                    .add_scope(context.scope, LexicalScopeKind::Block);
                context = context.with_scope(catch_scope);
            }
            if let Err(stop) = record_node_facts(
                frame.node,
                frame.lexical_parent,
                context,
                source,
                &named,
                delegate_expr.is_some(),
                &mut state,
                inventory,
                cancellation,
            ) {
                return Ok(match stop {
                    KotlinInventoryPrepassStop::Budget(stop) => {
                        ProcedureWalkStep::ExceededBudget(stop)
                    }
                    KotlinInventoryPrepassStop::Cancelled => ProcedureWalkStep::Cancelled,
                });
            }

            let mut child_path = frame.declaration_path;
            if let Some(segment_kind) = declaration_container_kind(frame.node) {
                let name = declaration_container_name(source, frame.node);
                let anchor = source_anchor(frame.node, 0)
                    .map_err(SemanticProviderError::invalid_identity)?;
                child_path = inventory.push_container(
                    frame.declaration_path,
                    segment_kind,
                    name.as_deref(),
                    anchor,
                )?;
            }

            let mut child_parent = frame.lexical_parent;
            let mut value = None;
            let mut allocated = None;
            let shape = match callable_shape(
                frame.node,
                frame.lexical_parent.is_some(),
                &children,
                &named,
                delegate_expr,
                inventory,
                cancellation,
            ) {
                Ok(shape) => shape,
                Err(KotlinInventoryPrepassStop::Budget(stop)) => {
                    return Ok(ProcedureWalkStep::ExceededBudget(stop));
                }
                Err(KotlinInventoryPrepassStop::Cancelled) => {
                    return Ok(ProcedureWalkStep::Cancelled);
                }
            };
            if let Some(shape) = shape {
                let name = callable_name(source, frame.node, shape.kind);
                let anchor = source_anchor(frame.node, 0)
                    .map_err(SemanticProviderError::invalid_identity)?;
                let identity = match inventory.allocate_procedure(
                    child_path,
                    shape.segment_kind,
                    name.as_deref(),
                    anchor,
                )? {
                    Ok(identity) => identity,
                    Err(stop) => return Ok(ProcedureWalkStep::ExceededBudget(stop)),
                };
                let captures_receiver = if shape.kind == ProcedureKind::Lambda {
                    match body_contains_free_this(shape.body.scan_root(), cancellation) {
                        Ok(captures_receiver) => captures_receiver,
                        Err(LoweringCancelled) => return Ok(ProcedureWalkStep::Cancelled),
                    }
                } else {
                    false
                };
                allocated = Some((identity.id, shape.body));
                value = Some(ProcedureSpec {
                    id: identity.id,
                    callable: frame.node,
                    body: shape.body,
                    locator: identity.locator,
                    lexical_parent: frame.lexical_parent,
                    kind: shape.kind,
                    properties: shape.properties,
                    implicit_it,
                    is_suspend: shape.is_suspend,
                    delegated: shape.delegated,
                    captures_receiver,
                    captures: Box::new([]),
                    shared_bindings: Box::new([]),
                    ancestor_capture_gaps: Box::new([]),
                    capture_scope_gap: false,
                    writes_unmodeled_mutable_local: false,
                });
                child_parent = Some(identity.id);
                child_path = identity.declaration_path;
            }

            let routing = plan_child_routing(
                frame.node,
                context,
                allocated,
                frame.lexical_parent.is_some(),
                &mut state.scope_table,
                &children,
                &named,
            );

            state.pending_routing = routing;
            state.pending_children = named;

            // JVM declarations pass their scope to every named child.
            // Body-ID overrides remain available to the other adapters.
            Ok(ProcedureWalkStep::Continue {
                value,
                scopes: ProcedureWalkScopes {
                    child_lexical_parent: child_parent,
                    child_declaration_path: child_path,
                    container_body: None,
                    callable_body: None,
                },
            })
        },
    )? {
        ProcedureTreeWalkOutcome::Complete(specs) => specs,
        ProcedureTreeWalkOutcome::ExceededBudget(stop) => {
            return Ok((stop.into_outcome(), walk_state.into_inner().stats));
        }
        ProcedureTreeWalkOutcome::Cancelled => {
            return Ok((inventory.cancelled(), walk_state.into_inner().stats));
        }
    };

    #[cfg_attr(not(test), allow(unused_mut))]
    let mut state = walk_state.into_inner();
    match populate_lexical_capture_specs(
        &mut specs,
        &state.scope_table,
        &state.read_sites,
        &state.write_sites,
        &mut inventory,
        cancellation,
        #[cfg(test)]
        &mut state.stats,
    ) {
        Ok(()) => {}
        Err(KotlinInventoryPrepassStop::Budget(stop)) => {
            return Ok((stop.into_outcome(), state.stats));
        }
        Err(KotlinInventoryPrepassStop::Cancelled) => {
            return Ok((inventory.cancelled(), state.stats));
        }
    }
    Ok((inventory.complete(specs), state.stats))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScopeLookupResult<'tree> {
    binder: Option<ScopedBinder<'tree>>,
    saw_own_undecided: bool,
    saw_enclosing_undecided: bool,
    crossed_implicit_it: bool,
    class_initializer_context: bool,
}

#[cfg(test)]
#[allow(dead_code, clippy::too_many_arguments)]
fn resolve_in_scope_reference<'tree>(
    table: &LexicalScopeTable<'tree>,
    specs: &[ProcedureSpec<'tree>],
    start_scope: LexicalScopeId,
    start_procedure: Option<ProcedureId>,
    name: &'tree str,
    pos: usize,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
    #[cfg(test)] stats: &mut LexicalScopeStats,
) -> Result<ScopeLookupResult<'tree>, KotlinInventoryPrepassStop> {
    let mut current = Some(start_scope);
    let mut saw_own_undecided = false;
    let mut saw_enclosing_undecided = false;
    let mut crossed_start_callable = false;
    let mut crossed_implicit_it = false;
    let mut class_initializer_context = start_procedure.is_some_and(|proc_id| {
        matches!(
            specs[proc_id.index()].kind,
            ProcedureKind::Lambda | ProcedureKind::Initializer
        )
    });

    while let Some(scope_id) = current {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        #[cfg(test)]
        {
            stats.scope_steps += 1;
        }
        let scope = &table.scopes[scope_id.index()];

        if scope.undecided.contains(name) {
            if crossed_start_callable {
                saw_enclosing_undecided = true;
            } else {
                saw_own_undecided = true;
            }
        }

        if let Some(binders) = scope.binders.get(name) {
            let mut best: Option<ScopedBinder<'tree>> = None;
            for &binder in binders {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                #[cfg(test)]
                {
                    stats.binder_comparisons += 1;
                }
                if binder.visible_from <= pos
                    && best.is_none_or(|previous| {
                        (binder.visible_from, binder.declaration_start)
                            > (previous.visible_from, previous.declaration_start)
                    })
                {
                    best = Some(binder);
                }
            }
            if let Some(binder) = best {
                return Ok(ScopeLookupResult {
                    binder: Some(binder),
                    saw_own_undecided,
                    saw_enclosing_undecided,
                    crossed_implicit_it,
                    class_initializer_context,
                });
            }
        }

        if let LexicalScopeKind::Callable {
            procedure,
            implicit_it,
            ..
        } = scope.kind
        {
            if procedure == start_procedure && start_procedure.is_some() {
                crossed_start_callable = true;
            } else {
                crossed_start_callable = true;
                if name == "it" && implicit_it {
                    crossed_implicit_it = true;
                }
                let is_init_or_lambda = procedure.is_some_and(|proc_id| {
                    matches!(
                        specs[proc_id.index()].kind,
                        ProcedureKind::Lambda | ProcedureKind::Initializer
                    )
                });
                if !is_init_or_lambda {
                    class_initializer_context = false;
                }
            }
        } else if matches!(
            scope.kind,
            LexicalScopeKind::TypeBody
                | LexicalScopeKind::TypeInitializer
                | LexicalScopeKind::ConstructorHeader
                | LexicalScopeKind::File
        ) {
            crossed_start_callable = true;
        }

        current = scope.parent;
    }

    Ok(ScopeLookupResult {
        binder: None,
        saw_own_undecided,
        saw_enclosing_undecided,
        crossed_implicit_it,
        class_initializer_context,
    })
}

#[cfg(test)]
thread_local! {
    static CHECK_RESOLUTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CANCEL_RESOLUTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static STRADDLING_CHILDREN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(super) fn check_resolution_for_test(enabled: bool) {
    CHECK_RESOLUTION.with(|v| v.set(enabled));
    STRADDLING_CHILDREN.with(|v| v.set(0));
}
#[cfg(test)]
pub(super) fn cancel_resolution_for_test(enabled: bool) {
    CANCEL_RESOLUTION.with(|v| v.set(enabled));
}
#[cfg(test)]
pub(super) fn straddling_children_for_test() -> usize {
    STRADDLING_CHILDREN.with(std::cell::Cell::get)
}

#[derive(Clone, Copy)]
enum ResolutionEvent {
    Read(usize),
    Write(usize),
    Child(LexicalScopeId),
}

enum BinderUndo<'tree> {
    Push(&'tree str),
    Replace(&'tree str, ScopedBinder<'tree>),
}

struct ResolutionFrame<'tree> {
    id: LexicalScopeId,
    depth: usize,
    boundary: usize,
    binders: Vec<ScopedBinder<'tree>>,
    events: Vec<(usize, ResolutionEvent)>,
    next: usize,
    binder_next: usize,
    undo: usize,
    undecided: Vec<&'tree str>,
    straddle_undecided: Vec<&'tree str>,
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn resolve_capture_sites<'tree>(
    table: &LexicalScopeTable<'tree>,
    specs: &[ProcedureSpec<'tree>],
    reads: &[ReadSite<'tree>],
    writes: &[WriteSite<'tree>],
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
    #[cfg(test)] stats: &mut LexicalScopeStats,
) -> Result<
    (
        Vec<Option<ScopeLookupResult<'tree>>>,
        Vec<Option<ScopeLookupResult<'tree>>>,
    ),
    KotlinInventoryPrepassStop,
> {
    let mut read_results = vec![None; reads.len()];
    let mut write_results = vec![None; writes.len()];
    let mut direct: Vec<Vec<(usize, ResolutionEvent)>> =
        (0..table.scopes.len()).map(|_| Vec::new()).collect();
    let mut any_site = false;
    for (index, site) in reads.iter().enumerate() {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if specs[site.procedure.index()].lexical_parent.is_some() {
            direct[site.scope.index()].push((site.pos, ResolutionEvent::Read(index)));
            any_site = true;
        }
    }
    for (index, site) in writes.iter().enumerate() {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if site.enclosing_procedure.is_some_and(|desc| {
            !(specs[desc.index()].lexical_parent.is_none() && site.body_procedure == Some(desc))
        }) {
            direct[site.scope.index()].push((site.pos, ResolutionEvent::Write(index)));
            any_site = true;
        }
    }
    if !any_site {
        return Ok((read_results, write_results));
    }
    let mut active = vec![false; table.scopes.len()];
    let mut children: Vec<Vec<LexicalScopeId>> =
        (0..table.scopes.len()).map(|_| Vec::new()).collect();
    let mut bounds = vec![None::<(usize, usize)>; table.scopes.len()];
    for (i, sites) in direct.iter().enumerate() {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if sites.is_empty() {
            continue;
        }
        for (pos, _) in sites {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            bounds[i] = Some(match bounds[i] {
                Some((lo, hi)) => (lo.min(*pos), hi.max(*pos)),
                None => (*pos, *pos),
            });
        }
        let mut cursor = LexicalScopeId(i as u32);
        loop {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            if active[cursor.index()] {
                break;
            }
            active[cursor.index()] = true;
            let Some(parent) = table.scopes[cursor.index()].parent else {
                break;
            };
            children[parent.index()].push(cursor);
            cursor = parent;
        }
    }
    if !active[0] {
        return Ok((read_results, write_results));
    }
    for i in (1..table.scopes.len()).rev() {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if !active[i] {
            continue;
        }
        let parent = table.scopes[i].parent.expect("non-root scope");
        debug_assert!(parent.index() < i);
        if let Some((lo, hi)) = bounds[i] {
            bounds[parent.index()] = Some(match bounds[parent.index()] {
                Some((p, q)) => (p.min(lo), q.max(hi)),
                None => (lo, hi),
            });
        }
    }
    let mut binders: HashMap<&'tree str, Vec<(usize, ScopedBinder<'tree>)>> = HashMap::default();
    let mut undecided: HashMap<&'tree str, Vec<(usize, Option<usize>)>> = HashMap::default();
    let mut undo = Vec::<BinderUndo<'tree>>::new();
    let mut implicit = Vec::<(usize, Option<ProcedureId>)>::new();
    let mut non_init = Vec::<usize>::new();
    let mut stack = Vec::<ResolutionFrame<'tree>>::new();
    let mut enter = Some((
        LexicalScopeId::ROOT,
        0usize,
        0usize,
        Vec::<&'tree str>::new(),
    ));
    loop {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if let Some((id, depth, inherited_boundary, markers)) = enter.take() {
            #[cfg(test)]
            {
                stats.scope_steps += 1;
            }
            let scope = &table.scopes[id.index()];
            let boundary = if scope.kind != LexicalScopeKind::Block {
                depth
            } else {
                inherited_boundary
            };
            if let LexicalScopeKind::Callable {
                procedure,
                implicit_it,
                ..
            } = scope.kind
            {
                if implicit_it {
                    implicit.push((depth, procedure));
                }
                if !procedure.is_some_and(|p| {
                    matches!(
                        specs[p.index()].kind,
                        ProcedureKind::Lambda | ProcedureKind::Initializer
                    )
                }) {
                    non_init.push(depth);
                }
            }
            let mut names: Vec<_> = scope.undecided.iter().copied().collect();
            names.sort_unstable();
            names.dedup();
            for &name in &names {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                let slot = undecided.entry(name).or_default();
                let previous = slot
                    .last()
                    .and_then(|&(d, p)| if d < boundary { Some(d) } else { p });
                slot.push((depth, previous));
            }
            let mut local_binders = Vec::new();
            for values in scope.binders.values() {
                for &binder in values {
                    charge_kotlin_inventory_prepass(inventory, cancellation)?;
                    local_binders.push(binder);
                }
            }
            local_binders.sort_by_key(|b| (b.visible_from, b.declaration_start, b.name));
            let mut events = std::mem::take(&mut direct[id.index()]);
            for &child in &children[id.index()] {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                events.push((
                    bounds[child.index()].expect("active scope has site").0,
                    ResolutionEvent::Child(child),
                ));
            }
            events.sort_by_key(|(pos, _)| *pos);
            stack.push(ResolutionFrame {
                id,
                depth,
                boundary,
                binders: local_binders,
                events,
                next: 0,
                binder_next: 0,
                undo: undo.len(),
                undecided: names,
                straddle_undecided: markers,
            });
            continue;
        }
        let Some(frame) = stack.last_mut() else {
            break;
        };
        if frame.next == frame.events.len() {
            let frame = stack.pop().expect("frame");
            while undo.len() > frame.undo {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                match undo.pop().expect("undo") {
                    BinderUndo::Push(name) => {
                        binders.get_mut(name).expect("binder").pop();
                    }
                    BinderUndo::Replace(name, old) => {
                        binders
                            .get_mut(name)
                            .expect("binder")
                            .last_mut()
                            .expect("top")
                            .1 = old;
                    }
                }
            }
            for name in frame.undecided {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                undecided.get_mut(name).expect("undecided").pop();
            }
            for name in frame.straddle_undecided {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                undecided.get_mut(name).expect("straddling undecided").pop();
            }
            if let LexicalScopeKind::Callable {
                procedure,
                implicit_it,
                ..
            } = table.scopes[frame.id.index()].kind
            {
                if implicit_it {
                    implicit.pop();
                }
                if !procedure.is_some_and(|p| {
                    matches!(
                        specs[p.index()].kind,
                        ProcedureKind::Lambda | ProcedureKind::Initializer
                    )
                }) {
                    non_init.pop();
                }
            }
            continue;
        }
        let (pos, event) = frame.events[frame.next];
        frame.next += 1;
        #[cfg(test)]
        if CANCEL_RESOLUTION.with(std::cell::Cell::get) {
            cancellation.cancel();
        }
        while frame.binder_next < frame.binders.len()
            && frame.binders[frame.binder_next].visible_from <= pos
        {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            #[cfg(test)]
            {
                stats.binder_comparisons += 1;
            }
            let b = frame.binders[frame.binder_next];
            frame.binder_next += 1;
            let slot = binders.entry(b.name).or_default();
            if let Some((depth, old)) = slot.last_mut()
                && *depth == frame.depth
            {
                if (b.visible_from, b.declaration_start) > (old.visible_from, old.declaration_start)
                {
                    undo.push(BinderUndo::Replace(b.name, *old));
                    *old = b;
                }
            } else {
                slot.push((frame.depth, b));
                undo.push(BinderUndo::Push(b.name));
            }
        }
        let (name, start) = match event {
            ResolutionEvent::Child(child) => {
                let (lo, hi) = bounds[child.index()].expect("child bounds");
                let first = frame.binders.partition_point(|b| b.visible_from <= lo);
                let last = frame.binders.partition_point(|b| b.visible_from <= hi);
                let mut markers = Vec::new();
                #[cfg(test)]
                if first < last {
                    STRADDLING_CHILDREN.with(|v| v.set(v.get() + 1));
                }
                for binder in &frame.binders[first..last] {
                    charge_kotlin_inventory_prepass(inventory, cancellation)?;
                    markers.push(binder.name);
                }
                markers.sort_unstable();
                markers.dedup();
                for &name in &markers {
                    charge_kotlin_inventory_prepass(inventory, cancellation)?;
                    let slot = undecided.entry(name).or_default();
                    let previous = slot
                        .last()
                        .and_then(|&(d, p)| if d < frame.boundary { Some(d) } else { p });
                    slot.push((frame.depth, previous));
                }
                enter = Some((child, frame.depth + 1, frame.boundary, markers));
                continue;
            }
            ResolutionEvent::Read(i) => (reads[i].name, Some(reads[i].procedure)),
            ResolutionEvent::Write(i) => (writes[i].name, writes[i].enclosing_procedure),
        };
        let found = binders.get(name).and_then(|v| v.last()).copied();
        let binder_depth = found.map(|(d, _)| d);
        let minimum = binder_depth.unwrap_or(0);
        let (own, enclosing) = match undecided.get(name).and_then(|v| v.last()).copied() {
            None => (false, false),
            Some((top, prev)) => (
                top >= minimum.max(frame.boundary),
                if top < frame.boundary {
                    top >= minimum
                } else {
                    prev.is_some_and(|d| d >= minimum)
                },
            ),
        };
        let crossed = if name == "it" {
            let mut iter = implicit.iter().rev();
            let mut top = iter.next();
            if top.is_some_and(|(_, p)| *p == start && start.is_some()) {
                top = iter.next();
            }
            top.is_some_and(|(d, _)| binder_depth.is_none_or(|b| *d > b))
        } else {
            false
        };
        let init = start.is_some_and(|p| {
            matches!(
                specs[p.index()].kind,
                ProcedureKind::Lambda | ProcedureKind::Initializer
            )
        });
        let lookup = ScopeLookupResult {
            binder: found.map(|(_, b)| b),
            saw_own_undecided: own,
            saw_enclosing_undecided: enclosing,
            crossed_implicit_it: crossed,
            class_initializer_context: init
                && !non_init
                    .last()
                    .is_some_and(|&d| binder_depth.is_none_or(|b| d > b)),
        };
        #[cfg(test)]
        if CHECK_RESOLUTION.with(std::cell::Cell::get) {
            let mut reference_stats = LexicalScopeStats::new();
            let reference = resolve_in_scope_reference(
                table,
                specs,
                frame.id,
                start,
                name,
                pos,
                inventory,
                cancellation,
                &mut reference_stats,
            )?;
            assert_eq!(
                lookup, reference,
                "scope {:?}, name {name}, position {pos}",
                frame.id
            );
        }
        match event {
            ResolutionEvent::Read(i) => read_results[i] = Some(lookup),
            ResolutionEvent::Write(i) => write_results[i] = Some(lookup),
            ResolutionEvent::Child(_) => unreachable!(),
        }
    }
    Ok((read_results, write_results))
}

/// Inventory locals and formals captured by a directly nested callable, and
/// attribute nested writes against the same parent-linked lexical scope table.
/// A mutable local needs one shared cell in its owner and a capture location in
/// the child.
#[allow(clippy::too_many_arguments)]
fn populate_lexical_capture_specs<'tree>(
    specs: &mut [ProcedureSpec<'tree>],
    scope_table: &LexicalScopeTable<'tree>,
    read_sites: &[ReadSite<'tree>],
    write_sites: &[WriteSite<'tree>],
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
    #[cfg(test)] stats: &mut LexicalScopeStats,
) -> Result<(), KotlinInventoryPrepassStop> {
    let mut captures = vec![Vec::<LexicalCaptureSpec<'tree>>::new(); specs.len()];
    let mut mutable_capture_declarations = HashSet::<(ProcedureId, usize)>::default();
    let mut ancestor_capture_gaps = vec![Vec::<CaptureGapReason>::new(); specs.len()];
    let mut capture_scope_gaps = vec![false; specs.len()];
    let mut writes_unmodeled_mutable_local = vec![false; specs.len()];
    let mut transitive_shared = vec![Vec::new(); specs.len()];
    let mut published_captures = HashSet::<(ProcedureId, usize)>::default();

    let (read_results, write_results) = resolve_capture_sites(
        scope_table,
        specs,
        read_sites,
        write_sites,
        inventory,
        cancellation,
        #[cfg(test)]
        stats,
    )?;

    for (site, lookup) in read_sites.iter().zip(read_results) {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        let child = &specs[site.procedure.index()];
        let Some(parent) = child.lexical_parent else {
            continue;
        };
        let lookup = lookup.expect("relevant read resolved");

        let Some(binder) = lookup.binder else {
            if lookup.crossed_implicit_it {
                ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::ImplicitIt);
            }
            if lookup.saw_enclosing_undecided {
                capture_scope_gaps[child.id.index()] = true;
            }
            continue;
        };

        match binder.kind {
            ScopedBinderKind::Local { owner_proc, .. }
            | ScopedBinderKind::Formal { owner_proc, .. }
                if owner_proc == Some(child.id) =>
            {
                // Resolved to a binder owned by `child` itself; not a capture.
                continue;
            }
            ScopedBinderKind::ClassScope => {
                if lookup.class_initializer_context {
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::ClassScope);
                }
                if lookup.saw_enclosing_undecided {
                    capture_scope_gaps[child.id.index()] = true;
                }
                continue;
            }
            ScopedBinderKind::Local {
                owner_proc: None, ..
            }
            | ScopedBinderKind::Formal {
                owner_proc: None, ..
            } => {
                ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::OutsideBody);
                continue;
            }
            ScopedBinderKind::Local {
                owner_proc: Some(owner),
                mutable,
                delegated,
            } => {
                if !inside_procedure_body_range(
                    child.callable.start_byte(),
                    specs[owner.index()].body,
                ) {
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::OutsideBody);
                    continue;
                }
                if lookup.saw_own_undecided || lookup.saw_enclosing_undecided {
                    capture_scope_gaps[child.id.index()] = true;
                }
                if lookup.crossed_implicit_it {
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::ImplicitIt);
                }
                let self_implicit_it = site.name == "it" && child.implicit_it;
                let unpublished = owner != parent || self_implicit_it;
                if unpublished {
                    for (applies, reason) in [
                        (self_implicit_it, CaptureGapReason::ImplicitIt),
                        (owner != parent, CaptureGapReason::RelayedLocal),
                    ] {
                        if applies {
                            ancestor_capture_gaps[owner.index()].push(reason);
                            ancestor_capture_gaps[child.id.index()].push(reason);
                        }
                    }
                    if mutable {
                        transitive_shared[owner.index()]
                            .push((binder.name, binder.declaration_start));
                    }
                    continue;
                }
                if published_captures.insert((child.id, binder.declaration_start)) {
                    captures[child.id.index()].push(LexicalCaptureSpec {
                        name: binder.name,
                        declaration_start: binder.declaration_start,
                        reference: site.reference,
                        mutable,
                        delegated,
                        formal: false,
                    });
                }
                if mutable {
                    mutable_capture_declarations.insert((child.id, binder.declaration_start));
                }
            }
            ScopedBinderKind::Formal {
                owner_proc: Some(owner),
                owner_callable_id,
                unsupported,
            } => {
                if !inside_procedure_body_range(
                    child.callable.start_byte(),
                    specs[owner.index()].body,
                ) {
                    if owner_callable_id == specs[owner.index()].callable.id() {
                        ancestor_capture_gaps[owner.index()].push(CaptureGapReason::OutsideBody);
                    }
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::OutsideBody);
                    continue;
                }
                if lookup.saw_own_undecided || lookup.saw_enclosing_undecided {
                    capture_scope_gaps[child.id.index()] = true;
                }
                if lookup.crossed_implicit_it {
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::ImplicitIt);
                }
                let self_implicit_it = site.name == "it" && child.implicit_it;
                let unpublished = unsupported || owner != parent || self_implicit_it;
                if unpublished {
                    for (applies, reason) in [
                        (unsupported, CaptureGapReason::DestructuredBinder),
                        (self_implicit_it, CaptureGapReason::ImplicitIt),
                        (owner != parent, CaptureGapReason::RelayedFormal),
                    ] {
                        if applies {
                            ancestor_capture_gaps[owner.index()].push(reason);
                            ancestor_capture_gaps[child.id.index()].push(reason);
                        }
                    }
                    continue;
                }
                if published_captures.insert((child.id, binder.declaration_start)) {
                    captures[child.id.index()].push(LexicalCaptureSpec {
                        name: binder.name,
                        declaration_start: binder.declaration_start,
                        reference: site.reference,
                        mutable: false,
                        delegated: false,
                        formal: true,
                    });
                }
            }
        }
    }

    let mut writes_by_proc = vec![Vec::new(); specs.len()];
    let mut any_nonlocal = false;
    for (site, lookup) in write_sites.iter().zip(write_results) {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        let Some(desc) = site.enclosing_procedure else {
            continue;
        };
        let Some(lookup) = lookup else {
            continue;
        };
        let Some(binder) = lookup.binder else {
            continue;
        };
        let ScopedBinderKind::Local {
            owner_proc: Some(owner),
            mutable: true,
            ..
        } = binder.kind
        else {
            continue;
        };
        if desc == owner {
            if site.body_procedure != Some(owner)
                && inside_procedure_body_range(site.pos, specs[owner.index()].body)
            {
                ancestor_capture_gaps[owner.index()].push(CaptureGapReason::UnmodeledNestedWrite);
            }
        } else {
            writes_by_proc[desc.index()].push((site, owner, binder, lookup));
            any_nonlocal = true;
        }
    }
    if any_nonlocal {
        let mut children = vec![Vec::new(); specs.len()];
        let mut roots = Vec::new();
        for spec in specs.iter() {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            if let Some(parent) = spec.lexical_parent {
                children[parent.index()].push(spec.id);
            } else {
                roots.push(spec.id);
            }
        }
        let mut depth_of = vec![None; specs.len()];
        let mut active_path = Vec::new();
        let mut walk: Vec<_> = roots.into_iter().rev().map(|p| (p, false)).collect();
        while let Some((proc, exit)) = walk.pop() {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            if exit {
                depth_of[proc.index()] = None;
                active_path.pop();
                continue;
            }
            #[cfg(test)]
            {
                stats.procedure_steps += 1;
            }
            depth_of[proc.index()] = Some(active_path.len());
            active_path.push(proc);
            for (site, owner, binder, lookup) in &writes_by_proc[proc.index()] {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                let Some(owner_depth) = depth_of[owner.index()] else {
                    continue;
                };
                debug_assert_eq!(active_path[owner_depth], *owner);
                let direct = active_path[owner_depth + 1];
                let in_direct_body = site.body_procedure == Some(direct);
                let modeled = !(lookup.saw_own_undecided || lookup.saw_enclosing_undecided)
                    && matches!(site.kind, WriteSiteKind::Plain)
                    && proc == direct
                    && in_direct_body
                    && mutable_capture_declarations.contains(&(direct, binder.declaration_start));
                if modeled {
                    continue;
                }
                if matches!(
                    specs[direct.index()].callable.kind(),
                    "lambda_literal" | "anonymous_function"
                ) {
                    writes_unmodeled_mutable_local[direct.index()] = true;
                } else if !in_direct_body {
                    ancestor_capture_gaps[owner.index()]
                        .push(CaptureGapReason::UnmodeledNestedWrite);
                }
            }
            walk.push((proc, true));
            for &child in children[proc.index()].iter().rev() {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                walk.push((child, false));
            }
        }
    }

    let mut shared = transitive_shared;
    for child in specs.iter() {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        if let Some(parent) = child.lexical_parent {
            for capture in &captures[child.id.index()] {
                charge_kotlin_inventory_prepass(inventory, cancellation)?;
                if capture.mutable {
                    shared[parent.index()].push((capture.name, capture.declaration_start));
                }
            }
        }
    }
    for (spec, (((mut captures, mut shared), mut ancestor_gaps), scope_gap)) in
        specs.iter_mut().zip(
            captures
                .into_iter()
                .zip(shared)
                .zip(ancestor_capture_gaps)
                .zip(capture_scope_gaps),
        )
    {
        charge_kotlin_inventory_prepass(inventory, cancellation)?;
        captures.sort_by_key(|capture| capture.declaration_start);
        shared.sort_unstable_by_key(|(_, declaration_start)| *declaration_start);
        shared.dedup_by_key(|(_, declaration_start)| *declaration_start);
        spec.captures = captures.into_boxed_slice();
        spec.shared_bindings = shared.into_boxed_slice();
        ancestor_gaps.sort_unstable();
        ancestor_gaps.dedup();
        spec.ancestor_capture_gaps = ancestor_gaps.into_boxed_slice();
        spec.capture_scope_gap = scope_gap;
        spec.writes_unmodeled_mutable_local = writes_unmodeled_mutable_local[spec.id.index()];
    }
    Ok(())
}

/// The class names this file declares that a bare call can construct.
///
/// Kotlin has no `new`: `Box(input)` is spelled exactly like a function call,
/// so nothing in the call's own syntax says whether it allocates. Without
/// whole-program resolution the constructions this adapter can *prove* are the
/// ones naming a class declared in the same file; every other call stays an
/// ordinary call site whose target the shared dispatch oracle resolves, rather
/// than being guessed at from the callee's spelling.
///
/// Interfaces are excluded because they are not constructible, and `object`
/// declarations because their name denotes the singleton rather than a
/// constructor.
pub(in crate::analyzer::kotlin::semantic) fn collect_constructible_types(
    prepared: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Result<HashSet<Box<str>>, LoweringCancelled> {
    let source = prepared.source();
    let mut names = HashSet::default();
    try_walk_named_tree_preorder(prepared.tree().root_node(), true, |node| {
        if cancellation.is_cancelled() {
            return Err(LoweringCancelled);
        }
        if node.kind() == "class_declaration"
            && !has_token(node, "interface")
            && let Some(name) = declaration_container_name(source, node)
        {
            names.insert(name);
        }
        Ok(WalkControl::Continue)
    })?;
    Ok(names)
}

struct CallableShape<'tree> {
    kind: ProcedureKind,
    segment_kind: DeclarationSegmentKind,
    body: ProcedureBody<'tree>,
    properties: ProcedureProperties,
    is_suspend: bool,
    delegated: bool,
}

/// Classify one node as a Kotlin callable with its own executable body.
///
/// `inside_procedure` distinguishes a local `fun` from a member or top-level
/// one; the declaration site (a type body or the file) distinguishes a property
/// initializer, getter, or setter from an ordinary local statement that reuses
/// the same grammar node.
fn callable_shape<'tree>(
    node: Node<'tree>,
    inside_procedure: bool,
    children: &[Node<'tree>],
    named: &[Node<'tree>],
    delegate_expr: Option<Node<'tree>>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<Option<CallableShape<'tree>>, KotlinInventoryPrepassStop> {
    let child_of = |kind: &str| named.iter().copied().find(|child| child.kind() == kind);
    // An accessor answers for the property that owns it, which the grammar
    // nests either inside the `property_declaration` or beside it.
    let declaration = match node.kind() {
        "getter" | "setter" => accessor_property(node).unwrap_or(node),
        _ => node,
    };
    let is_file_level = declaration
        .parent()
        .is_some_and(|parent| parent.kind() == "source_file");
    let (kind, segment_kind, body) = match node.kind() {
        "function_declaration" => {
            let Some(function_body) = child_of("function_body") else {
                return Ok(None);
            };
            let body = body_from_function_body(function_body, inventory, cancellation)?;
            let (kind, segment_kind) = if inside_procedure && !is_declaration_site(node) {
                (
                    ProcedureKind::LocalFunction,
                    DeclarationSegmentKind::Function,
                )
            } else if is_file_level {
                (ProcedureKind::Function, DeclarationSegmentKind::Function)
            } else {
                (ProcedureKind::Method, DeclarationSegmentKind::Method)
            };
            (kind, segment_kind, body)
        }
        "secondary_constructor" => (
            ProcedureKind::Constructor,
            DeclarationSegmentKind::Constructor,
            child_of("statements").map_or(ProcedureBody::Empty(node), ProcedureBody::Statements),
        ),
        "anonymous_initializer" => (
            ProcedureKind::Initializer,
            DeclarationSegmentKind::Initializer,
            child_of("statements").map_or(ProcedureBody::Empty(node), ProcedureBody::Statements),
        ),
        "property_declaration" if is_declaration_site(node) => {
            let Some(value) = delegate_expr.or_else(|| {
                brokk_bifrost_jvm::kotlin::syntax::kotlin_property_initializer(
                    named.iter().copied(),
                )
            }) else {
                return Ok(None);
            };
            (
                ProcedureKind::Initializer,
                DeclarationSegmentKind::Initializer,
                ProcedureBody::Expression(value),
            )
        }
        "getter" | "setter" => {
            let Some(function_body) = child_of("function_body") else {
                return Ok(None);
            };
            let body = body_from_function_body(function_body, inventory, cancellation)?;
            (
                ProcedureKind::Accessor,
                DeclarationSegmentKind::Method,
                body,
            )
        }
        "lambda_literal" => (
            ProcedureKind::Lambda,
            DeclarationSegmentKind::Lambda,
            child_of("statements").map_or(ProcedureBody::Empty(node), ProcedureBody::Statements),
        ),
        "anonymous_function" => {
            let Some(function_body) = child_of("function_body") else {
                return Ok(None);
            };
            let body = body_from_function_body(function_body, inventory, cancellation)?;
            (
                ProcedureKind::Lambda,
                DeclarationSegmentKind::AnonymousCallable,
                body,
            )
        }
        // A primary-constructor parameter default is executable syntax with no
        // body node of its own: it runs once per construction that omits the
        // argument. Giving it an `Initializer` procedure is what lets the
        // expression — and any call inside it — be lowered at all; when it runs
        // relative to property initializers and `init` blocks stays a
        // procedure-scoped gap, the same one every Kotlin initializer carries.
        "class_parameter" => {
            let Some(default) = class_parameter_default_child(children) else {
                return Ok(None);
            };
            (
                ProcedureKind::Initializer,
                DeclarationSegmentKind::Initializer,
                ProcedureBody::Expression(default),
            )
        }
        "enum_entry" => {
            let Some(arguments) = child_of("value_arguments") else {
                return Ok(None);
            };
            (
                ProcedureKind::Initializer,
                DeclarationSegmentKind::Initializer,
                ProcedureBody::Statement(arguments),
            )
        }
        _ => return Ok(None),
    };

    // Only file-level functions and file-level property initializers execute
    // without a receiver. A `companion object` or `object` member still has
    // one: its singleton instance.
    let is_static = is_file_level
        && matches!(
            kind,
            ProcedureKind::Function | ProcedureKind::Initializer | ProcedureKind::Accessor
        );
    let is_suspend = has_modifier(node, "suspend");
    let delegated = node.kind() == "property_declaration" && delegate_expr.is_some();
    Ok(Some(CallableShape {
        kind,
        segment_kind,
        body,
        properties: ProcedureProperties {
            // `suspend` is a modifier on an ordinary immediate call: the body
            // begins executing at the call. The continuation-passing rewrite is
            // compiler-generated and is reported as a procedure-scoped gap
            // rather than by claiming Rust's deferred-invocation semantics.
            is_async: false,
            is_generator: false,
            is_static,
            is_synthetic: false,
            invocation: ProcedureInvocationKind::Immediate,
            dispatch_extensibility: dispatch_extensibility(node, kind, is_static),
            call_boundary: ProcedureCallBoundary::Direct,
            receiver_binding: Default::default(),
            construction_return: if kind == ProcedureKind::Constructor {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::PreservesAllocation
            } else {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation
            },
        },
        is_suspend,
        delegated,
    }))
}

fn body_from_function_body<'tree>(
    function_body: Node<'tree>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<ProcedureBody<'tree>, KotlinInventoryPrepassStop> {
    let child = inventory_children(function_body, inventory, cancellation)?
        .into_iter()
        .find(|child| child.is_named() && !is_comment_kind(child.kind()));
    Ok(match child {
        Some(child) if child.kind() == "statements" => ProcedureBody::Statements(child),
        Some(child) => ProcedureBody::Expression(child),
        None => ProcedureBody::Empty(function_body),
    })
}

/// Kotlin inverts Java's default: classes and members are final unless opened.
///
/// Compiler plugins that open annotated classes (all-open, kotlin-spring) are
/// not modeled; certifying their build configuration is #17480.
fn dispatch_extensibility(
    node: Node<'_>,
    kind: ProcedureKind,
    is_static: bool,
) -> DispatchExtensibility {
    if is_static
        || matches!(
            kind,
            ProcedureKind::Constructor
                | ProcedureKind::Lambda
                | ProcedureKind::LocalFunction
                | ProcedureKind::Initializer
        )
    {
        return DispatchExtensibility::Closed;
    }
    // An accessor's own `private` (`private set`) rules out overriding even
    // when the property itself is visible and overridable.
    if kind == ProcedureKind::Accessor && has_modifier(node, "private") {
        return DispatchExtensibility::Closed;
    }
    // Accessors otherwise inherit the property's declaration modifiers.
    let member = if kind == ProcedureKind::Accessor {
        accessor_property(node).unwrap_or(node)
    } else {
        node
    };
    // An enum entry body is a distinct, final owner, even though the nearest
    // class declaration is the enum class itself.
    let mut parent = member.parent();
    let mut owner = None;
    while let Some(current) = parent {
        if matches!(
            current.kind(),
            "enum_entry"
                | "class_declaration"
                | "object_declaration"
                | "companion_object"
                | "object_literal"
        ) {
            owner = Some(current);
            break;
        }
        if current.kind() == "source_file" {
            break;
        }
        parent = current.parent();
    }
    if has_modifier(member, "expect") || owner.is_some_and(|o| has_modifier(o, "expect")) {
        return DispatchExtensibility::Open;
    }
    if has_modifier(member, "private") || has_modifier(member, "final") {
        return DispatchExtensibility::Closed;
    }
    if let Some(owner) = owner {
        let owner_kind = kotlin_class_like_kind(owner);
        if owner_kind == Some(KotlinClassLikeKind::Interface) {
            return DispatchExtensibility::Open;
        }
        if has_modifier(member, "open") || has_modifier(member, "abstract") {
            return DispatchExtensibility::Open;
        }
        if has_modifier(member, "override") {
            // An enum entry body may override its enum class's override again.
            return if type_admits_overrides(owner) || owner_kind == Some(KotlinClassLikeKind::Enum)
            {
                DispatchExtensibility::Open
            } else {
                DispatchExtensibility::Closed
            };
        }
    }
    DispatchExtensibility::Closed
}

fn callable_name(source: &str, node: Node<'_>, kind: ProcedureKind) -> Option<Box<str>> {
    match node.kind() {
        "function_declaration" | "enum_entry" | "class_parameter" => {
            child_of_kind(node, "simple_identifier")
                .and_then(|name| nonempty_node_text(source, name))
                .map(Box::<str>::from)
        }
        "property_declaration" => binding_node(node)
            .and_then(|binding| binding_names(binding).first().copied())
            .and_then(|name| nonempty_node_text(source, name))
            .map(Box::<str>::from),
        "getter" => Some(Box::<str>::from("get")),
        "setter" => Some(Box::<str>::from("set")),
        "secondary_constructor" => enclosing_type_declaration(node)
            .and_then(|owner| declaration_container_name(source, owner)),
        "lambda_literal" | "anonymous_function" => enclosing_property_name(source, node),
        _ => {
            let _ = kind;
            None
        }
    }
}

/// The property a callable literal initializes, so `val handler = { … }` names
/// its lambda rather than leaving it anonymous.
fn enclosing_property_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let parent = node
        .parent()
        .filter(|parent| parent.kind() == "property_declaration")?;
    if property_initializer(parent).is_none_or(|value| value.id() != node.id()) {
        return None;
    }
    binding_node(parent)
        .and_then(|binding| binding_names(binding).first().copied())
        .and_then(|name| nonempty_node_text(source, name))
        .map(Box::<str>::from)
}
