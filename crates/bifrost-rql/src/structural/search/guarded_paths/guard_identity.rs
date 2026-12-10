//! Whether an acquisition call yields an RAII guard.
//!
//! A method named `lock` or `borrow` proves nothing: `fn lock(&self) -> bool`
//! is not a guard. An acquisition is a guard only on positive evidence from
//! the dispatch authority: the callee is a known lock or cell type, or the
//! workspace callee returns a type with an explicit `Drop` implementation. A
//! callee proven to return a value that cannot be a guard is not an
//! acquisition at all. Anything else stays unresolved and is never `Proven`.

use super::analysis::ProcedureAnalysis;
use super::held::Extraction;
use super::*;
use crate::analyzer::semantic::{CallSiteId, DispatchBoundaryKind, IcfgProvider, ProofStatus};
use brokk_bifrost_rust::ownership::RustOwnershipIndex;
use tree_sitter::Node;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GuardIdentity {
    /// Positive proof that the acquired value is an RAII guard.
    Guard,
    /// The callee is proven to return something that is not a guard.
    NotGuard,
    /// The callee returns a `Result` or `Option` that the acquisition did not
    /// extract, so the binding holds a guard only on its `Ok` or `Some` path.
    Fallible,
    /// The callee or its return type could not be resolved.
    Unknown(String),
}

/// Standard lock types, as canonical paths. Their acquisitions return a
/// `Result`.
const STANDARD_LOCKS: &[&[&str]] = &[&["std", "sync", "Mutex"], &["std", "sync", "RwLock"]];

/// Standard pointer types that hold a lock by reference count.
const STANDARD_POINTERS: &[&[&str]] = &[
    &["std", "sync", "Arc"],
    &["alloc", "sync", "Arc"],
    &["std", "rc", "Rc"],
    &["alloc", "rc", "Rc"],
];

/// Standard cell types. `borrow` and `borrow_mut` return a guard directly.
const STANDARD_CELLS: &[&[&str]] = &[&["std", "cell", "RefCell"], &["core", "cell", "RefCell"]];

/// The cell methods that return their guard without a `Result`.
const INFALLIBLE_CELL_METHODS: &[&str] = &["borrow", "borrow_mut"];

/// What the receiver's declared type proves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiverType {
    Mutex,
    RwLock,
    Cell,
}

/// Owners an external dispatch boundary may name for a known lock type.
const LOCK_OWNERS: &[&str] = &[
    "std::sync::Mutex",
    "std::sync::RwLock",
    "parking_lot::Mutex",
    "parking_lot::RwLock",
    "tokio::sync::Mutex",
    "tokio::sync::RwLock",
    "std::cell::RefCell",
    "core::cell::RefCell",
];

pub(super) const OWNERSHIP_WORK_LIMIT: usize = 100_000;

/// Resolve the identity of one acquisition call through the ICFG provider.
pub(super) fn resolve(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    provider: &crate::analyzer::semantic::WorkspaceIcfgProvider<'_>,
    procedure: &SemanticProcedureValue,
    analysis: &ProcedureAnalysis<'_>,
    call: CallSiteId,
    extracted: Extraction,
) -> GuardIdentity {
    let outcome = semantic
        .with_semantic_request(|request| provider.call_transfers(&procedure.handle, call, request));
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            return receiver_identity(analyzer, analysis, call, extracted).unwrap_or_else(
                |reason| GuardIdentity::Unknown(format!("dispatch failed: {error}; {reason}")),
            );
        }
    };
    let Some(set) = outcome.available_value() else {
        return receiver_identity(analyzer, analysis, call, extracted).unwrap_or_else(|reason| {
            GuardIdentity::Unknown(format!("dispatch is {}; {reason}", outcome.label()))
        });
    };
    if set.transfers.is_empty() {
        // No workspace body: a known external lock identifies itself, or the
        // receiver's declared type does.
        for boundary in set.boundaries.iter() {
            if let DispatchBoundaryKind::External(_) = boundary.dispatch.kind
                && let Some(identity) = boundary.dispatch.external_callee_identity.as_ref()
                && LOCK_OWNERS.contains(&identity.owner_fqn())
            {
                let owner = identity.owner_fqn();
                let method = super::held::method_name(analysis, call);
                let extracted = match extracted {
                    Extraction::None => false,
                    Extraction::Panicking => true,
                    Extraction::PoisonRecovery => {
                        if !std_poisoning_method(owner, method) {
                            return GuardIdentity::Fallible;
                        }
                        true
                    }
                };
                return external_lock_identity(owner, method, extracted);
            }
        }
        return receiver_identity(analyzer, analysis, call, extracted)
            .unwrap_or_else(|reason| GuardIdentity::Unknown(reason.to_owned()));
    }
    // A workspace error's into_inner may return a different guard.
    if extracted == Extraction::PoisonRecovery {
        return GuardIdentity::Fallible;
    }
    // A workspace callee decides the identity; its receiver's spelling never does.
    let [transfer] = set.transfers.as_ref() else {
        return GuardIdentity::Unknown("the call has more than one possible target".to_owned());
    };
    if !matches!(transfer.proof, ProofStatus::Proven) || !set.boundaries.is_empty() {
        return GuardIdentity::Unknown("the call target is unproven".to_owned());
    }
    let callee = transfer.callee.clone();
    let Some(value) = semantic.procedure_value_of_handle(&callee) else {
        return GuardIdentity::Unknown("the callee's semantic artifact is unavailable".to_owned());
    };
    // The acquisition recognizer accepts one extractor (`unwrap`, `expect`,
    // `unwrap_or_else(|e| e.into_inner())`) applied directly to the lock call,
    // so an acquisition extracts one layer or none.
    return_type_identity(
        analyzer,
        &value,
        usize::from(extracted == Extraction::Panicking),
    )
}

/// What the receiver's declared standard type proves about the acquisition.
fn receiver_identity(
    analyzer: &dyn IAnalyzer,
    analysis: &ProcedureAnalysis<'_>,
    call: CallSiteId,
    extracted: Extraction,
) -> Result<GuardIdentity, &'static str> {
    let receiver = receiver_standard_type(analyzer, analysis, call)?;
    let method = super::held::method_name(analysis, call);
    let is_acquisition = match receiver {
        ReceiverType::Mutex => matches!(method, Some("lock" | "try_lock")),
        ReceiverType::RwLock => matches!(method, Some("read" | "write" | "try_read" | "try_write")),
        ReceiverType::Cell => matches!(
            method,
            Some("borrow" | "borrow_mut" | "try_borrow" | "try_borrow_mut")
        ),
    };
    if !is_acquisition {
        return Err("the acquisition method is not supported by the receiver's standard type");
    }
    if extracted == Extraction::PoisonRecovery {
        let owner = match receiver {
            ReceiverType::Mutex => "std::sync::Mutex",
            ReceiverType::RwLock => "std::sync::RwLock",
            ReceiverType::Cell => "std::cell::RefCell",
        };
        return Ok(if std_poisoning_method(owner, method) {
            GuardIdentity::Guard
        } else {
            GuardIdentity::Fallible
        });
    }
    match receiver {
        // An extractor (`unwrap`, `expect`, ...) turns either result into the guard.
        _ if extracted == Extraction::Panicking => Ok(GuardIdentity::Guard),
        ReceiverType::Cell
            if method.is_some_and(|name| INFALLIBLE_CELL_METHODS.contains(&name)) =>
        {
            Ok(GuardIdentity::Guard)
        }
        // `try_borrow` and every lock acquisition return a `Result`.
        _ => Ok(GuardIdentity::Fallible),
    }
}

/// These methods return LockResult, whose error owns the poisoned guard.
/// The try methods return TryLockError and do not offer this extraction.
fn std_poisoning_method(owner: &str, method: Option<&str>) -> bool {
    matches!(
        (owner, method),
        ("std::sync::Mutex", Some("lock")) | ("std::sync::RwLock", Some("read" | "write"))
    )
}

/// What an acquisition on a known external lock owner returns. Async locks
/// return a future; fallible methods return a `Result` that only an extractor
/// turns into the guard; only the infallible synchronous methods return the
/// guard directly.
pub(super) fn external_lock_identity(
    owner: &str,
    method: Option<&str>,
    extracted: bool,
) -> GuardIdentity {
    if owner.starts_with("tokio::") {
        return GuardIdentity::Fallible;
    }
    let infallible: &[&str] = match owner {
        "std::cell::RefCell" | "core::cell::RefCell" => INFALLIBLE_CELL_METHODS,
        "parking_lot::Mutex" | "parking_lot::RwLock" => {
            &["lock", "read", "write", "lock_arc", "read_arc", "write_arc"]
        }
        _ => &[],
    };
    if extracted || method.is_some_and(|name| infallible.contains(&name)) {
        GuardIdentity::Guard
    } else {
        GuardIdentity::Fallible
    }
}

/// Strip `Result<T, _>` and `Option<T>` to the value an unwrap yields, and
/// count the layers removed.
fn peel<'t>(source: &str, mut node: Node<'t>) -> (Node<'t>, usize) {
    let mut layers = 0;
    for _ in 0..4 {
        if node.kind() != "generic_type" {
            break;
        }
        let Some(name) = node.child_by_field_name("type") else {
            break;
        };
        let name = match name.kind() {
            "scoped_type_identifier" => name.child_by_field_name("name"),
            _ => Some(name),
        };
        let wrapper = name.and_then(|name| source.get(name.byte_range()));
        let Some(first) = node
            .child_by_field_name("type_arguments")
            .and_then(|arguments| arguments.named_child(0))
        else {
            break;
        };
        if !matches!(wrapper, Some("Result" | "Option")) {
            break;
        }
        node = first;
        layers += 1;
    }
    (node, layers)
}

fn return_type_identity(
    analyzer: &dyn IAnalyzer,
    callee: &SemanticProcedureValue,
    extractions: usize,
) -> GuardIdentity {
    let Ok(syntax) = super::super::language_rules::selected_syntax(
        analyzer,
        callee.file(),
        callee.source_text(),
    ) else {
        return GuardIdentity::Unknown("the callee's syntax is unavailable".to_owned());
    };
    let source = callee.source_text();
    let span = callee.byte_span();
    let Some(mut function) = syntax
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
    else {
        return GuardIdentity::Unknown("the callee has no syntax node".to_owned());
    };
    while function.kind() != "function_item" {
        let Some(parent) = function.parent() else {
            return GuardIdentity::Unknown("the callee is not a function item".to_owned());
        };
        function = parent;
    }
    let Some(returned) = function.child_by_field_name("return_type") else {
        // A unit return holds nothing.
        return GuardIdentity::NotGuard;
    };
    let (target, layers) = peel(source, returned);
    let index = match RustOwnershipIndex::build(
        syntax.tree().root_node(),
        source,
        OWNERSHIP_WORK_LIMIT,
        |_| Ok::<(), ()>(()),
    ) {
        Ok(index) => index,
        Err(()) => return GuardIdentity::Unknown("the callee's ownership index failed".to_owned()),
    };
    let inner_cannot_drop = index.classify_type(target).is_definitely_non_dropping();
    // Unless the acquisition removed every `Result` and `Option` layer, the
    // binding holds a wrapper: a `Result<Option<Guard>, E>` extracted once
    // binds an `Option<Guard>`. Such a binding holds nothing only when no
    // value it can carry has drop glue: the innermost type and the error type
    // of every unextracted `Result` layer.
    if layers > extractions {
        // `peel` recognizes the wrappers by name only (#16190), so the whole
        // declared type must also be free of drop glue: a workspace type named
        // `Option` with its own `Drop` impl is itself an RAII guard.
        if inner_cannot_drop
            && unextracted_errors_cannot_drop(source, &index, returned, extractions, layers)
            && index.classify_type(returned).is_definitely_non_dropping()
        {
            return GuardIdentity::NotGuard;
        }
        return GuardIdentity::Fallible;
    }
    if inner_cannot_drop {
        return GuardIdentity::NotGuard;
    }
    match index.drop_impl_method_for_type(target) {
        Ok(Some(_)) => GuardIdentity::Guard,
        Ok(None) => GuardIdentity::NotGuard,
        Err(reason) => GuardIdentity::Unknown(format!(
            "the returned type's Drop implementation is unresolved: {reason:?}"
        )),
    }
}

/// Whether the error type of every `Result` layer below the first
/// `extractions` layers of `returned` is definitely free of drop glue.
fn unextracted_errors_cannot_drop(
    source: &str,
    index: &RustOwnershipIndex,
    returned: Node<'_>,
    extractions: usize,
    layers: usize,
) -> bool {
    let mut node = returned;
    for layer in 0..layers {
        let Some(arguments) = node.child_by_field_name("type_arguments") else {
            return false;
        };
        let name = node
            .child_by_field_name("type")
            .and_then(|name| match name.kind() {
                "scoped_type_identifier" => name.child_by_field_name("name"),
                _ => Some(name),
            });
        let wrapper = name.and_then(|name| source.get(name.byte_range()));
        if layer >= extractions && wrapper == Some("Result") {
            let Some(error) = arguments.named_child(1) else {
                return false;
            };
            if !index.classify_type(error).is_definitely_non_dropping() {
                return false;
            }
        }
        let Some(first) = arguments.named_child(0) else {
            return false;
        };
        node = first;
    }
    true
}

/// The declared type node of the value a method is called on: a struct field
/// the receiver was loaded from, or a parameter.
fn receiver_type_site(
    analyzer: &dyn IAnalyzer,
    analysis: &ProcedureAnalysis<'_>,
    call: CallSiteId,
) -> Result<
    (ProjectFile, String, std::ops::Range<usize>, bool),
    brokk_bifrost_analysis::analyzer::i_analyzer::RustFieldDeclarationRefusal,
> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::RustFieldDeclarationRefusal;
    let mut refusal = RustFieldDeclarationRefusal::NotFound;
    let result = (|| -> Option<_> {
        use crate::analyzer::semantic::{MemoryLocationKind, SemanticEffect, SemanticValueKind};
        let sem = analysis.sem;
        let receiver = sem.call_site(call)?.receiver?;
        let loaded = sem
            .points()
            .iter()
            .flat_map(|point| point.events.iter())
            .find_map(|event| match &event.effect {
                SemanticEffect::MemoryLoad {
                    location, result, ..
                } if *result == receiver => Some(*location),
                _ => None,
            });
        if let Some(location) = loaded {
            let MemoryLocationKind::Field { .. } = &sem.memory_location(location)?.kind else {
                return None;
            };
            let receiver_span = analysis.span_of(sem.value(receiver)?.source);
            let (file, span) = analyzer
                .rust_field_receiver_declaration(
                    analyzer,
                    analysis.procedure.file(),
                    analysis
                        .procedure
                        .handle
                        .artifact()
                        .key()
                        .revision()
                        .content(),
                    receiver_span,
                )
                .map_err(|error| {
                    refusal = error;
                })
                .ok()?;
            if file.rel_path()
                == std::path::Path::new(crate::analyzer::semantic::RUST_FIELD_MEMBER_PATH)
            {
                return None;
            }
            let source = analyzer.indexed_source(&file).or_else(|| {
                refusal = RustFieldDeclarationRefusal::Unavailable;
                None
            })?;
            return Some((file, source, span, true));
        }
        let binding = analysis.root_binding(receiver)?;
        let value = sem.value(binding)?;
        if !matches!(
            value.kind,
            SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
        ) {
            return None;
        }
        Some((
            analysis.procedure.file().clone(),
            analysis.procedure.source_text().to_owned(),
            analysis.span_of(value.source),
            false,
        ))
    })();
    result.ok_or(refusal)
}

/// Whether the receiver's declared type is a standard lock or cell, proven
/// by the structured path of its type node.
fn receiver_standard_type(
    analyzer: &dyn IAnalyzer,
    analysis: &ProcedureAnalysis<'_>,
    call: CallSiteId,
) -> Result<ReceiverType, &'static str> {
    const MISSING: &str = "the receiver's declared type was not found";
    const REFUSED: &str = "the std-path proof was refused";
    const STOPPED: &str =
        "the receiver field declaration walk stopped on its work budget, deadline, or cancellation";
    const UNAVAILABLE: &str = "the receiver field declaration lookup stopped on its work budget, deadline, or cancellation, or could not read its input";
    use brokk_bifrost_analysis::analyzer::i_analyzer::RustFieldDeclarationRefusal;
    let (file, source, span, field) =
        receiver_type_site(analyzer, analysis, call).map_err(|reason| match reason {
            RustFieldDeclarationRefusal::NotFound => MISSING,
            RustFieldDeclarationRefusal::Incomplete => {
                "field declaration incomplete: the owner's declarations could not be read completely"
            }
            RustFieldDeclarationRefusal::Unavailable => {
                analyzer.mark_execution_dependent();
                UNAVAILABLE
            }
        })?;
    let Ok(syntax) = super::super::language_rules::selected_syntax(analyzer, &file, &source) else {
        return Err(MISSING);
    };
    let mut node = syntax
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
        .ok_or(MISSING)?;
    let mut declared = if field {
        let cancellation = analyzer.active_query_cancellation();
        let mut remaining = OWNERSHIP_WORK_LIMIT;
        let mut charge = |amount: usize| {
            if remaining < amount
                || cancellation
                    .as_ref()
                    .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                analyzer.mark_execution_dependent();
                return false;
            }
            remaining -= amount;
            true
        };
        while node.kind() != "field_declaration"
            && !node
                .parent()
                .is_some_and(|p| p.kind() == "ordered_field_declaration_list")
        {
            if !charge(1) {
                return Err(STOPPED);
            }
            node = node.parent().ok_or(MISSING)?;
        }
        let mut owner = node;
        while owner.kind() != "struct_item" {
            if !charge(1) {
                return Err(STOPPED);
            }
            owner = owner.parent().ok_or(MISSING)?;
        }
        let field_type = if node.kind() == "field_declaration" {
            node.child_by_field_name("type").ok_or(MISSING)?
        } else {
            node
        };
        if field_type.has_error() || field_type.is_missing() {
            return Err(MISSING);
        }
        let mut generic_names = Vec::new();
        if let Some(parameters) = owner.child_by_field_name("type_parameters") {
            if parameters.has_error() || parameters.is_missing() {
                return Err(MISSING);
            }
            let mut cursor = parameters.walk();
            for parameter in parameters.named_children(&mut cursor) {
                if !charge(1) {
                    return Err(STOPPED);
                }
                match parameter.kind() {
                    "type_parameter" | "const_parameter" => {
                        let name = parameter.child_by_field_name("name").ok_or(MISSING)?;
                        generic_names.push(source.get(name.byte_range()).ok_or(MISSING)?);
                    }
                    "lifetime_parameter" | "line_comment" | "block_comment" => {}
                    _ => return Err(MISSING),
                }
            }
        }
        let mut pending = vec![field_type];
        while let Some(part) = pending.pop() {
            if !charge(1) {
                return Err(STOPPED);
            }
            if matches!(part.kind(), "type_identifier" | "identifier") {
                let name = source.get(part.byte_range()).ok_or(MISSING)?;
                if !charge(generic_names.len()) {
                    return Err(STOPPED);
                }
                if name == "Self" || generic_names.contains(&name) {
                    return Err(MISSING);
                }
            }
            let mut cursor = part.walk();
            for child in part.named_children(&mut cursor) {
                if !charge(1) {
                    return Err(STOPPED);
                }
                pending.push(child);
            }
        }
        // A conditional field or enclosing item may name different declarations
        // in another configuration. Decline without selecting a configuration.
        let is_conditional = |attribute: Node<'_>| {
            brokk_bifrost_rust::syntax::attribute_item_is_cfg(attribute, &source)
                || brokk_bifrost_rust::syntax::attribute_item_has_path(
                    attribute, &source, "cfg_attr",
                )
        };
        let mut ancestor = Some(node);
        while let Some(item) = ancestor {
            if !charge(1) {
                return Err(STOPPED);
            }
            // Bound the shared helper's scan of preceding comments and grouped
            // attributes before asking it to resolve their grammar ownership.
            let mut previous = item.prev_sibling();
            while let Some(comment) = previous
                .filter(|sibling| matches!(sibling.kind(), "line_comment" | "block_comment"))
            {
                if !charge(
                    comment
                        .end_byte()
                        .saturating_sub(comment.start_byte())
                        .max(1),
                ) {
                    return Err(STOPPED);
                }
                previous = comment.prev_sibling();
            }
            let group = item
                .child_by_field_name("attributes")
                .or_else(|| {
                    item.parent()
                        .and_then(|parent| parent.child_by_field_name("attributes"))
                })
                .or_else(|| previous.filter(|sibling| sibling.kind() == "attributes"));
            if let Some(group) = group
                && !charge(group.end_byte().saturating_sub(group.start_byte()).max(1))
            {
                return Err(STOPPED);
            }
            for attribute in brokk_bifrost_rust::syntax::outer_attributes(item) {
                if !charge(
                    attribute
                        .end_byte()
                        .saturating_sub(attribute.start_byte())
                        .max(1),
                ) {
                    return Err(STOPPED);
                }
                if is_conditional(attribute) {
                    return Err(MISSING);
                }
            }
            // Conditional tuple siblings can change positional ordinals;
            // named fields are unaffected by other fields' attributes.
            if item.kind() == "ordered_field_declaration_list" {
                let mut cursor = item.walk();
                for child in item.named_children(&mut cursor) {
                    if !charge(1) {
                        return Err(STOPPED);
                    }
                    if child.kind() == "attributes" {
                        if !charge(child.end_byte().saturating_sub(child.start_byte()).max(1)) {
                            return Err(STOPPED);
                        }
                        let mut attributes = child.walk();
                        if child.named_children(&mut attributes).any(is_conditional) {
                            return Err(MISSING);
                        }
                    }
                }
            }
            ancestor = item.parent();
        }
        if node.kind() == "field_declaration" {
            node.child_by_field_name("type").ok_or(MISSING)?
        } else {
            node
        }
    } else {
        while node.kind() != "parameter" {
            node = node.parent().ok_or(MISSING)?;
        }
        node.child_by_field_name("type").ok_or(MISSING)?
    };
    let Ok(index) = RustOwnershipIndex::build(
        syntax.tree().root_node(),
        &source,
        OWNERSHIP_WORK_LIMIT,
        |_| Ok::<(), ()>(()),
    ) else {
        return Err("the ownership index is unavailable");
    };
    // #14438 will expose selected standard roots here. Until then, none can
    // be certified. #16498 will retire the source-only route once it does.
    index
        .with_lexical_no_items_guards(&[], &[], || {
            let is_standard = |path, expected: &[&str]| {
                index.resolves_standard_path(path, expected)
                    || index.resolves_certified_standard_path(path, expected)
            };
            for _ in 0..6 {
                match declared.kind() {
                    "reference_type" => declared = declared.child_by_field_name("type")?,
                    "generic_type" => {
                        let path = declared.child_by_field_name("type")?;
                        if is_standard(path, STANDARD_LOCKS[0]) {
                            return Some(ReceiverType::Mutex);
                        }
                        if is_standard(path, STANDARD_LOCKS[1]) {
                            return Some(ReceiverType::RwLock);
                        }
                        if STANDARD_CELLS.iter().any(|cell| is_standard(path, cell)) {
                            return Some(ReceiverType::Cell);
                        }
                        // `Arc<Mutex<T>>` and `Rc<RefCell<T>>` hold the lock by pointer,
                        // when the path really names the standard pointer type.
                        let pointer = STANDARD_POINTERS
                            .iter()
                            .any(|pointer| is_standard(path, pointer));
                        let first = declared
                            .child_by_field_name("type_arguments")
                            .and_then(|arguments| arguments.named_child(0));
                        match (pointer, first) {
                            (true, Some(first)) => declared = first,
                            _ => return None,
                        }
                    }
                    _ => return None,
                }
            }
            None
        })
        .ok_or(REFUSED)
}
