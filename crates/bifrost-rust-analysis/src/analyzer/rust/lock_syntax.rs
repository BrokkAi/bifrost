//! Rust syntax rules for lockset analysis (#13611): which calls return their
//! receiver's payload object unchanged, and how each field or static item
//! stores its declared type. The shared algorithm is in `bifrost-flow`.

use brokk_bifrost_analysis::analyzer::languages::{
    LockStorage, LockSyntaxFacts, ReceiverPayloadHop,
};
use brokk_bifrost_rust::ownership::RustOwnershipIndex;
use tree_sitter::Node;

/// The caller supplies a resolved external owner; never classify by a bare name.
pub(super) fn lock_acquire_returns_guard(owner_fqn: &str, member: &str) -> bool {
    let Some(owner) = owner_fqn
        .strip_prefix("std.")
        .or_else(|| owner_fqn.strip_prefix("core."))
        .or_else(|| owner_fqn.strip_prefix("alloc."))
    else {
        return false;
    };
    matches!(
        (owner, member),
        ("sync.Mutex", "lock" | "try_lock")
            | ("sync.RwLock", "read" | "write" | "try_read" | "try_write")
    )
}

/// Whether `owner_fqn.member` is an exact `Result`/`Option`/`PoisonError`
/// member that returns its receiver's payload object. `unwrap_or_else` is a
/// hop only when its function argument is the poison-recovery function: any
/// other closure may return a different object.
pub(super) fn call_result_is_receiver_payload(
    owner_fqn: &str,
    member: &str,
    first_argument_recovers_poison: bool,
) -> ReceiverPayloadHop {
    // The model owner spells the module path; the crate root may be std, core
    // or alloc, and std re-exports the poison types under `sync` or
    // `sync.poison`.
    let Some(owner) = owner_fqn
        .strip_prefix("std.")
        .or_else(|| owner_fqn.strip_prefix("core."))
        .or_else(|| owner_fqn.strip_prefix("alloc."))
    else {
        return ReceiverPayloadHop::Unknown;
    };
    let payload_owner = matches!(owner, "result.Result" | "option.Option");
    let poison_owner = matches!(owner, "sync.PoisonError" | "sync.poison.PoisonError");
    let identity = match member {
        "unwrap" | "expect" => payload_owner,
        "unwrap_or_else" => payload_owner && first_argument_recovers_poison,
        "into_inner" => poison_owner,
        _ => false,
    };
    if identity {
        ReceiverPayloadHop::Identity
    } else {
        ReceiverPayloadHop::Unknown
    }
}

pub(super) fn lock_syntax_facts(
    source: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> LockSyntaxFacts {
    let mut facts = LockSyntaxFacts::default();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("the Rust grammar loads");
    if !charge(source.len()) {
        facts.index_unavailable = true;
        return facts;
    }
    // Reuse the semantic parser's Tree-sitter progress-callback pattern;
    // the existing work callback also polls the request cancellation token.
    let mut read = |offset: usize, _| &source.as_bytes()[offset..];
    let mut progress = |_: &tree_sitter::ParseState| !charge(0);
    let Some(tree) = parser.parse_with_options(
        &mut read,
        None,
        Some(tree_sitter::ParseOptions::new().progress_callback(&mut progress)),
    ) else {
        facts.index_unavailable = true;
        return facts;
    };
    let root = tree.root_node();
    // A failed build leaves no index: every type then classifies as `Other`
    // and no path proves poison recovery, so the answer fails closed (unknown
    // hops, never inline).
    let index = RustOwnershipIndex::build(root, source, usize::MAX, |work| {
        if charge(work) { Ok(()) } else { Err(()) }
    })
    .ok();
    if index.is_none() {
        facts.index_unavailable = true;
        return facts;
    }
    macro_rules! storage {
        ($ty:expr) => {
            match classify_storage($ty, index.as_ref(), charge) {
                Ok(value) => value,
                Err(()) => {
                    facts.index_unavailable = true;
                    return facts;
                }
            }
        };
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !charge(1) {
            facts.index_unavailable = true;
            return facts;
        }
        if !charge(node.named_child_count()) {
            facts.index_unavailable = true;
            return facts;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
        match node.kind() {
            "function_item" | "function_signature_item" => {
                match classify_guard_return_in_tree(
                    source,
                    root,
                    node,
                    index.as_ref().expect("index checked"),
                    charge,
                ) {
                    Ok(result) => facts
                        .guard_returns
                        .push(((node.start_byte(), node.end_byte()), result)),
                    Err(()) => {
                        facts.index_unavailable = true;
                        return facts;
                    }
                }
            }
            "try_expression" => facts
                .error_propagation
                .push((node.start_byte(), node.end_byte())),
            "reference_expression" => facts.address_mutability.push((
                (node.start_byte(), node.end_byte()),
                brokk_bifrost_rust::ownership::rust_reference_is_mutable(node),
            )),
            "type_cast_expression" => {
                if node.child_by_field_name("type").is_some_and(|ty| {
                    ty.kind() == "pointer_type"
                        && (0..ty.named_child_count())
                            .filter_map(|i| ty.named_child(i))
                            .any(|child| child.kind() == "mutable_specifier")
                }) {
                    facts
                        .mutable_raw_casts
                        .push((node.start_byte(), node.end_byte()));
                }
            }
            "macro_invocation" => {
                if let Err(()) = collect_macro_binding_uses(node, source, &mut facts, charge) {
                    facts.index_unavailable = true;
                    return facts;
                }
            }
            "parameter" => {
                if let Some(ty) = node.child_by_field_name("type") {
                    facts
                        .parameters
                        .push(((node.start_byte(), node.end_byte()), storage!(ty)));
                }
            }
            "self_parameter" => {
                let storage = if super::semantic::rust_self_parameter_is_borrowed(node) {
                    LockStorage::Reference
                } else if let Some(ty) = node.child_by_field_name("type") {
                    storage!(ty)
                } else {
                    // A bare by-value `self` has the impl's self type.
                    let mut ancestor = node.parent();
                    while let Some(candidate) = ancestor
                        && candidate.kind() != "impl_item"
                        && candidate.kind() != "trait_item"
                    {
                        if !charge(1) {
                            facts.index_unavailable = true;
                            return facts;
                        }
                        ancestor = candidate.parent();
                    }
                    match ancestor
                        .filter(|impl_item| impl_item.kind() == "impl_item")
                        .and_then(|impl_item| impl_item.child_by_field_name("type"))
                    {
                        Some(ty) => storage!(ty),
                        None => LockStorage::Other,
                    }
                };
                facts
                    .parameters
                    .push(((node.start_byte(), node.end_byte()), storage));
            }
            "field_declaration" | "static_item" => {
                if let (Some(name), Some(ty)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("type"),
                ) {
                    facts.storage_declarations.push((
                        (name.start_byte(), name.end_byte()),
                        (node.start_byte(), node.end_byte()),
                    ));
                    facts
                        .storage
                        .push(((name.start_byte(), name.end_byte()), storage!(ty)));
                }
            }
            _ => {}
        }
    }
    facts
}

/// Resolve token-tree identifiers with the existing Rust lexical selector.
/// The CFG consumer applies these facts only when the macro is unlowered.
fn collect_macro_binding_uses(
    invocation: Node<'_>,
    source: &str,
    facts: &mut LockSyntaxFacts,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<(), ()> {
    let Some(tokens) =
        brokk_bifrost_rust::declarations::rust_macro_invocation_arguments(invocation)
    else {
        return Ok(());
    };
    let invocation_span = (invocation.start_byte(), invocation.end_byte());
    let mut stack = vec![tokens];
    while let Some(node) = stack.pop() {
        if !charge(1 + node.named_child_count()) {
            return Err(());
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
        if !matches!(node.kind(), "identifier" | "self") {
            continue;
        }
        let selected = brokk_bifrost_rust::lexical_scope::rust_value_binding_at_bounded(
            node,
            source,
            &mut |work| if charge(work) { Ok(()) } else { Err(()) },
        )?;
        let Some(binding) = selected else {
            // An unresolved token may name a binding that the lexical view
            // could not certify; keep the macro's write target open.
            facts.macro_binding_uses.push((invocation_span, None));
            continue;
        };
        if matches!(binding.kind(), "parameter" | "self_parameter") {
            facts.macro_binding_uses.push((
                invocation_span,
                Some((binding.start_byte(), binding.end_byte())),
            ));
            continue;
        }
        let Some(pattern) = binding.child_by_field_name("pattern") else {
            facts.macro_binding_uses.push((invocation_span, None));
            continue;
        };
        if !charge(pattern.end_byte().saturating_sub(pattern.start_byte())) {
            return Err(());
        }
        let name = &source[node.start_byte()..node.end_byte()];
        let binders = brokk_bifrost_rust::lexical_scope::rust_pattern_binding_identifiers(pattern);
        if !charge(binders.len()) {
            return Err(());
        }
        let mut found = false;
        for binder in binders {
            if &source[binder.start_byte()..binder.end_byte()] == name {
                found = true;
                facts.macro_binding_uses.push((
                    invocation_span,
                    Some((binder.start_byte(), binder.end_byte())),
                ));
            }
        }
        if !found {
            facts.macro_binding_uses.push((invocation_span, None));
        }
    }
    Ok(())
}

/// Resolved std paths of the types that decide lock storage. A type that does
/// not resolve exactly to one of them, including a local or third-party type
/// that is merely named `Mutex`, is `Other`.
const INLINE_LOCKS: [&[&str]; 4] = [
    &["std", "sync", "Mutex"],
    &["std", "sync", "poison", "Mutex"],
    &["std", "sync", "RwLock"],
    &["std", "sync", "poison", "RwLock"],
];
const SHARED_HANDLES: [&[&str]; 6] = [
    &["std", "sync", "Arc"],
    &["std", "sync", "Weak"],
    &["std", "rc", "Rc"],
    &["std", "rc", "Weak"],
    &["alloc", "sync", "Arc"],
    &["alloc", "rc", "Rc"],
];

const OWNED_BOXES: [&[&str]; 2] = [&["std", "boxed", "Box"], &["alloc", "boxed", "Box"]];

fn classify_storage(
    mut ty: Node<'_>,
    index: Option<&RustOwnershipIndex<'_, '_>>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<LockStorage, ()> {
    let mut boxed = false;
    loop {
        if !charge(1) {
            return Err(());
        }
        let storage = match ty.kind() {
            "reference_type" => LockStorage::Reference,
            "pointer_type" => LockStorage::RawPointer,
            "generic_type" | "type_identifier" | "scoped_type_identifier" => {
                let Some(index) = index else {
                    return Ok(LockStorage::Other);
                };
                let mut resolves = |paths: &[&[&str]]| {
                    index.resolves_any_standard_path_charged(ty, paths, |work| {
                        if charge(work) { Ok(()) } else { Err(()) }
                    })
                };
                if resolves(&OWNED_BOXES)? {
                    let Some(arguments) = ty.child_by_field_name("type_arguments") else {
                        return Ok(LockStorage::Other);
                    };
                    if !charge(arguments.named_child_count()) {
                        return Err(());
                    }
                    let mut cursor = arguments.walk();
                    let payload = arguments
                        .named_children(&mut cursor)
                        .find(|argument| !matches!(argument.kind(), "lifetime" | "type_binding"));
                    match payload {
                        Some(payload) => {
                            ty = payload;
                            boxed = true;
                            continue;
                        }
                        None => return Ok(LockStorage::Other),
                    }
                } else if resolves(&SHARED_HANDLES)? {
                    LockStorage::SharedHandle
                } else if resolves(&INLINE_LOCKS)? {
                    LockStorage::InlineLock
                } else if index.resolves_unique_nominal_declaration_charged(ty, |work| {
                    if charge(work) { Ok(()) } else { Err(()) }
                })? {
                    LockStorage::Owned
                } else {
                    LockStorage::Other
                }
            }
            _ => LockStorage::Other,
        };
        return Ok(match storage {
            LockStorage::InlineLock | LockStorage::Owned if boxed => LockStorage::Owned,
            other => other,
        });
    }
}

/// Inspect a selected Rust callable's declared return type. This follows only
/// declaration syntax and local nominal payload fields, not the callee body.
#[cfg(test)]
fn lock_guard_return_type(
    source: &str,
    callable_start: usize,
    callable_end: usize,
    charge: &mut dyn FnMut(usize) -> bool,
) -> brokk_bifrost_analysis::analyzer::languages::LockGuardReturn {
    use brokk_bifrost_analysis::analyzer::languages::LockGuardReturn;
    classify_guard_return(source, callable_start, callable_end, charge)
        .unwrap_or(LockGuardReturn::Unproven)
}

#[cfg(test)]
fn classify_guard_return(
    source: &str,
    callable_start: usize,
    callable_end: usize,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<brokk_bifrost_analysis::analyzer::languages::LockGuardReturn, ()> {
    use brokk_bifrost_analysis::analyzer::languages::LockGuardReturn;
    if !charge(source.len()) {
        return Err(());
    }
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("Rust grammar loads");
    let Some(tree) = parser.parse(source, None) else {
        return Ok(LockGuardReturn::Unproven);
    };
    if callable_start > callable_end || callable_end > source.len() {
        return Ok(LockGuardReturn::Unproven);
    }
    let mut callable = tree
        .root_node()
        .descendant_for_byte_range(callable_start, callable_end);
    while let Some(node) = callable {
        if !charge(1) {
            return Err(());
        }
        if matches!(node.kind(), "function_item" | "function_signature_item") {
            break;
        }
        callable = node.parent();
    }
    let Some(callable) = callable else {
        return Ok(LockGuardReturn::Unproven);
    };
    let index = RustOwnershipIndex::build(tree.root_node(), source, usize::MAX, |work| {
        if charge(work) { Ok(()) } else { Err(()) }
    })?;
    classify_guard_return_in_tree(source, tree.root_node(), callable, &index, charge)
}

fn classify_guard_return_in_tree<'tree>(
    source: &str,
    root: Node<'tree>,
    callable: Node<'tree>,
    index: &RustOwnershipIndex<'tree, '_>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<brokk_bifrost_analysis::analyzer::languages::LockGuardReturn, ()> {
    use brokk_bifrost_analysis::analyzer::languages::LockGuardReturn;
    use brokk_bifrost_rust::ownership::RustPrimitiveTypeBinding;
    use std::collections::HashSet;
    let Some(returned) = callable.child_by_field_name("return_type") else {
        return Ok(LockGuardReturn::NoGuard);
    };
    let mut pending = vec![returned];
    let mut visited = HashSet::new();
    let mut unknown = false;
    'walk: while let Some(node) = pending.pop() {
        if !charge(1) {
            return Err(());
        }
        if !visited.insert(node.id()) {
            continue;
        }
        match node.kind() {
            "reference_type" | "pointer_type" => match node.child_by_field_name("type") {
                Some(ty) => pending.push(ty),
                None => unknown = true,
            },
            "array_type" | "slice_type" => {
                match brokk_bifrost_rust::ownership::rust_sequence_element_type(node) {
                    Some(element) => pending.push(element),
                    None => unknown = true,
                }
            }
            "tuple_type" => {
                if !charge(node.named_child_count()) {
                    return Err(());
                }
                let mut cursor = node.walk();
                pending.extend(
                    node.named_children(&mut cursor)
                        .filter(|child| !child.is_extra()),
                );
            }
            "primitive_type" => {
                let binding = index.primitive_type_binding_bounded(node, |work| {
                    if charge(work) { Ok(()) } else { Err(()) }
                })?;
                if binding != RustPrimitiveTypeBinding::Unbound {
                    unknown = true;
                }
            }
            "never_type" | "unit_type" => {}
            "generic_type" | "type_identifier" | "scoped_type_identifier" => {
                let segments =
                    brokk_bifrost_rust::graph_support::rust_path_segments_bounded(node, |work| {
                        if charge(work) { Ok(()) } else { Err(()) }
                    })?;
                let Some(segments) = segments else {
                    unknown = true;
                    continue;
                };
                for segment in segments {
                    if brokk_bifrost_rust::lexical_scope::rust_type_identifier_selects_generic_parameter_bounded(
                        root, source, segment,
                        &mut |work| if charge(work) { Ok(()) } else { Err(()) },
                    )? {
                        unknown = true;
                        continue 'walk;
                    }
                }
                let matches = |paths: &[&[&str]], charge: &mut dyn FnMut(usize) -> bool| {
                    index.resolves_any_standard_path_charged(node, paths, |work| {
                        if charge(work) { Ok(()) } else { Err(()) }
                    })
                };
                if matches(
                    &[
                        &["std", "sync", "MutexGuard"],
                        &["std", "sync", "poison", "mutex", "MutexGuard"],
                        &["std", "sync", "RwLockWriteGuard"],
                        &["std", "sync", "poison", "rwlock", "RwLockWriteGuard"],
                    ],
                    charge,
                )? {
                    // This index has source-path evidence only. Without the
                    // selected standard-root authority it cannot certify a
                    // guard owner (#14436).
                    unknown = true;
                    continue;
                }
                if matches(
                    &[
                        &["std", "sync", "RwLockReadGuard"],
                        &["std", "sync", "poison", "rwlock", "RwLockReadGuard"],
                    ],
                    charge,
                )? {
                    unknown = true;
                    continue;
                }
                if matches(
                    &[
                        &["std", "string", "String"],
                        &["alloc", "string", "String"],
                        &["std", "fs", "File"],
                    ],
                    charge,
                )? {
                    unknown = true;
                    continue;
                }
                if matches(
                    &[
                        &["core", "result", "Result"],
                        &["std", "result", "Result"],
                        &["core", "option", "Option"],
                        &["std", "option", "Option"],
                        &["std", "sync", "LockResult"],
                        &["std", "sync", "poison", "LockResult"],
                        &["std", "boxed", "Box"],
                        &["alloc", "boxed", "Box"],
                        &["std", "vec", "Vec"],
                        &["alloc", "vec", "Vec"],
                    ],
                    charge,
                )? {
                    // Even a recognized spelling may name a shadowing Cargo
                    // root until the selected standard-root owner is certified.
                    unknown = true;
                    let Some(arguments) = node.child_by_field_name("type_arguments") else {
                        unknown = true;
                        continue;
                    };
                    if !charge(arguments.named_child_count()) {
                        return Err(());
                    }
                    let mut cursor = arguments.walk();
                    for arg in arguments.named_children(&mut cursor) {
                        if arg.is_extra() || arg.kind() == "lifetime" {
                            continue;
                        }
                        if matches!(arg.kind(), "type_binding" | "associated_type") {
                            unknown = true;
                        } else {
                            pending.push(arg);
                        }
                    }
                    continue;
                }
                match index.nominal_payload_types_charged(node, |work| {
                    if charge(work) { Ok(()) } else { Err(()) }
                })? {
                    Some(fields) => pending.extend(fields),
                    None => unknown = true,
                }
            }
            _ => unknown = true,
        }
    }
    Ok(if unknown {
        LockGuardReturn::Unproven
    } else {
        LockGuardReturn::NoGuard
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn guard_return_walk_handles_nested_nominals_and_refusals() {
        use brokk_bifrost_analysis::analyzer::languages::LockGuardReturn;
        let source = r#"
            use std::sync::{MutexGuard, RwLockReadGuard};
            struct Wrap<'a> { guard: MutexGuard<'a, ()> }
            struct Plain { value: u32 }
            fn direct<'a>() -> MutexGuard<'a, ()> { loop {} }
            fn wrapped<'a>() -> Wrap<'a> { loop {} }
            fn read<'a>() -> Option<RwLockReadGuard<'a, ()>> { None }
            fn plain() -> Plain { loop {} }
            fn opaque() -> impl std::fmt::Debug { 1 }
        "#;
        for (name, expected) in [
            ("direct", LockGuardReturn::Unproven),
            ("wrapped", LockGuardReturn::Unproven),
            ("read", LockGuardReturn::Unproven),
            ("plain", LockGuardReturn::NoGuard),
            ("opaque", LockGuardReturn::Unproven),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut cursor = tree.root_node().walk();
            let node = tree
                .root_node()
                .named_children(&mut cursor)
                .find(|node| {
                    node.kind() == "function_item"
                        && node
                            .child_by_field_name("name")
                            .is_some_and(|id| &source[id.start_byte()..id.end_byte()] == name)
                })
                .unwrap();
            let actual =
                lock_guard_return_type(source, node.start_byte(), node.end_byte(), &mut |_| true);
            assert_eq!(actual, expected, "{name}");
        }
        assert_eq!(
            lock_guard_return_type(source, 0, source.len(), &mut |_| false),
            LockGuardReturn::Unproven
        );
    }

    #[test]
    fn lock_syntax_refuses_partial_ownership_proofs() {
        let source = "use std::sync::Mutex; struct Holder { lock: Mutex<()> }";
        let complete = lock_syntax_facts(source, &mut |_| true);
        assert!(!complete.index_unavailable);
        assert!(
            complete
                .storage
                .iter()
                .any(|(_, storage)| *storage == LockStorage::InlineLock)
        );

        let mut calls = 0;
        let refused = lock_syntax_facts(source, &mut |work| {
            calls += 1;
            work == 0 || calls < 5
        });
        assert!(refused.index_unavailable);
    }

    #[test]
    fn lock_syntax_refuses_a_cancelled_parse() {
        let cancellation = crate::cancellation::CancellationToken::default();
        cancellation.cancel();
        let facts = lock_syntax_facts("fn target() {}", &mut |_| !cancellation.is_cancelled());
        assert!(facts.index_unavailable);
    }

    #[test]
    #[hardwon("#13611: external owner suffixes were accepted as standard payload identity hops")]
    fn payload_identity_requires_a_standard_library_owner() {
        // This is the exact selected-owner boundary, not source-name lookup.
        // The caller has already resolved an external target; a third-party
        // crate can still have the same relative module/type spelling.
        for root in ["std", "core", "alloc"] {
            for relative in ["result.Result", "option.Option"] {
                let owner = format!("{root}.{relative}");
                for member in ["unwrap", "expect"] {
                    assert_eq!(
                        call_result_is_receiver_payload(&owner, member, false),
                        ReceiverPayloadHop::Identity
                    );
                }
                assert_eq!(
                    call_result_is_receiver_payload(&owner, "unwrap_or_else", true),
                    ReceiverPayloadHop::Identity
                );
                assert_eq!(
                    call_result_is_receiver_payload(&owner, "unwrap_or_else", false),
                    ReceiverPayloadHop::Unknown
                );
                assert_eq!(
                    call_result_is_receiver_payload(&owner, "replace", true),
                    ReceiverPayloadHop::Unknown
                );
            }
            for relative in ["sync.PoisonError", "sync.poison.PoisonError"] {
                assert_eq!(
                    call_result_is_receiver_payload(
                        &format!("{root}.{relative}"),
                        "into_inner",
                        false
                    ),
                    ReceiverPayloadHop::Identity
                );
            }
        }
        for owner in [
            "result.Result",
            "option.Option",
            "sync.PoisonError",
            "sync.poison.PoisonError",
            "stdx.result.Result",
            "corex.option.Option",
            "allocator.sync.PoisonError",
            "thirdparty.result.Result",
            "thirdparty.option.Option",
            "thirdparty.sync.poison.PoisonError",
        ] {
            for member in ["unwrap", "expect", "unwrap_or_else", "into_inner"] {
                assert_eq!(
                    call_result_is_receiver_payload(owner, member, true),
                    ReceiverPayloadHop::Unknown,
                    "external owner {owner}, member {member}"
                );
            }
        }
    }
}
