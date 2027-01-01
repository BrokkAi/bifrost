//! Rust-owned exact dispatch for value-carrying built-in macro invocations.
//!
//! The shared call dispatcher offers structured call syntax to the registered
//! language adapter; Rust resolves standard identity through the selected
//! forward authority and leaves ordinary calls to the framework resolver.

use std::collections::BTreeSet;

use brokk_bifrost_core::analyzer::usages::model::UsageProof;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchBoundaryKind;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLanguageRequest;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLookup;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchTarget;

use crate::analyzer::usages::call_relations::CallRelationWork;

use brokk_bifrost_analysis::analyzer::usages::call_relations::unresolved_dispatch_lookup;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof;

use brokk_bifrost_core::analyzer::model::Language;

use crate::analyzer::RustAnalyzer;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_rust::graph_support::RustCargoRouteError;
use brokk_bifrost_rust::usage_walks::RustUsageWalks;

#[allow(clippy::too_many_arguments)]
pub(super) fn with_macro_syntax<'tree, T>(
    rust: &RustAnalyzer,
    tree: &'tree tree_sitter::Tree,
    primary_tree: Option<&tree_sitter::Tree>,
    invocation: tree_sitter::Node<'tree>,
    source: &str,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    inventory: &brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory,
    enclosing_fragments: &[&tree_sitter::Tree],
    import_inventories: &[(
        &tree_sitter::Tree,
        &brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory,
    )],
    resolve: impl FnOnce(&brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>) -> T,
) -> T {
    let exported = inventory.exported(tree);
    resolve(
        &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation {
            tree,
            primary_tree,
            lexical_caches: rust.inner.adapter().lexical_caches(),
            token: Some(token),
            invocation,
            source,
            exported: Some(&exported),
            lexical_context: invocation,
            enclosing_fragments,
            import_inventories,
        },
    )
}

/// Resolve a built-in macro through Rust's query-local visibility
/// facts before ordinary call-reference dispatch. The final path segment only
/// selects this parser/resolver route; identity always comes from the Rust
/// macro resolver, so a same-spelled local macro remains opaque.
pub(crate) fn dispatch(
    request: CallDispatchLanguageRequest<'_>,
    selected: Option<&brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle>,
) -> Option<CallDispatchLookup> {
    let CallDispatchLanguageRequest {
        analyzer,
        token,
        file,
        source,
        source_witness,
        tree,
        macro_inventory,
        macro_source,
        macro_proof_request,
        call_span,
        member_selection: _,
        cancellation,
        work,
        special_dispatch_memos,
    } = request;
    let mut invocation = tree.root_node().named_descendant_for_byte_range(
        call_span.start_byte,
        call_span.start_byte.checked_add(1)?,
    )?;
    while invocation.kind() != "macro_invocation" || invocation.start_byte() != call_span.start_byte
    {
        invocation = invocation.parent()?;
    }
    if invocation.end_byte() != call_span.end_byte {
        let statement = invocation.parent()?;
        if statement.kind() != "expression_statement"
            || statement.start_byte() != call_span.start_byte
            || statement.end_byte() != call_span.end_byte
        {
            return None;
        }
    }
    let path = invocation.child_by_field_name("macro")?;
    let leading_absolute = brokk_bifrost_rust::graph_support::rust_path_is_leading_absolute(path);
    let path_segments = brokk_bifrost_rust::graph_support::rust_path_segments(path)?;
    let terminal = *path_segments.last()?;
    let terminal_name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
        brokk_bifrost_rust::declarations::rust_node_text(terminal, source),
    );
    let path_names = path_segments
        .iter()
        .map(|segment| {
            brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                brokk_bifrost_rust::declarations::rust_node_text(*segment, source),
            )
        })
        .collect::<Vec<_>>();
    let formatting_macro =
        brokk_bifrost_rust::format_args::rust_formatting_macro(terminal_name).is_some();
    // matches! is never a call: its alternate is an intrinsic (#11251).
    let value_macro = brokk_bifrost_rust::format_args::rust_value_macro(terminal_name)
        .is_some_and(|kind| kind != brokk_bifrost_rust::format_args::RustValueMacro::Matches);
    let logging_macro = match path_names.as_slice() {
        [member] => brokk_bifrost_rust::format_args::rust_logging_macro("log", member).is_some(),
        [owner, member] => {
            brokk_bifrost_rust::format_args::rust_logging_macro(owner, member).is_some()
        }
        _ => false,
    };
    let standard_dispatch = |owner: &str, member: &str, work| {
        if matches!(owner, "std" | "core" | "alloc")
            && !brokk_bifrost_rust::format_args::rust_standard_macro_written_name_matches(
                path, source, member,
            )
        {
            return unresolved_dispatch_lookup(
                DefinitionLookupStatus::Incomplete,
                format!(
                    "renamed Rust macro {terminal_name} cannot acquire the standard model {owner}::{member}"
                ),
                work,
            );
        }
        let mut lookup = rust_standard_macro_dispatch(owner, member, work);
        if member == "vec"
            && let Ok(arguments) =
                brokk_bifrost_rust::format_args::rust_vec_macro_arguments(invocation, source)
        {
            lookup.exact_external_call = Some(ExactExternalCallProof::rust_external_call(
                "alloc::vec",
                u32::try_from(arguments.into_operands().len()).expect("vec operand count fits u32"),
            ));
        }
        lookup
    };
    if let Some(selected) = selected
        && brokk_bifrost_analysis::analyzer::usages::call_shape::admitted_candidate_call(
            selected, *call_span,
        )
        .is_some()
    {
        return Some(standard_dispatch("log", terminal_name, work));
    }
    if !formatting_macro && !value_macro && !logging_macro {
        return None;
    }
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer)?;
    let enclosing =
        macro_source
            .and_then(|source| {
                source.embedded.as_ref().ok().map(|forest| {
                    forest.enclosing_tree_hosts(source.prepared.tree(), tree, invocation)
                })
            })
            .unwrap_or_default();
    let prepared_inventories = macro_source.map(|source| {
        std::iter::once(tree)
            .chain(enclosing.iter().copied())
            .map(|tree| (tree, source.macro_inventory(tree).as_ref()))
            .collect::<Vec<_>>()
    });
    // A solve-owned capability already has the selected operation. Keep the
    // ordinary usage frame and binding graph outside the standard fast path.
    if let Some(proof) = macro_proof_request
        && (formatting_macro || value_macro)
    {
        let owned_inventory;
        let inventory = if let Some(inventory) = macro_inventory {
            inventory
        } else {
            owned_inventory =
                match brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory::build(
                    tree,
                    source,
                    &|| !proof.cancellation().is_cancelled(),
                ) {
                    Ok(inventory) => inventory,
                    Err(error) => return Some(rust_macro_route_error(error, work)),
                };
            &owned_inventory
        };
        let fallback_inventory = [(tree, inventory)];
        let identity = with_macro_syntax(
            rust,
            tree,
            macro_source.map(|source| source.prepared.tree()),
            invocation,
            source,
            proof.token(),
            inventory,
            &enclosing,
            prepared_inventories
                .as_deref()
                .unwrap_or(&fallback_inventory),
            |syntax| proof.standard_macro_identity(file, syntax),
        )
        .unwrap_or(
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(
                brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Unresolved,
            ),
        );
        match &identity {
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Standard {
                owner,
                member,
            } => return Some(standard_dispatch(owner.as_str(), member, work)),
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(reason) => {
                return Some(unresolved_macro_identity(reason, work));
            }
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::SourceDefinition {
                file: definition_file,
                source_oid,
                declaration,
            } => {
                return Some(source_macro_dispatch(
                    rust,
                    file,
                    definition_file,
                    *source_oid,
                    *declaration,
                    Some(proof.cancellation()),
                    work,
                ));
            }
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::NotStandard
            | brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::LocallyBound
            | brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Shadowed => {
                return Some(unresolved_dispatch_lookup(
                    DefinitionLookupStatus::Incomplete,
                    format!(
                        "Rust macro forward identity has no proven callable target: {identity:?}"
                    ),
                    work,
                ));
            }
        }
    }
    // Qualified logging macros are answered by the selected root proof, not
    // by a binding-seed walk. The dispatch session admits the dirty and
    // overlay files once and caches the admitted inputs; each site opens a
    // cheap selected operation over that admission. The proof names the
    // package the literal root binds after crate-root aliasing; the published
    // external package keeps the logging runtime layout and any other package
    // is the external identity the root actually names. Every open answer
    // stays Incomplete.
    if logging_macro && path_names.len() == 2 {
        let cancellation = cancellation.cloned().unwrap_or_default();
        let admission = match super::qualified_macro_root::qualified_root_admission(
            rust,
            special_dispatch_memos,
            &cancellation,
        ) {
            Ok(admission) => admission,
            Err(super::qualified_macro_root::RootStop::Cancelled) => {
                return Some(CallDispatchLookup {
                    cancelled: true,
                    work,
                    ..CallDispatchLookup::default()
                });
            }
            Err(super::qualified_macro_root::RootStop::Operational(failure)) => {
                return Some(unresolved_dispatch_lookup(
                    DefinitionLookupStatus::Incomplete,
                    format!(
                        "Rust logging macro root proof failed: {}",
                        failure.describe()
                    ),
                    work,
                ));
            }
        };
        let mut operation = match super::qualified_macro_root::open_qualified_root_operation(
            rust,
            &admission,
            &cancellation,
        ) {
            Ok(operation) => operation,
            Err(super::qualified_macro_root::RootStop::Cancelled) => {
                return Some(CallDispatchLookup {
                    cancelled: true,
                    work,
                    ..CallDispatchLookup::default()
                });
            }
            Err(super::qualified_macro_root::RootStop::Operational(failure)) => {
                return Some(unresolved_dispatch_lookup(
                    DefinitionLookupStatus::Incomplete,
                    format!(
                        "Rust logging macro root proof failed: {}",
                        failure.describe()
                    ),
                    work,
                ));
            }
        };
        let site = super::qualified_macro_root::QualifiedLoggingSite {
            start_byte: invocation.start_byte(),
            path_start_byte: path.start_byte(),
            path_end_byte: path.end_byte(),
        };
        let outcome = super::qualified_macro_root::prove_qualified_root(
            rust,
            &mut *operation,
            file,
            site,
            source,
            source_witness,
            &cancellation,
        );
        return Some(match outcome {
            super::qualified_macro_root::QualifiedRootOutcome::Cancelled => CallDispatchLookup {
                cancelled: true,
                work,
                ..CallDispatchLookup::default()
            },
            // Only the actual log crate carries the logging runtime layout.
            // An external package aliased as `log` is not a logging capture;
            // dispatching its `info` member would suppress a conversion
            // finding based on the wrong identity.
            super::qualified_macro_root::QualifiedRootOutcome::Root(root)
                if root.external && root.package == "log" =>
            {
                standard_dispatch(&root.package, path_names[1], work)
            }
            super::qualified_macro_root::QualifiedRootOutcome::Root(root) => {
                unresolved_dispatch_lookup(
                    DefinitionLookupStatus::Incomplete,
                    format!(
                        "Rust logging macro root names the non-log package {:?}: {path_names:?}",
                        root.package
                    ),
                    work,
                )
            }
            super::qualified_macro_root::QualifiedRootOutcome::NoRoot => {
                unresolved_dispatch_lookup(
                    DefinitionLookupStatus::Incomplete,
                    format!("Rust logging macro root is unresolved: {path_names:?}"),
                    work,
                )
            }
            super::qualified_macro_root::QualifiedRootOutcome::Operational(failure) => {
                unresolved_dispatch_lookup(
                    DefinitionLookupStatus::Incomplete,
                    format!(
                        "Rust logging macro root proof failed: {}",
                        failure.describe()
                    ),
                    work,
                )
            }
        });
    }
    brokk_bifrost_rust::graph_support::with_usage_read_frame(rust, || {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Some(CallDispatchLookup {
                cancelled: true,
                work,
                ..CallDispatchLookup::default()
            });
        }
        let keep_going = || !cancellation.is_some_and(CancellationToken::is_cancelled);
        let walks = match RustUsageWalks::new_while(rust, token, &keep_going) {
            Ok(walks) => walks,
            Err(error) => return Some(rust_macro_route_error(error, work)),
        };
        if logging_macro && path_names.len() == 1 {
            let admission = super::candidate_macro_admission::admit_candidate_macro_in_scopes(
                rust,
                &walks,
                file,
                "",
                terminal_name,
                &RustMacroSourceScope {
                    byte: call_span.start_byte,
                    leading_absolute,
                    fragments: &[],
                    source,
                },
            );
            if let Ok(proof) = admission.proof {
                return Some(standard_dispatch(&proof.package, terminal_name, work));
            }
            return None;
        }
        let owned_inventory;
        let inventory = if let Some(inventory) = macro_inventory {
            inventory
        } else {
            owned_inventory =
                match brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory::build(
                    tree,
                    source,
                    &keep_going,
                ) {
                    Ok(inventory) => inventory,
                    Err(error) => return Some(rust_macro_route_error(error, work)),
                };
            &owned_inventory
        };
        let exported = inventory.exported(tree);
        let standard_identity = if formatting_macro || value_macro {
            if macro_source.is_some() {
                // The operationless reader borrows the same physical source and
                // operand hosts as a native request. It opens no operation.
                use brokk_bifrost_core::analyzer::carried_context::{
                    RustProducerDimension, charge_rust_producer_work,
                };
                let fallback_inventory = [(tree, inventory)];
                brokk_bifrost_rust::graph_support::RustFactSource::selected_standard_macro_identity(
                    rust,
                    file,
                    &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation {
                        tree,
                        primary_tree: macro_source.map(|source| source.prepared.tree()),
                        lexical_caches: rust.inner.adapter().lexical_caches(),
                        token: Some(walks.token()),
                        invocation,
                        source,
                        exported: Some(&exported),
                        lexical_context: invocation,
                        enclosing_fragments: &enclosing,
                        import_inventories: prepared_inventories
                            .as_deref()
                            .unwrap_or(&fallback_inventory),
                    },
                    &mut |statements| {
                        !walks.cancelled()
                            && charge_rust_producer_work(
                                RustProducerDimension::InventoryStatements,
                                statements,
                            )
                    },
                )
            } else {
                brokk_bifrost_rust::macro_matcher::standard_macro_identity(
                    rust,
                    walks.token(),
                    &keep_going,
                    file,
                    invocation,
                    source,
                    tree,
                    Some(&exported),
                    invocation,
                    &[],
                )
            }
        } else {
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::NotStandard
        };
        match &standard_identity {
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Standard {
                owner,
                member,
            } => {
                return Some(standard_dispatch(owner.as_str(), member, work));
            }
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(reason) => {
                return Some(unresolved_macro_identity(reason, work));
            }
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::SourceDefinition {
                file: definition_file,
                source_oid,
                declaration,
            } => {
                return Some(source_macro_dispatch(
                    rust,
                    file,
                    definition_file,
                    *source_oid,
                    *declaration,
                    cancellation,
                    work,
                ));
            }
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::NotStandard
            | brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::LocallyBound
            | brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Shadowed => {}
        }
        if formatting_macro || value_macro {
            // The forward owner did not prove a canonical source declaration.
            // A reverse lookup cannot strengthen that answer.
            return Some(unresolved_dispatch_lookup(
                DefinitionLookupStatus::Incomplete,
                format!(
                    "Rust macro forward identity has no proven callable target: {standard_identity:?}"
                ),
                work,
            ));
        }
        // Every logging macro shape is dispatched before this frame opens.
        unreachable!("logging macros do not reach the formatting dispatch tail")
    })
}

#[cfg(test)]
use brokk_bifrost_rust::macro_matcher::rust_standard_macro_prelude_owner;
/// Project the forward owner's exact canonical declaration through the existing
/// selected source bridge. No name lookup or importer walk selects a target.
fn source_macro_dispatch(
    rust: &RustAnalyzer,
    caller: &brokk_bifrost_core::analyzer::model::ProjectFile,
    definition_file: &std::path::Path,
    source_oid: git2::Oid,
    declaration: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
    cancellation: Option<&CancellationToken>,
    mut work: CallRelationWork,
) -> CallDispatchLookup {
    let file =
        brokk_bifrost_core::analyzer::model::ProjectFile::new(caller.root(), definition_file);
    brokk_bifrost_rust::graph_support::with_usage_read_frame(rust, || {
        let keep_going = || !cancellation.is_some_and(CancellationToken::is_cancelled);
        if !keep_going() {
            return rust_macro_route_error(RustCargoRouteError::Cancelled, work);
        }
        let facts =
            match rust.canonical_rust_hierarchy_source_facts_at_oid(&file, source_oid, &keep_going)
            {
                Ok(facts) => facts,
                Err(RustCargoRouteError::Unavailable) => {
                    return unresolved_dispatch_lookup(
                        DefinitionLookupStatus::Incomplete,
                        format!(
                            "Rust source macro has no matching selected source: {definition_file:?}"
                        ),
                        work,
                    );
                }
                Err(error) => return rust_macro_route_error(error, work),
            };
        let mut definitions = BTreeSet::new();
        for (candidate, unit) in &facts.declaration_units {
            if !keep_going() {
                return rust_macro_route_error(RustCargoRouteError::Cancelled, work);
            }
            work.examined_candidates = work.examined_candidates.saturating_add(1);
            if *candidate == declaration && unit.is_macro() {
                definitions.insert(unit.clone());
            }
        }
        if definitions.len() == 1 {
            let definition = definitions.pop_first().expect("one exact source macro");
            CallDispatchLookup {
                status: Some(DefinitionLookupStatus::Resolved),
                targets: vec![CallDispatchTarget {
                    definition,
                    proof: UsageProof::Proven,
                    native_incomplete_source_reason: None,
                }],
                work,
                ..CallDispatchLookup::default()
            }
        } else {
            unresolved_dispatch_lookup(
                DefinitionLookupStatus::Incomplete,
                format!(
                    "Rust source macro declaration {declaration:?} in {file:?} has no unique projection: {definitions:?}"
                ),
                work,
            )
        }
    })
}

fn rust_standard_macro_dispatch(
    owner: &str,
    member: &str,
    work: CallRelationWork,
) -> CallDispatchLookup {
    let layout = brokk_bifrost_rust::format_args::rust_macro_runtime_layout(owner, member);
    let (owner, member, parameter_count) = if let Some(layout) = layout {
        (
            layout.owner,
            layout.member,
            (member != "vec").then(|| {
                u32::try_from(layout.arguments.len()).expect("built-in macro arity fits u32")
            }),
        )
    } else {
        match brokk_bifrost_rust::format_args::rust_value_macro(member) {
            Some(brokk_bifrost_rust::format_args::RustValueMacro::Vec) => ("alloc", "vec", None),
            _ => (owner, member, None),
        }
    };
    let identity = crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
        Language::Rust,
        owner,
        member,
    );
    let exact_external_call = parameter_count.map(|parameter_count| {
        ExactExternalCallProof::rust_external_call(
            format!("{}::{member}", owner.replace('.', "::")),
            parameter_count,
        )
    });
    CallDispatchLookup {
        status: Some(DefinitionLookupStatus::Resolved),
        boundaries: vec![CallDispatchBoundaryKind::External {
            from_import_boundary: false,
            callee_text: None,
            normalized_static_owner: Some(owner.into()),
            external_callee_identity: Some(identity),
        }],
        exact_external_call,
        work,
        ..CallDispatchLookup::default()
    }
}

fn unresolved_macro_identity(
    reason: &brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
    work: CallRelationWork,
) -> CallDispatchLookup {
    match reason {
        brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Route(error) => {
            rust_macro_route_error(*error, work)
        }
        _ => {
            // Competing endpoints in one scope preserve typed ambiguity.
            // Cross-placement disagreement uses the owner's Unresolved gap.
            let status = if matches!(
                reason,
                brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Ambiguous
            ) {
                DefinitionLookupStatus::Ambiguous
            } else {
                DefinitionLookupStatus::Incomplete
            };
            unresolved_dispatch_lookup(
                status,
                format!("Rust macro identity is incomplete: {reason:?}"),
                work,
            )
        }
    }
}

fn rust_macro_route_error(
    error: RustCargoRouteError,
    work: CallRelationWork,
) -> CallDispatchLookup {
    match error {
        RustCargoRouteError::Cancelled => CallDispatchLookup {
            cancelled: true,
            work,
            ..CallDispatchLookup::default()
        },
        RustCargoRouteError::Unavailable => unresolved_dispatch_lookup(
            DefinitionLookupStatus::Unavailable,
            "Rust macro visibility facts are unavailable".to_string(),
            work,
        ),
    }
}

pub(super) use brokk_bifrost_rust::macro_matcher::RustMacroSourceScope;

pub(super) use brokk_bifrost_rust::macro_matcher::{
    rust_macro_root_is_shadowed_in_scopes, rust_standard_macro_root_is_shadowed_in_scopes,
};
#[cfg(test)]
mod tests {
    use crate::analyzer::rust::RustAnalyzer;
    use crate::analyzer::rust::format_macro_dispatch::*;
    use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_rust::usage_walks::RustUsageWalks;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#15965: an absence proof trusted a facade provider (glob or named re-export) that a transient edit changed"
    )]
    fn macro_import_absence_rechecks_edited_providers() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner as Owner,
        };

        // (label, extra module declarations, facade source, extra file). The
        // edited provider is always helpers.rs; the extra file adds a second
        // named hop or an import cycle (cycles are legal Rust and must end).
        let variants = [
            ("glob", "", "pub use crate::helpers::*;", None),
            ("named", "", "pub use crate::helpers::format;", None),
            (
                "two-hop-named",
                "mod mid;",
                "pub use crate::mid::format;",
                Some(("src/mid.rs", "pub use crate::helpers::format;")),
            ),
            (
                "glob-cycle",
                "mod back;",
                "pub use crate::helpers::*; pub use crate::back::*;",
                Some(("src/back.rs", "pub use crate::facade::*;")),
            ),
        ];
        let mut failures = Vec::new();
        for (label, extra_mods, facade, extra_file) in variants {
            let source = format!(
                "mod helpers; mod facade; {extra_mods} use facade::format; pub fn run() {{ format!(\"x\"); }}"
            );
            let files = |helpers: &str| {
                let mut files = vec![
                    (
                        "Cargo.toml",
                        "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n".to_owned(),
                    ),
                    ("src/lib.rs", source.clone()),
                    ("src/helpers.rs", helpers.to_owned()),
                    ("src/facade.rs", facade.to_owned()),
                ];
                if let Some((path, content)) = extra_file {
                    files.push((path, content.to_owned()));
                }
                files
            };
            let borrowed = |files: &[(&'static str, String)]| {
                project(
                    &files
                        .iter()
                        .map(|(p, c)| (*p, c.as_str()))
                        .collect::<Vec<_>>(),
                )
            };
            let byte = source.rfind("format!").unwrap();
            let (temp, _) = borrowed(&files("pub fn format() {}"));
            let (_workspace, disk) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&disk, "src/lib.rs");
            let (identities, _) = macro_identity_and_dispatch(&disk, &file, &source, byte);
            if !identities
                .iter()
                .all(|identity| matches!(identity, Identity::Standard { .. }))
            {
                failures.push(format!("{label}: disk baseline: {identities:?}"));
                continue;
            }
            for edited in [
                "macro_rules! format { ($($t:tt)*) => {} } pub(crate) use format; pub fn format() {}",
                "pub use std::println as format;",
            ] {
                std::fs::write(temp.path().join("src/helpers.rs"), edited).unwrap();
                let analyzer = disk.update_all();
                let (identities, answer) =
                    macro_identity_and_dispatch(&analyzer, &file, &source, byte);
                // From-scratch answer for the same edit, for the failure message.
                let (fresh_temp, _) = borrowed(&files(edited));
                let (_fresh_workspace, fresh) = certified_analyzer(fresh_temp.path());
                let fresh_file = exact_analyzed_file(&fresh, "src/lib.rs");
                let (fresh_identities, _) =
                    macro_identity_and_dispatch(&fresh, &fresh_file, &source, byte);
                let stale = identities.iter().any(|identity| {
                    matches!(identity, Identity::Standard { owner: Owner::Alloc, member } if member == "format")
                });
                if stale || answer.exact_external_call.is_some() {
                    failures.push(format!(
                        "{label} / {edited}: warm={identities:?} exact_external={:?} from-scratch={fresh_identities:?}",
                        answer.exact_external_call
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    #[hardwon(
        "#16151: a proved macro through a facade ignored a provider that a transient edit gave the same name"
    )]
    fn proved_macro_import_rechecks_edited_facade_providers() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;

        let source =
            "mod a; mod helpers; mod facade; use facade::format; pub fn run() { format!(\"x\"); }";
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n";
        let macro_a = "macro_rules! format { ($($t:tt)*) => {} } pub(crate) use format;";
        let edited =
            "macro_rules! format { ($($t:tt)*) => {} } pub(crate) use format; pub fn format() {}";
        let byte = source.rfind("format!").unwrap();
        let mut failures = Vec::new();
        for (label, facade) in [
            ("glob", "pub use crate::a::*; pub use crate::helpers::*;"),
            (
                "named",
                "pub use crate::a::*; pub use crate::helpers::format;",
            ),
        ] {
            let build = |helpers: &str| {
                project(&[
                    ("Cargo.toml", manifest),
                    ("src/lib.rs", source),
                    ("src/a.rs", macro_a),
                    ("src/helpers.rs", helpers),
                    ("src/facade.rs", facade),
                ])
            };
            let (temp, _) = build("pub fn format() {}");
            let (_workspace, disk) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&disk, "src/lib.rs");
            let (baseline, _) = macro_identity_and_dispatch(&disk, &file, source, byte);
            if !baseline.iter().all(|identity| {
                matches!(identity, Identity::SourceDefinition { file, .. } if file == std::path::Path::new("src/a.rs"))
            }) {
                failures.push(format!("{label}: disk baseline: {baseline:?}"));
                continue;
            }
            std::fs::write(temp.path().join("src/helpers.rs"), edited).unwrap();
            let analyzer = disk.update_all();
            let (warm, _) = macro_identity_and_dispatch(&analyzer, &file, source, byte);
            let (fresh_temp, _) = build(edited);
            let (_fresh_workspace, fresh) = certified_analyzer(fresh_temp.path());
            let fresh_file = exact_analyzed_file(&fresh, "src/lib.rs");
            let (scratch, _) = macro_identity_and_dispatch(&fresh, &fresh_file, source, byte);
            // Warm may be less precise than from scratch, never different.
            let warm_certifies = warm.iter().any(|identity| {
                matches!(
                    identity,
                    Identity::SourceDefinition { .. } | Identity::Standard { .. }
                )
            });
            if warm_certifies && warm != scratch {
                failures.push(format!("{label}: warm={warm:?} from-scratch={scratch:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    #[hardwon("#15965: a function-only same-name import made a std/custom macro Shadowed")]
    fn macro_import_absence_requires_all_routes_closed() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner as Owner,
        };

        let custom = Identity::SourceDefinition {
            source_oid: git2::Oid::zero(),
            file: "src/macros.rs".into(),
            declaration: SourceDeclarationId::new(0),
        };
        let standard = Identity::Standard {
            owner: Owner::Alloc,
            member: "format".into(),
        };
        let mut failures = Vec::new();
        for (label, source, needle, expected) in [
            (
                "function-first",
                "mod helpers { pub fn println() {} } mod macros; use helpers::println; use macros::println; pub fn run() { println!(\"x\"); }",
                "println!",
                Some(custom.clone()),
            ),
            (
                "macro-first",
                "mod helpers { pub fn println() {} } mod macros; use macros::println; use helpers::println; pub fn run() { println!(\"x\"); }",
                "println!",
                Some(custom.clone()),
            ),
            (
                "prelude",
                "mod helpers { pub fn format() {} } use helpers::format; pub fn run() { format!(\"x\"); }",
                "format!",
                Some(standard.clone()),
            ),
            (
                // Sysroot sources are not mounted, so this cannot prove absence.
                "real-sysroot",
                "use std::fmt::format; pub fn run() { format!(\"x\"); }",
                "format!",
                Some(Identity::Shadowed),
            ),
            (
                "mixed-leaves",
                "mod helpers { pub fn format() {} } use {helpers::format, ext::format}; pub fn run() { format!(\"x\"); }",
                "format!",
                None,
            ),
            (
                "open-facade",
                "mod helpers { pub fn format() {} } mod facade { pub use crate::helpers::format; pub use std::fmt::*; } use facade::format; pub fn run() { format!(\"x\"); }",
                "format!",
                None,
            ),
            (
                "unknown-cfg",
                "mod helpers { pub fn format() {} } use helpers::format; #[cfg(mystery)] use ext::format; pub fn run() { format!(\"x\"); }",
                "format!",
                None,
            ),
            (
                "closed-multi-leaf",
                "mod helpers { pub fn format() {} } mod other { pub mod format {} } use {helpers::format, other::format}; pub fn run() { format!(\"x\"); }",
                "format!",
                Some(standard.clone()),
            ),
            (
                "unknown-glob",
                "mod helpers { pub fn format() {} } use helpers::format; use std::fmt::*; pub fn run() { format!(\"x\"); }",
                "format!",
                None,
            ),
            (
                "unknown-macro-use",
                "#[macro_use] extern crate alloc; mod helpers { pub fn format() {} } use helpers::format; pub fn run() { format!(\"x\"); }",
                "format!",
                None,
            ),
            (
                // The certificate-only variant of the absence proof resolved this
                // to alloc::format: an unresolved prefix has no route either.
                "function-then-unknown-external-failopen-of-certificate-only-proof",
                "mod helpers { pub fn format() {} } use helpers::format; use ext::format; pub fn run() { format!(\"x\"); }",
                "format!",
                None,
            ),
            (
                "unknown-external",
                "use ext::format; pub fn run() { format!(\"x\"); }",
                "format!",
                None,
            ),
            (
                "qualified-type",
                "pub struct Helper; use crate::Helper as std; pub fn run() { std::println!(\"x\"); }",
                "println!",
                Some(Identity::Shadowed),
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("src/lib.rs", source),
                (
                    "src/macros.rs",
                    "#[macro_export] macro_rules! custom_println { ($($t:tt)*) => {} } pub use crate::custom_println as println;",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind(needle).unwrap(),
            );
            let expected = expected.map(|identity| fixture_macro_identity(temp.path(), identity));
            let expected_status = if matches!(
                expected,
                Some(Identity::SourceDefinition { .. } | Identity::Standard { .. })
            ) {
                DefinitionLookupStatus::Resolved
            } else {
                DefinitionLookupStatus::Incomplete
            };
            let valid_identity = identities.iter().all(|identity| match &expected {
                Some(expected) => identity == expected,
                None => matches!(identity, Identity::Shadowed | Identity::Unknown(_)),
            });
            let valid_target = match &expected {
                Some(Identity::SourceDefinition { file, .. }) => {
                    answer.targets.len() == 1
                        && answer.targets[0].definition.source().rel_path() == file.as_path()
                        && answer.targets[0].definition.is_macro()
                        && answer.targets[0].proof == UsageProof::Proven
                        && answer.exact_external_call.is_none()
                }
                Some(Identity::Standard { .. }) => {
                    answer.targets.is_empty() && answer.exact_external_call.is_some()
                }
                _ => answer.targets.is_empty() && answer.exact_external_call.is_none(),
            };
            if !valid_identity || !valid_target || answer.status != Some(expected_status) {
                failures.push(format!("{label}: expected {expected:?} {expected_status:?}; identities={identities:?}; dispatch={answer:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    #[hardwon("#15550: an incomplete absence walk reported Shadowed instead of failing closed")]
    fn unproven_function_only_import_absence_fails_closed() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;

        // `facade::format` re-exports a function and an open glob, so the
        // import has no macro route while the currency walk cannot close the
        // facade. The prelude `format!` must stay Unknown: the resolver never
        // established that the import binds no macro.
        let source = "mod helpers { pub fn format() {} } mod facade { pub use crate::helpers::format; pub use std::fmt::*; } use facade::format; pub fn run() { format!(\"x\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", source),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let (identities, answer) =
            macro_identity_and_dispatch(&analyzer, &file, source, source.rfind("format!").unwrap());
        assert!(
            identities
                .iter()
                .all(|identity| matches!(identity, Identity::Unknown(_))),
            "an absence the checks never established must not report Shadowed: {identities:?}"
        );
        assert_eq!(answer.status, Some(DefinitionLookupStatus::Incomplete));
        assert!(answer.targets.is_empty());
        assert!(answer.exact_external_call.is_none());
    }

    #[test]
    #[hardwon(
        "#14266: namespace-only qualifiers, glob order and physical shadows lost forward authority"
    )]
    fn reviewed_macro_bindings_preserve_forward_authority() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
            StandardMacroOwner as Owner,
        };
        let macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        for (source, identity, status, indexed) in [
            (
                "pub fn helper() {} use crate::helper as std; pub fn run() { std::println!(\"hello\"); }",
                Identity::Standard {
                    owner: Owner::Std,
                    member: "println".into(),
                },
                DefinitionLookupStatus::Resolved,
                false,
            ),
            (
                "pub fn helper() {} pub fn run() { use crate::helper as std; std::println!(\"hello\"); }",
                Identity::Standard {
                    owner: Owner::Std,
                    member: "println".into(),
                },
                DefinitionLookupStatus::Resolved,
                false,
            ),
            (
                "pub fn run() { use custom::*; use std::*; println!(\"hello\"); }",
                Identity::Unknown(Unknown::Ambiguous),
                DefinitionLookupStatus::Ambiguous,
                true,
            ),
            (
                "pub fn run() { use std::*; use custom::*; println!(\"hello\"); }",
                Identity::Unknown(Unknown::Ambiguous),
                DefinitionLookupStatus::Ambiguous,
                true,
            ),
            (
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*)=>{} } pub fn run() { mod std { pub use crate::custom_println as println; } std::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
                true,
            ),
            (
                // #14956: the indexed crate named `std` is not the sysroot.
                "#![no_std] pub fn run() { mod std { pub use ::std::println; } std::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
                true,
            ),
            (
                "pub struct Helper; pub fn run() { use crate::Helper as std; std::println!(\"hello\"); }",
                Identity::Shadowed,
                DefinitionLookupStatus::Incomplete,
                false,
            ),
            (
                "pub struct Helper(u8); pub fn run() { use crate::Helper as std; std::println!(\"hello\"); }",
                Identity::Shadowed,
                DefinitionLookupStatus::Incomplete,
                false,
            ),
            (
                "pub mod helper {} pub fn helper() {} pub fn run() { use crate::helper as std; std::println!(\"hello\"); }",
                Identity::Shadowed,
                DefinitionLookupStatus::Incomplete,
                false,
            ),
            (
                "pub mod std {} pub fn helper() {} pub fn run() { use crate::helper as std; std::println!(\"hello\"); }",
                Identity::Shadowed,
                DefinitionLookupStatus::Incomplete,
                false,
            ),
            (
                "pub const HELPER: u8 = 0; pub fn run() { use crate::HELPER as std; std::println!(\"hello\"); }",
                Identity::Standard {
                    owner: Owner::Std,
                    member: "println".into(),
                },
                DefinitionLookupStatus::Resolved,
                false,
            ),
            (
                "pub static HELPER: u8 = 0; pub fn run() { use crate::HELPER as std; std::println!(\"hello\"); }",
                Identity::Standard {
                    owner: Owner::Std,
                    member: "println".into(),
                },
                DefinitionLookupStatus::Resolved,
                false,
            ),
            (
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*)=>{} } pub fn run() { mod std { pub use crate::custom_println as println; } std::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
                false,
            ),
        ] {
            let manifest = if indexed {
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\ncustom={path=\"custom\"}\n"
            } else {
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n"
            };
            let (temp, _) = project(&[
                ("Cargo.toml", manifest),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", macros),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("custom/src/lib.rs", macros),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                identity,
                status,
            );
        }
    }

    #[test]
    #[hardwon(
        "#14266: Cargo placements with different standard declarations agreed only by spelling"
    )]
    fn different_standard_declarations_across_placements_stay_incomplete() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let source = "pub fn run() { crate::facade::println!(\"hello\"); }";
        let macros = "#[macro_export] macro_rules! println { ($($t:tt)*)=>{} }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nfirst={package=\"std\",path=\"first\"}\nsecond={package=\"std\",path=\"second\"}\n",
            ),
            (
                "src/lib.rs",
                "pub mod facade { pub use first::println; } mod shared;",
            ),
            (
                "src/main.rs",
                "pub mod facade { pub use second::println; } mod shared; fn main() {}",
            ),
            ("src/shared.rs", source),
            (
                "first/Cargo.toml",
                "[package]\nname=\"std\"\nversion=\"1.0.0\"\nedition=\"2021\"\n",
            ),
            ("first/src/lib.rs", macros),
            (
                "second/Cargo.toml",
                "[package]\nname=\"std\"\nversion=\"2.0.0\"\nedition=\"2021\"\n",
            ),
            ("second/src/lib.rs", macros),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|f| f.rel_path() == std::path::Path::new("src/shared.rs"))
            .unwrap();
        assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.find("println!").unwrap(),
            Identity::Unknown(Unknown::Unresolved),
            DefinitionLookupStatus::Incomplete,
        );
    }

    #[test]
    #[hardwon("#14266: selected dependency edits reused predecessor macro publication endpoints")]
    fn edited_dependency_macro_publications_stay_incomplete() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        let macros = "#[macro_export] macro_rules! println { ($($t:tt)*)=>{} }";
        for source in [
            "pub fn run() { facade::println!(\"hello\"); }",
            "use facade::println; pub fn run() { println!(\"hello\"); }",
            "use facade::println as first; use self::first as println; pub fn run() { println!(\"hello\"); }",
            "pub fn run() { use facade::println as first; use first as println; println!(\"hello\"); }",
        ] {
            let facade = "pub use std::println;";
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nfacade={path=\"facade\"}\n",
                ),
                ("src/lib.rs", source),
                (
                    "facade/Cargo.toml",
                    "[package]\nname=\"facade\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"../std\"}\ncustom={path=\"../custom\"}\n",
                ),
                ("facade/src/lib.rs", facade),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", macros),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("custom/src/lib.rs", macros),
            ]);
            let (_workspace, disk) = certified_analyzer(temp.path());
            let file = disk
                .get_analyzed_files()
                .into_iter()
                .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            for (selected, target) in [
                (
                    format!("// same semantic reexport\n{facade}"),
                    "std/src/lib.rs",
                ),
                (
                    facade.replace("std::println", "custom::println"),
                    "custom/src/lib.rs",
                ),
                (String::new(), ""),
            ] {
                std::fs::write(temp.path().join("facade/src/lib.rs"), selected).unwrap();
                let analyzer = disk.update_all();
                crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
                if target.is_empty() {
                    // An empty facade leaves each source variant to its own
                    // fallback: the absolute facade path stays unresolved, a
                    // `use` falls back to the prelude, and a local alias
                    // shadows it. None may expose the deleted publication.
                    let (identities, answer) = macro_identity_and_dispatch(
                        &analyzer,
                        &file,
                        source,
                        source.rfind("println!").unwrap(),
                    );
                    for (label, identity) in ["None", "full", "cached"].into_iter().zip(identities)
                    {
                        assert!(
                            !matches!(identity, Identity::SourceDefinition { .. }),
                            "{label}: an emptied facade still exposes a source endpoint: {identity:?}"
                        );
                    }
                    assert!(
                        matches!(
                            answer.status,
                            Some(
                                DefinitionLookupStatus::Resolved
                                    | DefinitionLookupStatus::Incomplete
                                    | DefinitionLookupStatus::Unavailable
                            )
                        ),
                        "{answer:?}"
                    );
                } else {
                    // The saved reexport is current, so the reexported
                    // workspace crate is the honest endpoint. The stale
                    // predecessor (`std`) must never answer.
                    assert_macro_identity_and_dispatch(
                        &analyzer,
                        &file,
                        source,
                        source.rfind("println!").unwrap(),
                        Identity::SourceDefinition {
                            source_oid: git2::Oid::zero(),
                            file: target.into(),
                            declaration:
                                brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(
                                    0,
                                ),
                        },
                        DefinitionLookupStatus::Resolved,
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#14266+#14842: body-only edits certify std::vec while body-local macro/import/include/item-macro edits stay fail-closed"
    )]
    fn body_local_macro_shadows_do_not_certify_standard_vec() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner,
        };

        let disk = "pub fn probe() { let _values = vec![0u8]; }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nother={path=\"other\"}\n",
            ),
            ("src/lib.rs", disk),
            ("src/extra.rs", "macro_rules! vec { ($($t:tt)*) => { () } }"),
            (
                "other/Cargo.toml",
                "[package]\nname=\"other\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
            ),
            (
                "other/src/lib.rs",
                "#[macro_export] macro_rules! vec { ($($t:tt)*) => { () } }",
            ),
        ]);
        let (_workspace, base) = certified_analyzer(temp.path());
        let file = base
            .get_analyzed_files()
            .into_iter()
            .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
            .unwrap();

        // A genuine body-only edit (including a different byte length) certifies std/alloc::vec!.
        let body_only = "pub fn probe() { let _values = vec![1u8, 2u8, 3u8]; }";
        std::fs::write(temp.path().join("src/lib.rs"), body_only).unwrap();
        let analyzer = base.update_all();
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            body_only,
            body_only.rfind("vec!").unwrap(),
            Identity::Standard {
                owner: StandardMacroOwner::Alloc,
                member: "vec".to_owned(),
            },
            DefinitionLookupStatus::Resolved,
        );

        // Any body-local binding or macro/include edit must NOT certify Standard.
        for (case, edited_src) in [
            (
                "body-local macro_rules! vec",
                "pub fn probe() { macro_rules! vec { ($($t:tt)*) => { () } } let _values = vec![1u8]; }",
            ),
            (
                "body-local use other::vec",
                "pub fn probe() { use other::vec; let _values = vec![1u8]; }",
            ),
            (
                "body-local use other::*",
                "pub fn probe() { use other::*; let _values = vec![1u8]; }",
            ),
            (
                "body-local include!",
                "pub fn probe() { include!(\"extra.rs\"); let _values = vec![1u8]; }",
            ),
            (
                "item-position macro",
                "unknown_item!(); pub fn probe() { let _values = vec![1u8]; }",
            ),
            (
                "inner no_implicit_prelude attribute",
                "#![no_implicit_prelude] pub fn probe() { let _values = vec![1u8]; }",
            ),
        ] {
            std::fs::write(temp.path().join("src/lib.rs"), edited_src).unwrap();
            let analyzer = base.update_all();
            crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                edited_src,
                edited_src.rfind("vec!").unwrap(),
            );
            for (label, identity) in ["None", "full", "cached"].into_iter().zip(identities) {
                assert!(
                    !matches!(identity, Identity::Standard { .. }),
                    "{case} ({label}): a saved edit must never certify Standard, got {identity:?}"
                );
            }
            assert!(
                answer.exact_external_call.is_none(),
                "{case}: a saved edit must never dispatch to standard external model, got {answer:?}"
            );
        }
    }
    #[test]
    #[hardwon("#14266: a new Cargo placement borrowed another placement's prelude authority")]
    fn added_cargo_placement_cannot_borrow_existing_prelude() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let source = "pub fn run() { println!(\"hello\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", "mod shared;"),
            ("src/main.rs", "#![no_implicit_prelude] fn main() {}"),
            ("src/shared.rs", source),
        ]);
        let (_workspace, disk) = certified_analyzer(temp.path());
        let file = disk
            .get_analyzed_files()
            .into_iter()
            .find(|f| f.rel_path() == std::path::Path::new("src/shared.rs"))
            .unwrap();
        std::fs::write(
            temp.path().join("src/main.rs"),
            "#![no_implicit_prelude] mod shared; fn main() {}",
        )
        .unwrap();
        let analyzer = disk.update_all();
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.find("println!").unwrap(),
            Identity::Unknown(Unknown::Unresolved),
            DefinitionLookupStatus::Incomplete,
        );
    }

    #[test]
    #[hardwon("#14266: exact standard crate aliases were compared with their written qualifier")]
    fn explicit_standard_crate_aliases_follow_endpoint_identity() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        // #14956: `core` and `alloc` here are indexed workspace path crates without
        // sysroot provenance, so `use core as std` / `use alloc as std` must follow
        // the alias to the exact workspace source declaration rather than `Standard`.
        for (source, expected_file) in [
            (
                "use core as std; pub fn run() { std::assert!(true); }",
                "core/src/lib.rs",
            ),
            (
                "use alloc as std; pub fn run() { let _ = std::vec![1_u8]; }",
                "alloc/src/lib.rs",
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\ncore={path=\"core\"}\nalloc={path=\"alloc\"}\n",
                ),
                ("src/lib.rs", source),
                (
                    "core/Cargo.toml",
                    "[package]\nname=\"core\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "core/src/lib.rs",
                    "#[macro_export] macro_rules! assert { ($($t:tt)*)=>{} }",
                ),
                (
                    "alloc/Cargo.toml",
                    "[package]\nname=\"alloc\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "alloc/src/lib.rs",
                    "#[macro_export] macro_rules! vec { ($($t:tt)*)=>{} }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("std::").unwrap(),
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: expected_file.into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            );
        }
    }

    #[test]
    #[hardwon("#14266: grouped import validation followed an unrelated edited leaf")]
    fn grouped_imports_validate_only_selected_macro_leaf() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        for source in [
            "mod other; use {std::println, crate::other::helper}; pub fn run() { println!(\"hello\"); }",
            "mod other; use std::println; use crate::other::helper; pub fn run() { println!(\"hello\"); }",
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
                ),
                ("src/lib.rs", source),
                ("src/other.rs", "pub fn helper() {}"),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*)=>{} }",
                ),
            ]);
            let (_workspace, disk) = certified_analyzer(temp.path());
            let file = disk
                .get_analyzed_files()
                .into_iter()
                .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            std::fs::write(
                temp.path().join("src/other.rs"),
                "// edited helper\npub fn helper() {}",
            )
            .unwrap();
            let analyzer = disk.update_all();
            crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
            // #14956: `std` is an indexed workspace crate without sysroot provenance,
            // so the unedited selected macro leaf resolves to `std/src/lib.rs` (not `Standard`).
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            );
        }
    }
    fn candidate_admission(
        files: &[(&str, &str)],
        source_path: &str,
        source: &str,
    ) -> super::super::candidate_macro_admission::CandidateMacroAdmission {
        let mut project = crate::inline_project::InlineTestProject::with_language(Language::Rust);
        for (path, contents) in files {
            project = project.file(*path, *contents);
        }
        if !files.iter().any(|(path, _)| *path == source_path) {
            project = project.file(source_path, source);
        }
        let project = project.build();
        let filesystem = brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root())
            .expect("filesystem fixture project");
        let workspace = brokk_bifrost_analysis::WorkspaceAnalyzer::build_ephemeral_footgun(
            std::sync::Arc::new(filesystem),
            brokk_bifrost_analysis::AnalyzerConfig::default(),
        )
        .expect("workspace should build");
        let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            RustAnalyzer,
        >(workspace.analyzer())
        .expect("workspace owns its Rust analyzer");
        super::super::test_support::prepare_rust_for_test(analyzer);
        let scope = AnalyzerQueryScope::new(analyzer);
        let walks = RustUsageWalks::new(analyzer, scope.token()).expect("Rust usage walks");
        let file = ProjectFile::new(project.root(), source_path);
        let exposed = if source.contains("renamed::info!") {
            "renamed"
        } else {
            "log"
        };
        let byte = source
            .find(&format!("{exposed}::info!"))
            .expect("candidate invocation");
        super::super::candidate_macro_admission::admit_candidate_macro(
            analyzer, &walks, &file, exposed, "info", byte, false,
        )
    }

    fn assert_receipt(
        admission: &super::super::candidate_macro_admission::CandidateMacroAdmission,
    ) {
        assert_ne!(
            admission.reads.digest().as_bytes(),
            &[0; 32],
            "empty read receipt"
        );
    }

    const SOURCE: &str = "pub fn run() { log::info!(\"message\"); }";
    const MANIFEST: &str = "[package]\nname=\"candidate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n";

    fn fixture_macro_source_oid(root: &std::path::Path, file: &std::path::Path) -> git2::Oid {
        git2::Oid::hash_object(
            git2::ObjectType::Blob,
            &std::fs::read(root.join(file)).unwrap(),
        )
        .unwrap()
    }

    fn fixture_macro_identity(
        root: &std::path::Path,
        mut identity: brokk_bifrost_rust::macro_matcher::StandardMacroIdentity,
    ) -> brokk_bifrost_rust::macro_matcher::StandardMacroIdentity {
        // Case tables describe the file and declaration. Assert their revision
        // independently from the actual fixture bytes, including line endings.
        if let brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::SourceDefinition {
            file,
            source_oid,
            ..
        } = &mut identity
        {
            *source_oid = fixture_macro_source_oid(root, file);
        }
        identity
    }

    fn assert_macro_identity_and_dispatch(
        analyzer: &RustAnalyzer,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        source: &str,
        byte: usize,
        expected_identity: brokk_bifrost_rust::macro_matcher::StandardMacroIdentity,
        expected_status: DefinitionLookupStatus,
    ) -> CallDispatchLookup {
        let expected_identity = fixture_macro_identity(file.root(), expected_identity);
        let (identities, answer) = macro_identity_and_dispatch(analyzer, file, source, byte);
        for (label, identity) in ["None", "full", "cached"].into_iter().zip(identities) {
            assert_eq!(identity, expected_identity, "{label}: {source}");
        }
        assert_eq!(answer.status, Some(expected_status), "{answer:?}");
        if let brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::SourceDefinition {
            file,
            ..
        } = &expected_identity
        {
            let [target] = answer.targets.as_slice() else {
                panic!("a proved source identity must dispatch to exactly one source: {answer:?}");
            };
            assert_eq!(
                target.definition.source().rel_path(),
                file.as_path(),
                "{answer:?}"
            );
            assert!(target.definition.is_macro(), "{answer:?}");
            assert_eq!(target.proof, UsageProof::Proven, "{answer:?}");
            assert!(answer.exact_external_call.is_none(), "{answer:?}");
        }
        if matches!(
            expected_status,
            DefinitionLookupStatus::Incomplete | DefinitionLookupStatus::Ambiguous
        ) {
            assert!(answer.targets.is_empty(), "{answer:?}");
            assert!(answer.exact_external_call.is_none(), "{answer:?}");
        }
        answer
    }

    fn macro_identity_and_dispatch(
        analyzer: &RustAnalyzer,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        source: &str,
        byte: usize,
    ) -> (
        [brokk_bifrost_rust::macro_matcher::StandardMacroIdentity; 3],
        CallDispatchLookup,
    ) {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, MacroDefinitionInventory, standard_macro_identity,
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        let walks = RustUsageWalks::new(analyzer, scope.token()).unwrap();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut invocation = tree
            .root_node()
            .named_descendant_for_byte_range(byte, byte + 1)
            .unwrap();
        while invocation.kind() != "macro_invocation" {
            invocation = invocation.parent().unwrap();
        }
        let full = ExportedMacroDefinitions::from_root(tree.root_node(), source);
        let inventory = MacroDefinitionInventory::build(&tree, source, &|| true).unwrap();
        let cached = inventory.exported(&tree);
        let identities = [None, Some(&full), Some(&cached)].map(|exports| {
            standard_macro_identity(
                analyzer,
                walks.token(),
                &|| true,
                file,
                invocation,
                source,
                &tree,
                exports,
                invocation,
                &[],
            )
        });
        let range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: invocation.start_byte(),
            end_byte: invocation.end_byte(),
            start_line: invocation.start_position().row + 1,
            end_line: invocation.end_position().row + 1,
        };
        let mut memos =
            brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default(
            );
        let answer = dispatch(
            CallDispatchLanguageRequest {
                analyzer,
                token: scope.token(),
                file,
                source,
                tree: &tree,
                macro_inventory: Some(&inventory),
                macro_source: None,
                source_witness: None,
                macro_proof_request: None,
                call_span: &range,
                member_selection: None,
                cancellation: None,
                work: Default::default(),
                special_dispatch_memos: &mut memos,
            },
            None,
        );
        let answer = answer.unwrap();
        (identities, answer)
    }

    /// Dispatch one macro invocation through the production entry point.
    fn qualified_logging_dispatch_answer(
        analyzer: &RustAnalyzer,
        file: &ProjectFile,
        source: &str,
        invocation_start: usize,
    ) -> CallDispatchLookup {
        let mut memos =
            brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default(
            );
        qualified_logging_dispatch_answer_in(
            analyzer,
            file,
            source,
            invocation_start,
            &mut memos,
            None,
            None,
        )
    }

    fn qualified_logging_dispatch_answer_in(
        analyzer: &RustAnalyzer,
        file: &ProjectFile,
        source: &str,
        invocation_start: usize,
        memos: &mut brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos,
        cancellation: Option<&CancellationToken>,
        source_witness: Option<
            &brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchSourceWitness,
        >,
    ) -> CallDispatchLookup {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut invocation = tree
            .root_node()
            .named_descendant_for_byte_range(invocation_start, invocation_start + 1)
            .expect("site node");
        while invocation.kind() != "macro_invocation" {
            invocation = invocation.parent().expect("macro invocation");
        }
        let range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: invocation.start_byte(),
            end_byte: invocation.end_byte(),
            start_line: invocation.start_position().row + 1,
            end_line: invocation.end_position().row + 1,
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        dispatch(
            CallDispatchLanguageRequest {
                analyzer,
                token: scope.token(),
                file,
                source,
                tree: &tree,
                macro_inventory: None,
                macro_source: None,
                macro_proof_request: None,
                call_span: &range,
                member_selection: None,
                cancellation,
                source_witness,
                work: Default::default(),
                special_dispatch_memos: memos,
            },
            None,
        )
        .expect("dispatch")
    }

    /// The external callee owner a resolved dispatch names, if any.
    fn external_dispatch_owner(answer: &CallDispatchLookup) -> Option<&str> {
        answer
            .boundaries
            .iter()
            .find_map(|boundary| match boundary {
                CallDispatchBoundaryKind::External {
                    external_callee_identity: Some(identity),
                    ..
                } => Some(identity.owner_fqn()),
                _ => None,
            })
    }

    fn assert_published_custom_macro_source(source: &str, dependencies: &str) {
        use super::super::call_conversion::CALL_ARGUMENT_CONVERSION_PROVER;
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            CallArgumentConversionProver, CallConversionCache, ConversionSyntax,
        };
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;

        let manifest = format!(
            "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\n{dependencies}\n"
        );
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("src/lib.rs", source),
            (
                "custom/Cargo.toml",
                "[package]\nname=\"custom\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            (
                "custom/src/lib.rs",
                "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
            ),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path() == std::path::Path::new("src/lib.rs"))
            .expect("the invocation belongs to the exact caller file");
        let (identities, answer) = macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.rfind("println!").unwrap(),
        );

        let cache = CallConversionCache::default();
        let parsed = cache.source(&analyzer, &file).unwrap();
        let operand_byte = source.rfind(", x)").unwrap() + 2;
        let tree = parsed
            .tree_for_range(operand_byte, operand_byte + 1)
            .unwrap();
        let operand = tree
            .root_node()
            .named_descendant_for_byte_range(operand_byte, operand_byte + 1)
            .unwrap();
        assert!(
            CALL_ARGUMENT_CONVERSION_PROVER.unknown_conversion_may_run_user_code(
                &analyzer,
                &cache,
                Some(ConversionSyntax {
                    file: &file,
                    node: operand,
                    source
                }),
                None,
                None,
            ),
            "a custom macro must keep the conservative conversion answer: {source}"
        );
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Resolved),
            "published custom macro lost its source target; identities={identities:?}, lookup={answer:?}"
        );
        assert!(answer.exact_external_call.is_none(), "{answer:?}");
        let [target] = answer.targets.as_slice() else {
            panic!("expected exactly the published custom declaration: {answer:?}");
        };
        assert_eq!(
            target.definition.fq_name_str(),
            "custom.println",
            "{answer:?}"
        );
        assert_eq!(target.proof, UsageProof::Proven, "{answer:?}");
        assert!(target.definition.is_macro(), "{answer:?}");
        for identity in identities {
            assert_eq!(
                identity,
                Identity::SourceDefinition {
                    source_oid: fixture_macro_source_oid(
                        file.root(),
                        std::path::Path::new("custom/src/lib.rs")
                    ),
                    file: "custom/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                "dispatch must use exactly the source declaration proved by identity: {source}"
            );
        }
    }

    #[test]
    #[hardwon("#14266: a published custom macro reexport lost its proven source target")]
    fn published_custom_macro_source_target_facade() {
        assert_published_custom_macro_source(
            "struct Foo; mod facade { pub use custom::println; } pub fn run(x: &Foo) { crate::facade::println!(\"{}\", x); }",
            "custom={path=\"custom\"}",
        );
    }

    #[test]
    #[hardwon("#14266: a published custom macro reexport lost its proven source target")]
    fn published_custom_macro_source_target_direct() {
        assert_published_custom_macro_source(
            "struct Foo; pub fn run(x: &Foo) { custom::println!(\"{}\", x); }",
            "custom={path=\"custom\"}",
        );
    }

    #[test]
    #[hardwon("#14266: a published custom macro reexport lost its proven source target")]
    fn published_custom_macro_source_target_import() {
        assert_published_custom_macro_source(
            "struct Foo; use custom::println; pub fn run(x: &Foo) { println!(\"{}\", x); }",
            "custom={path=\"custom\"}",
        );
    }

    #[test]
    #[hardwon("#14266: a published custom macro reexport lost its proven source target")]
    fn published_custom_macro_source_target_std_alias() {
        assert_published_custom_macro_source(
            "#![no_std] struct Foo; pub fn run(x: &Foo) { ::std::println!(\"{}\", x); }",
            "std={package=\"custom\",path=\"custom\"}",
        );
    }

    #[test]
    #[hardwon("#14266: textual ancestry ignored a crate-root placement beside a module placement")]
    fn textual_macro_ancestry_compares_root_and_module_placements() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        let shared = "pub fn run(x: &String) { println!(\"{}\", x); } fn main() {}";
        let mut failures = Vec::new();
        for (lib, bin, parent, parent_source) in [
            (
                "src/shared.rs",
                "src/main.rs",
                "src/main.rs",
                "macro_rules! println { ($($t:tt)*) => {} } mod shared; fn main() {}",
            ),
            (
                "src/lib.rs",
                "src/shared.rs",
                "src/lib.rs",
                "macro_rules! println { ($($t:tt)*) => {} } pub mod shared;",
            ),
        ] {
            let manifest = format!(
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\nautobins=false\n[lib]\npath=\"{lib}\"\n[[bin]]\nname=\"app_bin\"\npath=\"{bin}\"\n"
            );
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/shared.rs", shared),
                (parent, parent_source),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/shared.rs");
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                shared,
                shared.find("println!").unwrap(),
            );
            if !identities
                .iter()
                .all(|identity| matches!(identity, Identity::Unknown(_)))
                || answer.status != Some(DefinitionLookupStatus::Incomplete)
                || !answer.targets.is_empty()
                || answer.exact_external_call.is_some()
            {
                failures.push(format!("lib={lib}, bin={bin}: {identities:?}, {answer:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "root and module placements must agree: {failures:#?}"
        );
    }

    #[test]
    #[hardwon("#14266: a renamed local macro in a crate named std acquired the std model")]
    fn renamed_macro_in_local_std_keeps_source_identity() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        let source = "#![no_std] #[macro_export] macro_rules! print { ($($t:tt)*) => { user(); } } fn user() {} use crate::print as println; pub fn run() { println!(\"hello\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", source),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let answer = assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.rfind("println!").unwrap(),
            Identity::SourceDefinition {
                source_oid: git2::Oid::zero(),
                file: "src/lib.rs".into(),
                declaration: SourceDeclarationId::new(0),
            },
            DefinitionLookupStatus::Resolved,
        );
        assert_eq!(answer.targets[0].definition.short_name(), "print");
        assert!(answer.exact_external_call.is_none());

        // #14956: same-name indexed workspace `std` has no sysroot provenance either,
        // so it must resolve to its exact source declaration in `std/src/lib.rs` (never `Standard`).
        let source = "use std::println; pub fn run() { println!(\"hello\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
            ),
            ("src/lib.rs", source),
            (
                "std/Cargo.toml",
                "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            (
                "std/src/lib.rs",
                "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
            ),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let answer = assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.find("println!").unwrap(),
            Identity::SourceDefinition {
                source_oid: git2::Oid::zero(),
                file: "std/src/lib.rs".into(),
                declaration: SourceDeclarationId::new(0),
            },
            DefinitionLookupStatus::Resolved,
        );
        assert_eq!(answer.targets[0].definition.short_name(), "println");
        assert!(answer.exact_external_call.is_none());
    }

    #[test]
    #[hardwon(
        "#14266: a canonical standard macro alias certified an incompatible written lowering"
    )]
    fn standard_macro_alias_dispatch_requires_the_written_runtime_layout() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        // Q-1 + #14956: indexed workspace `std` has no sysroot provenance, so both
        // renamed and same-name imports resolve to their exact `std/src/lib.rs`
        // source declaration (never `Standard`); real unindexed stdlib controls below
        // keep `Standard`.
        let mut failures = Vec::new();
        for (source, needle, canonical, source_declaration) in [
            (
                "use std::assert_eq as println; pub fn run() { println!(\"{}\", \"right\"); }",
                "println!",
                "assert_eq",
                Some(0),
            ),
            (
                // Use Cargo-renamed indexed std independently of #15419.
                "mod alias { pub use indexed::assert_eq as println; } use alias::*; pub fn run() { println!(\"{}\", \"right\"); }",
                "println!",
                "assert_eq",
                Some(0),
            ),
            (
                "use std::vec as println; pub fn run() { println!(\"{}\", \"right\"); }",
                "println!",
                "vec",
                Some(2),
            ),
            (
                "use std::write as format_args; pub fn run() { format_args!(\"hello\"); }",
                "format_args!",
                "write",
                Some(3),
            ),
            (
                "use std::println; pub fn run() { println!(\"hello\"); }",
                "println!",
                "println",
                Some(1),
            ),
            (
                "use std::write; pub fn run() { let mut out = String::new(); write!(&mut out, \"hello\"); }",
                "write!",
                "write",
                Some(3),
            ),
            (
                "pub fn run() { println!(\"hello\"); }",
                "println!",
                "println",
                None,
            ),
            (
                "pub fn run() { let mut out = String::new(); std::write!(&mut out, \"hello\"); }",
                "write!",
                "write",
                None,
            ),
        ] {
            let manifest = if source_declaration.is_some() {
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\nindexed={package=\"std\",path=\"std\"}\n"
            } else {
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n"
            };
            let mut files = vec![("Cargo.toml", manifest), ("src/lib.rs", source)];
            if source_declaration.is_some() {
                files.extend([
                    (
                        "std/Cargo.toml",
                        "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                    ),
                    (
                        "std/src/lib.rs",
                        "#[macro_export] macro_rules! assert_eq { ($($t:tt)*) => {} } #[macro_export] macro_rules! println { ($($t:tt)*) => {} } #[macro_export] macro_rules! vec { ($($t:tt)*) => {} } #[macro_export] macro_rules! write { ($($t:tt)*) => {} } #[macro_export] macro_rules! format_args { ($($t:tt)*) => {} }",
                    ),
                ]);
            }
            let (temp, _) = project(&files);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let (identities, answer) =
                macro_identity_and_dispatch(&analyzer, &file, source, source.find(needle).unwrap());
            let expected = fixture_macro_identity(
                temp.path(),
                match source_declaration {
                    Some(declaration) => Identity::SourceDefinition {
                        source_oid: git2::Oid::zero(),
                        file: "std/src/lib.rs".into(),
                        declaration: SourceDeclarationId::new(declaration),
                    },
                    None => Identity::Standard {
                        owner: brokk_bifrost_rust::macro_matcher::StandardMacroOwner::Std,
                        member: canonical.into(),
                    },
                },
            );
            let identity_agrees = identities.iter().all(|identity| identity == &expected);
            let dispatch_agrees = answer.status == Some(DefinitionLookupStatus::Resolved)
                && (source_declaration.is_none()
                    || (matches!(answer.targets.as_slice(), [target]
                        if target.definition.source().rel_path() == std::path::Path::new("std/src/lib.rs")
                            && target.definition.short_name() == canonical
                            && target.proof == UsageProof::Proven)
                        && answer.exact_external_call.is_none()));
            if !identity_agrees || !dispatch_agrees {
                failures.push(format!("{source}: {identities:?}, {answer:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "renames must retain source identity without a standard model: {failures:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#14266: an embedded local macro was upgraded to an unrelated outer source declaration"
    )]
    fn embedded_textual_macro_keeps_its_fragment_binding() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionCache;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::graph_support::RustFactSource;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroInvocation,
        };
        let mut failures = Vec::new();
        // P-B: the nearest operand can contain no binder while its enclosing
        // non-primary operand supplies the textual definition.
        for (inner, body) in [
            ("macro_rules! format { ($y:expr) => { $y }; }", "format!(x)"),
            (
                "macro_rules! format { ($y:expr) => { $y }; }",
                "std::dbg!({ format!(x) })",
            ),
            ("", "format!(x)"),
        ] {
            let source = format!(
                "macro_rules! format {{ ($x:expr) => {{ $x }}; }} pub fn run(x: &String) {{ std::println!(\"{{}}\", {{ {inner} {body} }}); }}"
            );
            let (temp, _) = project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", source.as_str())]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let cache = CallConversionCache::default();
            let parsed = cache.source(&analyzer, &file).unwrap();
            let backing = parsed.prepared_macro_source().unwrap();
            let byte = source.rfind("format!(x)").unwrap();
            let tree = parsed.tree_for_range(byte, byte + 1).unwrap();
            assert!(!std::ptr::eq(tree, backing.prepared.tree()));
            let mut invocation = tree
                .root_node()
                .named_descendant_for_byte_range(byte, byte + 1)
                .unwrap();
            while invocation.kind() != "macro_invocation" {
                invocation = invocation.parent().unwrap();
            }
            let enclosing = parsed.enclosing_macro_trees(tree, invocation);
            let inventory = backing.macro_inventory(tree);
            let exported = inventory.exported(tree);
            let scope = AnalyzerQueryScope::new(&analyzer);
            let identity = analyzer.selected_standard_macro_identity(
                &file,
                &StandardMacroInvocation {
                    tree,
                    primary_tree: Some(backing.prepared.tree()),
                    lexical_caches: analyzer.inner.adapter().lexical_caches(),
                    token: Some(scope.token()),
                    invocation,
                    source: &source,
                    exported: Some(&exported),
                    lexical_context: invocation,
                    enclosing_fragments: &enclosing,
                    import_inventories: &[(tree, inventory.as_ref())],
                },
                &mut |_| true,
            );
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: invocation.start_byte(),
                end_byte: invocation.end_byte(),
                start_line: invocation.start_position().row + 1,
                end_line: invocation.end_position().row + 1,
            };
            let mut memos = Default::default();
            let answer = dispatch(
                CallDispatchLanguageRequest {
                    analyzer: &analyzer,
                    token: scope.token(),
                    file: &file,
                    source: &source,
                    source_witness: None,
                    tree,
                    macro_inventory: Some(inventory.as_ref()),
                    macro_source: Some(backing),
                    macro_proof_request: None,
                    call_span: &range,
                    member_selection: None,
                    cancellation: None,
                    work: Default::default(),
                    special_dispatch_memos: &mut memos,
                },
                None,
            )
            .unwrap();
            let agrees = if inner.is_empty() {
                matches!(identity, Identity::SourceDefinition { .. })
                    && answer.status == Some(DefinitionLookupStatus::Resolved)
            } else {
                identity == Identity::LocallyBound
                    && answer.status == Some(DefinitionLookupStatus::Incomplete)
                    && answer.targets.is_empty()
                    && answer.exact_external_call.is_none()
            };
            if !agrees {
                failures.push(format!("inner={inner:?}: {identity:?}, {answer:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "embedded binders must retain their physical owner: {failures:#?}"
        );
    }

    #[test]
    #[hardwon("#14266: a patched bridge returned a.rs for crate::b")]
    fn published_custom_macro_source_target_identical_files() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};

        let twin = "macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println;";
        let cases: &[&[&str]] = &[&["a"], &["b"], &["a", "b"], &["b", "a"]];
        let mut failures = Vec::new();
        for modules in cases {
            let calls = modules
                .iter()
                .map(|module| format!("crate::{module}::println!(\"message\");"))
                .collect::<Vec<_>>()
                .join(" ");
            let source = format!("mod a; mod b; pub fn run() {{ {calls} }}");
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"twins\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("src/lib.rs", source.as_str()),
                ("src/a.rs", twin),
                ("src/b.rs", twin),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            for module in *modules {
                let (identities, answer) = macro_identity_and_dispatch(
                    &analyzer,
                    &file,
                    &source,
                    source.find(&format!("crate::{module}::println!")).unwrap(),
                );
                // #14668: published rows can share a declaration's blob while losing
                // its selected file. An unproved source must not gain a target.
                let closed = answer.status == Some(DefinitionLookupStatus::Incomplete)
                    && answer.targets.is_empty()
                    && answer.exact_external_call.is_none();
                if !closed {
                    failures.push(format!("{modules:?}: {module}: {identities:?}, {answer:?}"));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "unproved twin endpoints stay incomplete without targets: {failures:#?}"
        );
    }

    #[test]
    #[hardwon("#14266: edited module glob absence incorrectly certified a standard macro")]
    fn module_glob_absence_requires_current_publication() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
            StandardMacroOwner as Owner,
        };
        let source = "use crate::facade::*; pub fn run() { println!(\"hello\"); }";
        for separate in [false, true] {
            let root = format!(
                "#[macro_export] macro_rules! custom_println {{ ($($t:tt)*)=>{{}} }} mod facade; {}",
                if separate { "mod child;" } else { source },
            );
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("src/lib.rs", &root),
                ("src/child.rs", source),
                ("src/facade.rs", ""),
            ]);
            let (_workspace, disk) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(
                &disk,
                if separate {
                    "src/child.rs"
                } else {
                    "src/lib.rs"
                },
            );
            let selected = if separate { source } else { &root };
            let byte = selected.rfind("println!").unwrap();
            assert_macro_identity_and_dispatch(
                &disk,
                &file,
                selected,
                byte,
                Identity::Standard {
                    owner: Owner::Std,
                    member: "println".into(),
                },
                DefinitionLookupStatus::Resolved,
            );
            // A comment-only facade matches the disk baseline above; the
            // changed publication is the one that must overturn it.
            let facade = "pub use crate::custom_println as println;";
            std::fs::write(temp.path().join("src/facade.rs"), facade).unwrap();
            let analyzer = disk.update_all();
            crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                selected,
                byte,
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            );
        }

        for positive in [false, true] {
            for block_local in [false, true] {
                let imports = format!(
                    "{} use crate::facade::*;",
                    // Use Cargo-renamed indexed std independently of #15419.
                    if positive { "use indexed::*;" } else { "" }
                );
                let source = format!(
                    "{}mod facade; mod leaf; {} #[macro_export] macro_rules! custom_println {{ ($($t:tt)*)=>{{}} }} pub fn run() {{ {} println!(\"hello\"); }}",
                    if positive && block_local {
                        "#![no_std]\n"
                    } else {
                        ""
                    },
                    if block_local { "" } else { imports.as_str() },
                    if block_local { imports.as_str() } else { "" }
                );
                let manifest = if positive {
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nindexed={package=\"std\",path=\"std\"}\n"
                } else {
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n"
                };
                let (temp, _) = project(&[
                    ("Cargo.toml", manifest),
                    ("src/lib.rs", source.as_str()),
                    ("src/facade.rs", "pub use crate::leaf::*;"),
                    ("src/leaf.rs", ""),
                    (
                        "std/Cargo.toml",
                        "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                    ),
                    (
                        "std/src/lib.rs",
                        "#[macro_export] macro_rules! println { ($($t:tt)*)=>{} }",
                    ),
                ]);
                let (_workspace, disk) = certified_analyzer(temp.path());
                let file = exact_analyzed_file(&disk, "src/lib.rs");
                let byte = source.rfind("println!").unwrap();
                // #14956: `positive=true` imports from an indexed workspace `std` crate
                // without sysroot provenance (resolving to `std/src/lib.rs`), whereas
                // `positive=false` uses the real unindexed stdlib prelude (`Standard`).
                let disk_expected = if positive {
                    Identity::SourceDefinition {
                        source_oid: git2::Oid::zero(),
                        file: "std/src/lib.rs".into(),
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                    }
                } else {
                    Identity::Standard {
                        owner: Owner::Std,
                        member: "println".into(),
                    }
                };
                assert_macro_identity_and_dispatch(
                    &disk,
                    &file,
                    &source,
                    byte,
                    disk_expected,
                    DefinitionLookupStatus::Resolved,
                );
                std::fs::write(
                    temp.path().join("src/leaf.rs"),
                    "pub use crate::custom_println as println;",
                )
                .unwrap();
                let analyzer = disk.update_all();
                crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
                let (expected_identity, expected_status) = if positive || block_local {
                    (
                        Identity::Unknown(Unknown::Ambiguous),
                        DefinitionLookupStatus::Ambiguous,
                    )
                } else {
                    (
                        Identity::SourceDefinition {
                            source_oid: git2::Oid::zero(),
                            file: "src/lib.rs".into(),
                            declaration:
                                brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(
                                    2,
                                ),
                        },
                        DefinitionLookupStatus::Resolved,
                    )
                };
                assert_macro_identity_and_dispatch(
                    &analyzer,
                    &file,
                    &source,
                    byte,
                    expected_identity,
                    expected_status,
                );
            }
        }
        // A missing disk publication cannot establish absence. A current facade
        // whose only open input is an unindexed external glob preserves the prelude.
        let source = "mod facade; use crate::facade::*; pub fn run() { println!(\"hello\"); }";
        for facade in [None, Some("pub use missing::*;")] {
            let mut files = vec![
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nmissing=\"1\"\n",
                ),
                ("src/lib.rs", source),
            ];
            if let Some(facade) = facade {
                files.push(("src/facade.rs", facade));
            }
            let (temp, _) = project(&files);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                if facade.is_some() {
                    Identity::Standard {
                        owner: Owner::Std,
                        member: "println".into(),
                    }
                } else {
                    Identity::Unknown(Unknown::Unresolved)
                },
                if facade.is_some() {
                    DefinitionLookupStatus::Resolved
                } else {
                    DefinitionLookupStatus::Incomplete
                },
            );
        }
    }

    #[test]
    #[hardwon("#14266: a sibling Cargo placement supplied the local glob presence witness")]
    fn local_glob_presence_is_scoped_to_each_cargo_placement() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let source =
            "pub fn run() { use crate::left::*; use crate::right::*; println!(\"hello\"); }";
        for indexed in [false, true] {
            // A re-export through an unindexed external glob leaves the facade
            // unresolved. The indexed branch proves an endpoint in each placement.
            let dependency = if indexed {
                "standard={package=\"std\",path=\"std\"}"
            } else {
                "external=\"1\""
            };
            let publication = if indexed {
                "pub use standard::println;"
            } else {
                "pub use external::*;"
            };
            let manifest = format!(
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\n{dependency}\n"
            );
            // With the implicit std prelude, the indexed glob conflicts with
            // println and rustc reports E0659 (#15550, #15799).
            let library = format!(
                "#![no_std] mod shared; pub mod left {{ {publication} }} pub mod right {{}}"
            );
            let binary = format!(
                "#![no_std] extern crate std; mod shared; pub mod left {{}} pub mod right {{ {publication} }} fn main() {{}}"
            );
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", library.as_str()),
                ("src/main.rs", binary.as_str()),
                ("src/shared.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*)=>{} }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/shared.rs");
            // #14956: `indexed=true` resolves through workspace crate `std/src/lib.rs`
            // (no sysroot provenance), so both placements agree on `SourceDefinition`
            // rather than `Standard`.
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                if indexed {
                    Identity::SourceDefinition {
                        source_oid: git2::Oid::zero(),
                        file: "std/src/lib.rs".into(),
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                    }
                } else {
                    Identity::Unknown(Unknown::ExternalGlobInventoryUnavailable)
                },
                if indexed {
                    DefinitionLookupStatus::Resolved
                } else {
                    DefinitionLookupStatus::Incomplete
                },
            );
        }
    }

    #[test]
    #[hardwon("#17973: an external glob in one Cargo placement must not open another")]
    fn external_glob_inventory_is_scoped_to_its_cargo_placement() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        for open_in_library in [false, true] {
            let root = |open: bool| {
                let import = if open { "pub use external::*;" } else { "" };
                format!(
                    "#![no_std] mod facade {{ {import} }} fn probe() {{ use crate::facade::*; println!(\"hello\"); }}"
                )
            };
            let library = root(open_in_library);
            let binary = root(!open_in_library);
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nexternal='1'\n",
                ),
                ("src/lib.rs", &library),
                ("src/main.rs", &binary),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            for (path, source, open) in [
                ("src/lib.rs", &library, open_in_library),
                ("src/main.rs", &binary, !open_in_library),
            ] {
                let file = exact_analyzed_file(&analyzer, path);
                let (identities, _) = macro_identity_and_dispatch(
                    &analyzer,
                    &file,
                    source,
                    source.rfind("println!").unwrap(),
                );
                let expected = Identity::Unknown(if open {
                    Unknown::ExternalGlobInventoryUnavailable
                } else {
                    Unknown::PreludeDisabled
                });
                for identity in identities {
                    assert_eq!(identity, expected, "{path}: {source}");
                }
            }
        }
    }

    #[test]
    #[hardwon("#17973: the compiling-unit prelude rule must not close other open macro evidence")]
    fn external_glob_prelude_exception_keeps_other_boundaries_open() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };

        let manifest = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\next='1'\nother='1'\n";
        for (label, source, needle) in [
            (
                "named boundary",
                "use ext::*; use other::format; fn run() { format!(\"x\"); }",
                "format!",
            ),
            (
                "cfg unknown",
                "use ext::*; #[cfg(mystery)] use other::format; fn run() { format!(\"x\"); }",
                "format!",
            ),
            (
                "missing route",
                "use ext::*; use crate::missing::*; fn run() { format!(\"x\"); }",
                "format!",
            ),
            (
                "no_std",
                "#![no_std] use ext::*; fn run() { println!(\"x\"); }",
                "println!",
            ),
            ("panic", "use ext::*; fn run() { panic!(\"x\"); }", "panic!"),
            ("non-prelude", "use ext::*; fn run() { foo!(); }", "foo!"),
        ] {
            let (temp, _) = project(&[("Cargo.toml", manifest), ("src/lib.rs", source)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            if matches!(label, "panic" | "non-prelude") {
                let identity = crate::test_support::standard_macro_identity_at(
                    &analyzer,
                    &file,
                    source,
                    source.find(needle).unwrap(),
                );
                assert!(
                    matches!(identity, Identity::Unknown(_)),
                    "{label}: {identity:?}"
                );
                continue;
            }
            let (identities, dispatch) =
                macro_identity_and_dispatch(&analyzer, &file, source, source.find(needle).unwrap());
            if label == "no_std" {
                assert!(
                    identities.iter().all(|identity| *identity
                        == Identity::Unknown(Unknown::ExternalGlobInventoryUnavailable)),
                    "{label}: {identities:?}"
                );
            }
            assert!(
                identities
                    .iter()
                    .all(|identity| matches!(identity, Identity::Unknown(_) | Identity::Shadowed)),
                "{label}: {identities:?}"
            );
            assert_eq!(
                dispatch.status,
                Some(DefinitionLookupStatus::Incomplete),
                "{label}: {dispatch:?}"
            );
            assert!(dispatch.targets.is_empty(), "{label}: {dispatch:?}");
            assert!(
                dispatch.exact_external_call.is_none(),
                "{label}: {dispatch:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#16039: a local glob beside the implicit std prelude certified a resolved macro for a rustc E0659 program"
    )]
    fn local_glob_and_implicit_prelude_are_ambiguous_in_each_placement() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let source =
            "pub fn run() { use crate::left::*; use crate::right::*; println!(\"hello\"); }";
        for (library, binary) in [(true, false), (false, true), (true, true)] {
            let mut files = vec![
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstandard={package=\"std\",path=\"std\"}\n",
                ),
                ("src/shared.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*)=>{} }",
                ),
            ];
            if library {
                files.push((
                    "src/lib.rs",
                    "mod shared; pub mod left { pub use standard::println; } pub mod right {}",
                ));
            }
            if binary {
                files.push(("src/main.rs", "mod shared; pub mod left {} pub mod right { pub use standard::println; } fn main() {}"));
            }
            let (temp, _) = project(&files);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/shared.rs");
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                Identity::Unknown(Unknown::Ambiguous),
                DefinitionLookupStatus::Ambiguous,
            );
        }
    }

    #[test]
    #[hardwon("#14266: macro publication readers used the wrong root or child binding scope")]
    fn invocation_macro_publications_respect_root_and_child_scope() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        let macros = "#[macro_export] macro_rules! println { ($($t:tt)*)=>{} }";
        for (edition, root, child) in [
            (
                "2015",
                "extern crate std as channel; mod child;",
                "pub fn run() { ::channel::println!(\"hello\"); }",
            ),
            (
                "2021",
                "mod child; pub use custom::println;",
                // Use Cargo-renamed indexed std independently of #15419.
                "use indexed::*; pub fn run() { println!(\"hello\"); }",
            ),
        ] {
            let manifest = format!(
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"{edition}\"\n[dependencies]\nstd={{path=\"std\"}}\nindexed={{package=\"std\",path=\"std\"}}\ncustom={{path=\"custom\"}}\n"
            );
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", root),
                ("src/child.rs", child),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", macros),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("custom/src/lib.rs", macros),
            ]);
            let (_workspace, disk) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&disk, "src/child.rs");
            let byte = if edition == "2015" {
                child.find("::channel").unwrap()
            } else {
                child.find("println!").unwrap()
            };
            // #14956: `std` is an indexed workspace crate (`std={path="std"}`) without
            // sysroot provenance, so both 2015 `extern crate std as channel` and 2021
            // `use std::*` resolve to `SourceDefinition` in `std/src/lib.rs` (not `Standard`).
            assert_macro_identity_and_dispatch(
                &disk,
                &file,
                child,
                byte,
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            );
            if edition == "2015" {
                std::fs::write(
                    temp.path().join("src/lib.rs"),
                    "extern crate custom as channel; mod child;",
                )
                .unwrap();
                let analyzer = disk.update_all();
                crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
                // The saved root binder now names the `custom` workspace crate,
                // so the invocation resolves that source publication.
                assert_macro_identity_and_dispatch(
                    &analyzer,
                    &file,
                    child,
                    byte,
                    Identity::SourceDefinition {
                        source_oid: git2::Oid::zero(),
                        file: "custom/src/lib.rs".into(),
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                    },
                    DefinitionLookupStatus::Resolved,
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#14266: selective extern macro_use falsely certified the standard matches intrinsic"
    )]
    fn selective_extern_macro_use_keeps_the_standard_identity_open() {
        use super::super::test_support::{certified_project, exact_analyzed_file};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
            StandardMacroOwner as Owner, standard_macro_identity,
        };

        const DEP_MANIFEST: &str =
            "[package]\nname=\"custom\"\nversion=\"0.1.0\"\nedition=\"2021\"\n";
        const DEP: &str = "#[macro_export] macro_rules! matches { ($($t:tt)*) => { false } } #[macro_export] macro_rules! other { () => {} }";
        let manifest = format!("{MANIFEST}[dependencies]\ncustom={{path=\"custom\"}}\n");
        const CALL: &str = "pub fn run() { let _ = matches!((), ()); }";
        let mut results = Vec::new();
        for (attribute, expected) in [
            (
                "#[macro_use(matches)]",
                Identity::Unknown(Unknown::Unresolved),
            ),
            (
                "#[macro_use(other)]",
                Identity::Unknown(Unknown::Unresolved),
            ),
            (
                "#[cfg_attr(all(), macro_use(matches))]",
                Identity::Unknown(Unknown::Unresolved),
            ),
            (
                "#[cfg_attr(all(), allow(unused_extern_crates))]",
                Identity::Standard {
                    owner: Owner::Core,
                    member: "matches".into(),
                },
            ),
        ] {
            let root_invocation = format!("{attribute} extern crate custom; {CALL}");
            let child_module = format!("{attribute} extern crate custom; mod child;");
            for (path, root, source) in [
                (
                    "src/lib.rs",
                    root_invocation.as_str(),
                    root_invocation.as_str(),
                ),
                ("src/child.rs", child_module.as_str(), CALL),
            ] {
                let mut files = vec![
                    ("Cargo.toml", manifest.as_str()),
                    ("src/lib.rs", root),
                    ("custom/Cargo.toml", DEP_MANIFEST),
                    ("custom/src/lib.rs", DEP),
                ];
                if path == "src/child.rs" {
                    files.push((path, source));
                }
                let (_fixture, analyzer) = certified_project(&files);
                let file = exact_analyzed_file(&analyzer, path);
                let scope = AnalyzerQueryScope::new(&analyzer);
                let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
                let mut parser = tree_sitter::Parser::new();
                parser
                    .set_language(&tree_sitter_rust::LANGUAGE.into())
                    .unwrap();
                let tree = parser.parse(source, None).unwrap();
                let start = source.find("matches!").unwrap();
                let invocation = tree
                    .root_node()
                    .named_descendant_for_byte_range(start, start + 1)
                    .and_then(|name| name.parent())
                    .expect("matches! invocation");
                assert_eq!(invocation.kind(), "macro_invocation");
                let identity = standard_macro_identity(
                    &analyzer,
                    walks.token(),
                    &|| true,
                    &file,
                    invocation,
                    source,
                    &tree,
                    None,
                    invocation,
                    &[],
                );
                if identity != expected {
                    results.push((path, attribute, identity, expected.clone()));
                }
            }
        }
        assert!(results.is_empty(), "{results:?}");
    }

    #[test]
    #[hardwon("#14266: a Rust 2015 absolute macro in a child falsely selected the std prelude")]
    fn rust_2015_absolute_macro_uses_the_selected_crate_root() {
        use super::super::test_support::{certified_project, exact_analyzed_file};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner as Owner,
        };

        const ROOT: &str = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} } mod child;";
        for (edition, invocation) in [
            ("2021", "::std::println!"),
            ("2015", "::println!"),
            ("2021", "::println!"),
        ] {
            let manifest =
                format!("[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"{edition}\"\n");
            let child = format!("pub fn run() {{ {invocation}(\"hello\"); }}");
            let (_fixture, analyzer) = certified_project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", ROOT),
                ("src/child.rs", child.as_str()),
            ]);
            let file = exact_analyzed_file(&analyzer, "src/child.rs");
            let (identities, dispatch) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                &child,
                child.find(invocation).unwrap(),
            );
            if (edition, invocation) == ("2021", "::println!") {
                assert!(
                    identities
                        .iter()
                        .all(|identity| !matches!(identity, Identity::Standard { .. })),
                    "{identities:?}"
                );
                continue;
            }
            assert_eq!(
                dispatch.status,
                Some(DefinitionLookupStatus::Resolved),
                "{edition}: {dispatch:?}"
            );
            if edition == "2015" {
                assert!(
                    identities.iter().all(|identity| matches!(identity,
                        Identity::SourceDefinition { file, .. } if file == std::path::Path::new("src/lib.rs")
                    )),
                    "{identities:?}"
                );
                assert!(dispatch.exact_external_call.is_none(), "{dispatch:?}");
                let [target] = dispatch.targets.as_slice() else {
                    panic!("one source target expected: {dispatch:?}");
                };
                assert_eq!(target.definition.source().rel_path(), "src/lib.rs");
                assert_eq!(target.proof, UsageProof::Proven);
            } else {
                assert_eq!(
                    identities,
                    [(); 3].map(|()| Identity::Standard {
                        owner: Owner::Std,
                        member: "println".into(),
                    })
                );
                assert!(dispatch.targets.is_empty(), "{dispatch:?}");
                assert_eq!(
                    &*dispatch.exact_external_call.unwrap().canonical_callee,
                    "std::io::stdio::_print"
                );
            }
        }
    }

    #[test]
    #[hardwon("#14266: an edit to the crate root's #[macro_use] left a stale inherited prelude")]
    fn inherited_macro_use_requires_current_crate_root() {
        use super::super::call_conversion::CALL_ARGUMENT_CONVERSION_PROVER;
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            CallArgumentConversionProver, CallConversionCache, ConversionSyntax,
        };
        const BARE: &str = "mod child;\n";
        const CUSTOM: &str = "#[macro_use] extern crate custom;\nmod child;\n";
        const CHILD: &str = "struct Foo; pub fn run(x: &Foo) { println!(\"{}\", x); }";
        let manifest = format!("{MANIFEST}[dependencies]\ncustom={{path=\"custom\"}}\n");
        let make_project = |root| {
            project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", root),
                ("src/child.rs", CHILD),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                (
                    "custom/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
                ),
            ])
        };
        let observe = |analyzer: &RustAnalyzer| {
            let file = exact_analyzed_file(analyzer, "src/child.rs");
            let (_, dispatch) = macro_identity_and_dispatch(
                analyzer,
                &file,
                CHILD,
                CHILD.find("println!").unwrap(),
            );
            let cache = CallConversionCache::default();
            let parsed = cache.source(analyzer, &file).unwrap();
            let byte = CHILD.rfind(", x)").unwrap() + 2;
            let tree = parsed.tree_for_range(byte, byte + 1).unwrap();
            let operand = tree
                .root_node()
                .named_descendant_for_byte_range(byte, byte + 1)
                .unwrap();
            let may_run = CALL_ARGUMENT_CONVERSION_PROVER.unknown_conversion_may_run_user_code(
                analyzer,
                &cache,
                Some(ConversionSyntax {
                    file: &file,
                    node: operand,
                    source: CHILD,
                }),
                None,
                None,
            );
            (
                dispatch.status,
                dispatch
                    .exact_external_call
                    .map(|call| call.canonical_callee),
                dispatch
                    .targets
                    .into_iter()
                    .map(|target| {
                        (
                            target.definition.source().rel_path().to_owned(),
                            target.proof,
                        )
                    })
                    .collect::<Vec<_>>(),
                may_run,
            )
        };
        let std = (
            Some(DefinitionLookupStatus::Resolved),
            Some("std::io::stdio::_print".into()),
            vec![],
            false,
        );
        let custom = (
            Some(DefinitionLookupStatus::Resolved),
            None,
            vec![("custom/src/lib.rs".into(), UsageProof::Proven)],
            true,
        );
        let refusal = (Some(DefinitionLookupStatus::Incomplete), None, vec![], true);
        let mut failures = Vec::new();
        for (edit, before, after, old, new) in [
            ("add", BARE, CUSTOM, &std, &custom),
            ("remove", CUSTOM, BARE, &custom, &std),
        ] {
            let (temp, _) = make_project(before);
            let (_workspace, disk) = certified_analyzer(temp.path());
            assert_eq!(&observe(&disk), old, "{edit} before edit");
            let unchanged = disk.update_all();
            crate::analyzer::rust::test_support::prepare_rust_for_test(&unchanged);
            assert_eq!(&observe(&unchanged), old, "{edit} unchanged project");

            let (cold_temp, _) = make_project(after);
            let (_cold_workspace, cold) = certified_analyzer(cold_temp.path());
            let cold_answer = observe(&cold);
            assert_eq!(&cold_answer, new, "{edit} cold");

            std::fs::write(temp.path().join("src/lib.rs"), after).unwrap();
            let warm = disk.update_all();
            crate::analyzer::rust::test_support::prepare_rust_for_test(&warm);
            let warm_answer = observe(&warm);
            if warm_answer != cold_answer && warm_answer != refusal {
                failures.push((edit, warm_answer, cold_answer));
            }
        }
        assert!(
            failures.is_empty(),
            "stale warm answers (edit, warm, cold): {failures:#?}"
        );
    }

    #[test]
    #[hardwon("#14266: operationless nested macro dispatch omitted the physical file prelude")]
    fn operationless_operand_dispatch_preserves_physical_prelude() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
            StandardMacroOwner as Owner,
        };
        for disabled in [false, true] {
            let source = format!(
                "{} pub fn run(value: &str) {{ std::println!(\"{{:?}}\", println!(value)); }}",
                if disabled {
                    "#![no_implicit_prelude]"
                } else {
                    ""
                }
            );
            let (temp, _) = project(&[
                ("Cargo.toml", MANIFEST),
                ("src/lib.rs", "mod child;"),
                ("src/child.rs", source.as_str()),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/child.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let physical = parser.parse(&source, None).unwrap();
            let backing = brokk_bifrost_analysis::analyzer::usages::rust_source::exact_rust_source(
                std::sync::Arc::from(source.as_str()),
                physical,
                None,
            )
            .unwrap();
            let byte = source.rfind("println!(").unwrap();
            let forest = backing.embedded.as_ref().unwrap();
            let (tree, invocation) = forest
                .trees()
                .iter()
                .find_map(|fragment| {
                    let mut node = fragment
                        .tree
                        .root_node()
                        .named_descendant_for_byte_range(byte, byte + 1)?;
                    loop {
                        if node.kind() == "macro_invocation" && node.start_byte() == byte {
                            return Some((&fragment.tree, node));
                        }
                        node = node.parent()?;
                    }
                })
                .expect("embedded macro invocation");
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: invocation.start_byte(),
                end_byte: invocation.end_byte(),
                start_line: invocation.start_position().row + 1,
                end_line: invocation.end_position().row + 1,
            };
            let mut memos=brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default();
            let answer = dispatch(
                CallDispatchLanguageRequest {
                    analyzer: &analyzer,
                    token: scope.token(),
                    file: &file,
                    source: &source,
                    source_witness: None,
                    tree,
                    macro_inventory: Some(backing.macro_inventory(tree)),
                    macro_source: Some(&backing),
                    macro_proof_request: None,
                    call_span: &range,
                    member_selection: None,
                    cancellation: None,
                    work: Default::default(),
                    special_dispatch_memos: &mut memos,
                },
                None,
            )
            .unwrap();
            assert_eq!(
                answer.status,
                Some(if disabled {
                    DefinitionLookupStatus::Incomplete
                } else {
                    DefinitionLookupStatus::Resolved
                }),
                "{answer:?}"
            );
            assert_eq!(
                answer.exact_external_call.is_some(),
                !disabled,
                "{answer:?}"
            );
            let cancellation = CancellationToken::new();
            let factory = super::super::native_points::RustDefinitionOperationFactory::new(
                &analyzer,
                &cancellation,
            )
            .unwrap();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .unwrap()
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
                outcome => panic!("{outcome:?}"),
            };
            let _frame = factory.operation_read_frame(operation.as_ref()).unwrap();
            let enclosing = forest.enclosing_tree_hosts(backing.prepared.tree(), tree, invocation);
            let inventories = std::iter::once(tree)
                .chain(enclosing.iter().copied())
                .map(|tree| (tree, backing.macro_inventory(tree).as_ref()))
                .collect::<Vec<_>>();
            let exported = backing.macro_inventory(tree).exported(tree);
            let syntax = brokk_bifrost_rust::macro_matcher::StandardMacroInvocation {
                tree,
                primary_tree: Some(backing.prepared.tree()),
                lexical_caches: analyzer.inner.adapter().lexical_caches(),
                token: Some(scope.token()),
                invocation,
                source: &source,
                exported: Some(&exported),
                lexical_context: invocation,
                enclosing_fragments: &enclosing,
                import_inventories: &inventories,
            };
            let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Native(identity) = operation
                .standard_macro_identity(
                    file.rel_path(),
                    &syntax,
                    &cancellation,
                    &mut |_| true,
                    &mut |root, oid| {
                        analyzer.standard_macro_root_prelude(
                            scope.token(),
                            &brokk_bifrost_core::analyzer::model::ProjectFile::new(
                                file.root(),
                                root,
                            ),
                            oid,
                        )
                    },
                    &mut || analyzer.missing_standard_macro_prelude_root(&file, &cancellation),
                )
                .unwrap()
            else {
                panic!("fixture standard_macro_identity must stay Native");
            };
            assert_eq!(
                identity,
                if disabled {
                    Identity::Unknown(Unknown::PreludeDisabled)
                } else {
                    Identity::Standard {
                        owner: Owner::Std,
                        member: "println".into(),
                    }
                }
            );
        }
    }

    #[test]
    #[hardwon("#14266: qualified macro lookup inherited the caller's macro-use prelude")]
    fn qualified_macro_bindings_exclude_the_invocation_prelude() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        const CONVERGING_ROUTES: &str = "pub mod a { pub use indexed::left as channel; } pub mod b { pub use indexed::right as channel; } use a::*; use b::*; pub fn run() { channel::println!(\"hello\"); }";
        const SAME_MODULE_ROUTES: &str = "pub mod a { pub use indexed::left as channel; } pub mod b { pub use indexed::left as channel; } use a::*; use b::*; pub fn run() { channel::println!(\"hello\"); }";
        for (source, expected, status) in [
            (
                "#[macro_use] extern crate std; pub mod local { pub use custom::println; } pub fn run() { crate::local::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "custom/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                "#[macro_use] extern crate std; pub mod local {} pub fn run() { crate::local::println!(\"hello\"); }",
                Identity::NotStandard,
                DefinitionLookupStatus::Incomplete,
            ),
            (
                // #14956: `#[macro_use] extern crate std` binds indexed workspace crate
                // `std/src/lib.rs` (no sysroot provenance) -> exact `SourceDefinition`.
                "#[macro_use] extern crate std; pub fn run() { println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                // P-C: two different channel modules remain ambiguous even
                // when both export the very same macro endpoint (Rust E0659).
                CONVERGING_ROUTES,
                Identity::Unknown(Unknown::Ambiguous),
                DefinitionLookupStatus::Ambiguous,
            ),
            (
                // #14956: both globs converge to the same workspace `std/src/lib.rs`
                // module and declaration -> exact `SourceDefinition`, never `Standard`.
                SAME_MODULE_ROUTES,
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
        ] {
            let macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} } pub mod left { pub use crate::println; } pub mod right { pub use crate::println; }";
            // Both routes need closed inputs independently of #14436.
            let std_dependency = if source == CONVERGING_ROUTES || source == SAME_MODULE_ROUTES {
                "indexed={package=\"std\",path=\"std\"}"
            } else {
                "std={path=\"std\"}"
            };
            let manifest = format!(
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\n{std_dependency}\ncustom={{path=\"custom\"}}\n"
            );
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", macros),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("custom/src/lib.rs", macros),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            let answer = assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                expected.clone(),
                status,
            );
            match expected {
                Identity::Shadowed => {
                    assert!(answer.targets.is_empty());
                    assert!(answer.exact_external_call.is_none());
                }
                Identity::Standard { .. } => {
                    assert!(answer.targets.is_empty());
                    assert!(answer.exact_external_call.is_some());
                }
                _ => (),
            }
        }
    }
    #[test]
    #[hardwon("#14266: competing qualifier modules converged to one macro endpoint")]
    fn qualified_macro_prefixes_preserve_module_ambiguity() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let mut failures = Vec::new();
        for indexed_std in [false, true] {
            for right_exports in [false, true] {
                let (declaration, export) = if indexed_std {
                    ("println", "pub use crate::println;")
                } else {
                    ("shared", "pub use crate::shared as println;")
                };
                let right = if right_exports { export } else { "" };
                let definitions = format!(
                    "#[macro_export] macro_rules! {declaration} {{ ($($t:tt)*) => {{}} }} pub mod left {{ {export} }} pub mod right {{ {right} }}"
                );
                let (manifest, source) = if indexed_std {
                    (
                        format!("{MANIFEST}[dependencies]\nindexed={{package=\"std\",path=\"std\"}}\n"),
                        "mod a { pub use indexed::left as channel; } mod b { pub use indexed::right as channel; } use a::*; use b::*; pub fn run() { channel::println!(\"hello\"); }".to_owned(),
                    )
                } else {
                    (
                        MANIFEST.to_owned(),
                        format!(
                            "#[macro_export] macro_rules! shared {{ ($($t:tt)*) => {{}} }} mod a {{ pub mod channel {{ {export} }} }} mod b {{ pub mod channel {{ {right} }} }} use a::*; use b::*; pub fn run() {{ channel::println!(\"hello\"); }}"
                        ),
                    )
                };
                let (temp, _) = project(&[
                    ("Cargo.toml", manifest.as_str()),
                    ("src/lib.rs", source.as_str()),
                    (
                        "std/Cargo.toml",
                        "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                    ),
                    ("std/src/lib.rs", definitions.as_str()),
                ]);
                let (_workspace, analyzer) = certified_analyzer(temp.path());
                let file = exact_analyzed_file(&analyzer, "src/lib.rs");
                let (identities, answer) = macro_identity_and_dispatch(
                    &analyzer,
                    &file,
                    &source,
                    source.find("channel::println!").unwrap(),
                );
                if !identities
                    .iter()
                    .all(|identity| *identity == Identity::Unknown(Unknown::Ambiguous))
                    || answer.status != Some(DefinitionLookupStatus::Ambiguous)
                    || !answer.targets.is_empty()
                    || answer.exact_external_call.is_some()
                {
                    failures.push(format!(
                        "indexed_std={indexed_std}, right_exports={right_exports}: {identities:?}; {answer:?}"
                    ));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "a macro endpoint cannot erase qualifier ambiguity: {failures:#?}"
        );
    }

    #[test]
    #[hardwon("#14266: selected macro imports lost ambiguity, Cargo alias or source authority")]
    fn selected_macro_imports_and_placements_preserve_authority() {
        use super::super::test_support::{certified_analyzer, certified_project, project};
        use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        for (label, source, manifest) in [
            (
                "std-nonstd-alias-absolute-nostd",
                "#![no_std] pub fn run() { ::std::println!(\"hello\"); }",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={package=\"custom\",path=\"custom\"}\n",
            ),
            (
                "std-nonstd-alias-relative-value",
                "pub fn helper() {} pub fn run() { use crate::helper as std; std::println!(\"hello\"); }",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={package=\"custom\",path=\"custom\"}\n",
            ),
            (
                "nested-bare-imports",
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*)=>{} } pub fn run() { use crate::custom_println as println; { use std::println; println!(\"hello\"); } }",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
            ),
            (
                "same-block-competing-bare-imports",
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*)=>{} } pub fn run() { use crate::custom_println as println; use std::println; println!(\"hello\"); }",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
            ),
        ] {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", macros),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                ("custom/src/lib.rs", macros),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            let (identity, status) = match label {
                "std-nonstd-alias-absolute-nostd" | "std-nonstd-alias-relative-value" => (
                    Identity::SourceDefinition {
                        source_oid: git2::Oid::zero(),
                        file: "custom/src/lib.rs".into(),
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                    },
                    DefinitionLookupStatus::Resolved,
                ),
                "nested-bare-imports" => (
                    Identity::SourceDefinition {
                        source_oid: git2::Oid::zero(),
                        file: "std/src/lib.rs".into(),
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                    },
                    DefinitionLookupStatus::Resolved,
                ),
                "same-block-competing-bare-imports" => (
                    Identity::Unknown(Unknown::Ambiguous),
                    DefinitionLookupStatus::Ambiguous,
                ),
                _ => unreachable!(),
            };
            let answer = assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                identity,
                status,
            );
            if label == "nested-bare-imports" {
                assert_eq!(answer.targets.len(), 1);
                assert!(answer.exact_external_call.is_none());
            } else {
                if label == "same-block-competing-bare-imports" {
                    assert!(answer.targets.is_empty());
                }
                assert!(answer.exact_external_call.is_none());
            }
        }
        let source = "pub fn run() { println!(\"hello\"); }";
        let (_fixture, analyzer) = certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
            ),
            (
                "src/lib.rs",
                "macro_rules! println { ($($t:tt)*)=>{} } mod shared;",
            ),
            ("src/main.rs", "mod shared; fn main() {}"),
            ("src/shared.rs", source),
        ]);
        let file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|f| f.rel_path() == std::path::Path::new("src/shared.rs"))
            .unwrap();
        assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.rfind("println!").unwrap(),
            Identity::Unknown(Unknown::Unresolved),
            DefinitionLookupStatus::Incomplete,
        );

        let source = "use std::println; pub fn run() { println!(\"hello\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
            ),
            ("src/lib.rs", source),
            (
                "std/Cargo.toml",
                "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
            ),
            ("std/src/lib.rs", macros),
        ]);
        let (_workspace, disk) = certified_analyzer(temp.path());
        let file = disk
            .get_analyzed_files()
            .into_iter()
            .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
            .unwrap();
        // #14956: `std` is an indexed workspace crate (`std={path="std"}`) without
        // sysroot provenance, so the disk import resolves to `SourceDefinition` in
        // `std/src/lib.rs` (never `Standard`).
        let disk_answer = assert_macro_identity_and_dispatch(
            &disk,
            &file,
            source,
            source.rfind("println!").unwrap(),
            Identity::SourceDefinition {
                source_oid: git2::Oid::zero(),
                file: "std/src/lib.rs".into(),
                declaration: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(
                    0,
                ),
            },
            DefinitionLookupStatus::Resolved,
        );
        assert_eq!(disk_answer.targets.len(), 1);
        assert_eq!(
            disk_answer.targets[0].definition.source().rel_path(),
            std::path::Path::new("std/src/lib.rs")
        );
        assert!(disk_answer.exact_external_call.is_none());
    }

    #[test]
    #[hardwon("#14266: competing standard endpoints lost their typed ambiguous dispatch")]
    fn competing_standard_versions_preserve_ambiguous_dispatch() {
        use super::super::test_support::{certified_analyzer, project};
        for source in [
            "pub mod facade { pub use first::println; pub use second::println; } pub fn run() { crate::facade::println!(\"hello\"); }",
            "pub use first::nested as channel; pub use second::nested as channel; pub fn run() { channel::println!(\"hello\"); }",
            "pub use first::nested as channel; pub use first::nested as channel; pub fn run() { channel::println!(\"hello\"); }",
            "pub mod a { pub use first::nested as channel; } pub mod b { pub use second::nested as channel; } use a::*; use b::*; pub fn run() { channel::println!(\"hello\"); }",
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nfirst={package=\"std\",path=\"std1\"}\nsecond={package=\"std\",path=\"std2\"}\n[workspace]\nexclude=[\"std1\",\"std2\"]\n",
                ),
                ("src/lib.rs", source),
                (
                    "std1/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"1.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std1/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*) => {} } pub mod nested { pub use crate::println; }",
                ),
                (
                    "std2/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"2.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std2/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*) => {} } pub mod nested { pub use crate::println; }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(
                    brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Ambiguous,
                ),
                DefinitionLookupStatus::Ambiguous,
            );
        }
    }

    #[test]
    #[hardwon(
        "#14266: one Cargo placement's nonstandard endpoint bypassed shared identity aggregation"
    )]
    fn qualified_macro_placement_disagreement_stays_incomplete() {
        use super::super::test_support::{certified_analyzer, project};
        let manifest = "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\ncustom={path=\"custom\"}\n";
        let std_manifest = "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let custom_manifest = "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        let source = "pub fn run() { crate::facade::println!(\"hello\"); }";
        let (temp, _) = project(&[
            ("Cargo.toml", manifest),
            (
                "src/lib.rs",
                "mod shared; pub mod facade { pub use std::println; }",
            ),
            (
                "src/main.rs",
                "mod shared; pub mod facade { pub use custom::println; } fn main() {}",
            ),
            ("src/shared.rs", source),
            ("std/Cargo.toml", std_manifest),
            ("std/src/lib.rs", macros),
            ("custom/Cargo.toml", custom_manifest),
            ("custom/src/lib.rs", macros),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path() == std::path::Path::new("src/shared.rs"))
            .unwrap();
        assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.find("println!").unwrap(),
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(
                brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Unresolved,
            ),
            DefinitionLookupStatus::Incomplete,
        );
    }

    #[test]
    #[hardwon(
        "#14266: unknown macro identity authorized a stronger resolved source dispatch across Cargo targets"
    )]
    fn multi_target_macro_identity_limits_source_dispatch() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{MacroDefinitionInventory, StandardMacroIdentity};
        let source = "pub fn run() { use crate::facade::*; println!(\"hello\"); }";
        for (library, binary) in [
            (
                "mod shared; pub mod facade { pub use std::println; }",
                "#![no_implicit_prelude] mod shared; pub mod facade {} fn main() {}",
            ),
            (
                "#![no_implicit_prelude] mod shared; pub mod facade {}",
                "mod shared; pub mod facade { pub use std::println; } fn main() {}",
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
                ),
                ("src/lib.rs", library),
                ("src/main.rs", binary),
                ("src/shared.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/shared.rs");
            let byte = source.find("println!").unwrap();
            assert!(matches!(
                crate::test_support::standard_macro_identity_at(&analyzer, &file, source, byte),
                StandardMacroIdentity::Unknown(_)
            ));
            let scope = AnalyzerQueryScope::new(&analyzer);
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut invocation = tree
                .root_node()
                .named_descendant_for_byte_range(byte, byte + 1)
                .unwrap();
            while invocation.kind() != "macro_invocation" {
                invocation = invocation.parent().unwrap();
            }
            let inventory = MacroDefinitionInventory::build(&tree, source, &|| true).unwrap();
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: invocation.start_byte(),
                end_byte: invocation.end_byte(),
                start_line: invocation.start_position().row + 1,
                end_line: invocation.end_position().row + 1,
            };
            let mut memos =
            brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default(
            );
            let answer = dispatch(
                CallDispatchLanguageRequest {
                    analyzer: &analyzer,
                    token: scope.token(),
                    file: &file,
                    source,
                    tree: &tree,
                    macro_inventory: Some(&inventory),
                    macro_source: None,
                    source_witness: None,
                    macro_proof_request: None,
                    call_span: &range,
                    member_selection: None,
                    cancellation: None,
                    work: Default::default(),
                    special_dispatch_memos: &mut memos,
                },
                None,
            )
            .unwrap();
            assert_eq!(answer.status, Some(DefinitionLookupStatus::Incomplete));
            assert!(
                answer.targets.is_empty(),
                "unknown identity cannot prove a source target: {answer:?}"
            );
            assert!(answer.exact_external_call.is_none());
        }
    }

    #[test]
    #[hardwon(
        "#15442: qualified logging macro dispatch rebuilt binding seeds and expanded unrelated crates"
    )]
    fn qualified_logging_macro_dispatch_reads_no_unrelated_macro_crate() {
        use super::super::test_support::{analyzed_file, certified_project};
        use brokk_bifrost_analysis::analyzer::ReadKey;
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;

        const SOURCE: &str = r#"pub fn query() { log::info!("one"); log::info!("two"); log::warn!("three"); }
"#;
        let (_fixture, analyzer) = certified_project(&[
            (
                "Cargo.toml",
                "[workspace]\nresolver=\"2\"\nmembers=[\"app\", \"outside\"]\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname=\"candidate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n",
            ),
            ("app/src/lib.rs", SOURCE),
            (
                "outside/Cargo.toml",
                "[package]\nname=\"outside\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            (
                "outside/src/lib.rs",
                "#[macro_export] macro_rules! info { ($($t:tt)*) => {}; }",
            ),
        ]);
        let file = analyzed_file(&analyzer, "app/src/lib.rs");
        let dispatch_literal = |literal: &str| {
            let start = SOURCE.find(literal).unwrap();
            capture_query_reads(&analyzer, || {
                qualified_logging_dispatch_answer(&analyzer, &file, SOURCE, start)
            })
        };
        let (first, first_reads) = dispatch_literal(r#"log::info!("one")"#);
        assert_eq!(
            first.status,
            Some(DefinitionLookupStatus::Resolved),
            "{first:?}"
        );
        assert_eq!(first.boundaries.len(), 1);
        assert_eq!(first.work.examined_candidates, 0);
        assert!(
            !first_reads.keys().is_empty(),
            "the qualified root proof must record its inputs"
        );
        assert!(
            !first_reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::File { rel_path, .. } if rel_path.as_ref() == "outside/src/lib.rs"
            )),
            "an unrelated workspace macro must not be read: {:?}",
            first_reads.keys()
        );
        let (second, second_reads) = dispatch_literal(r#"log::info!("two")"#);
        assert_eq!(second.status, first.status);
        assert_eq!(second.boundaries.len(), first.boundaries.len());
        assert!(
            !second_reads.keys().is_empty(),
            "a repeated site must record the same proof inputs"
        );
    }

    #[test]
    #[hardwon("#15442: a local log module paid a workspace binding-seed walk before refusing")]
    fn local_log_module_refuses_without_a_workspace_macro_walk() {
        use super::super::test_support::{analyzed_file, certified_project};
        use brokk_bifrost_analysis::analyzer::ReadKey;
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::semantic::SemanticWork;

        const SOURCE: &str = "pub mod log { #[macro_export] macro_rules! info { ($($t:tt)*) => {}; } pub use crate::info; }\npub fn run() { log::info!(\"message\"); }";
        let (_fixture, analyzer) = certified_project(&[
            (
                "Cargo.toml",
                "[workspace]\nresolver=\"2\"\nmembers=[\"app\", \"outside\"]\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname=\"candidate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n",
            ),
            ("app/src/lib.rs", SOURCE),
            (
                "outside/Cargo.toml",
                "[package]\nname=\"outside\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            (
                "outside/src/lib.rs",
                "#[macro_export] macro_rules! info { ($($t:tt)*) => {}; }",
            ),
        ]);
        let file = analyzed_file(&analyzer, "app/src/lib.rs");
        let start = SOURCE.find("log::info!").unwrap();
        let (answer, reads) = capture_query_reads(&analyzer, || {
            qualified_logging_dispatch_answer(&analyzer, &file, SOURCE, start)
        });
        assert_eq!(answer.status, Some(DefinitionLookupStatus::Incomplete));
        assert!(answer.targets.is_empty());
        assert_eq!(answer.work.examined_candidates, 0);
        assert_eq!(answer.receipt_retain_work, SemanticWork::default());
        assert!(
            !reads.keys().is_empty(),
            "the refusal must still record the site inputs it read"
        );
        assert!(
            !reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::File { rel_path, .. } if rel_path.as_ref() == "outside/src/lib.rs"
            )),
            "a local shadow must not walk unrelated workspace macro declarations: {:?}",
            reads.keys()
        );
    }

    #[test]
    #[hardwon("#15442: a missing glob must refuse exact macro dispatch")]
    fn macro_dispatch_cannot_use_the_prelude_after_an_unresolved_glob() {
        use super::super::test_support::{analyzed_file, certified_project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;

        const SOURCE: &str = r#"use missing::*;
pub fn run() { format!("message"); }"#;
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(SOURCE, None).unwrap();
        let start = SOURCE.find("format!").unwrap();
        let range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: start,
            end_byte: start + r#"format!("message")"#.len(),
            start_line: 2,
            end_line: 2,
        };
        let scope = AnalyzerQueryScope::new(&analyzer);
        let answer = dispatch(
            CallDispatchLanguageRequest {
                analyzer: &analyzer,
                token: scope.token(),
                file: &file,
                source: SOURCE,
                source_witness: None,
                tree: &tree,
                macro_inventory: None,
                macro_source: None,
                macro_proof_request: None,
                call_span: &range,
                member_selection: None,
                cancellation: None,
                work: Default::default(),
                special_dispatch_memos: &mut SpecialDispatchMemos::default(),
            },
            None,
        )
        .unwrap();
        assert_eq!(answer.status, Some(DefinitionLookupStatus::Incomplete));
        assert_eq!(
            answer.boundaries.as_slice(),
            &[CallDispatchBoundaryKind::Unresolved(
                DefinitionLookupStatus::Incomplete
            )]
        );
        assert!(answer.targets.is_empty());
        assert!(answer.exact_external_call.is_none());
    }

    #[test]
    #[hardwon("#11541: cancelled identity walks were reported as unresolved")]
    fn standard_macro_identity_preserves_cancellation() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity, StandardMacroIdentityUnknown, standard_macro_identity,
        };
        let source = "pub fn run() { println!(\"hello\"); }";
        let (temp, _) = project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", source)]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let cancelled = std::cell::Cell::new(false);
        let keep_going = || !cancelled.get();
        let walks = RustUsageWalks::new_while(&analyzer, scope.token(), &keep_going).unwrap();
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let invocation = loop {
            let node = pending.pop().unwrap();
            if node.kind() == "macro_invocation" {
                break node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        };
        cancelled.set(true);
        assert_eq!(
            standard_macro_identity(
                &analyzer,
                walks.token(),
                &keep_going,
                &file,
                invocation,
                source,
                &tree,
                None,
                invocation,
                &[]
            ),
            StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Route(
                RustCargoRouteError::Cancelled
            ))
        );
        assert!(
            rust_macro_route_error(RustCargoRouteError::Cancelled, CallRelationWork::default())
                .cancelled
        );
    }

    #[test]
    #[hardwon(
        "#11251+#14266: indexed aliases lost dispatch and review found textual imports must take precedence"
    )]
    fn indexed_standard_macro_alias_dispatch() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::graph_support::RustSource;
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, MacroDefinitionInventory, StandardMacroIdentity,
            StandardMacroIdentityUnknown as Unknown, standard_macro_identity,
        };
        const SAME_DEFINITION: &str = "#[macro_use] mod macros; use crate::macros::println; pub fn run() { println!(\"hello\"); }";
        // #14956: `std` in this fixture is an indexed workspace member crate without
        // sysroot provenance, so every alias/import/glob reaching `std::println` must
        // resolve to `SourceDefinition` in `std/src/lib.rs` (never `Standard` / `_print`).
        let workspace_std_println = || StandardMacroIdentity::SourceDefinition {
            source_oid: git2::Oid::zero(),
            file: "std/src/lib.rs".into(),
            declaration: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
        };
        for (source, expected) in [
            (
                "use std as s; pub fn run() { s::println!(\"hello\"); }",
                workspace_std_println(),
            ),
            (
                "use std::println; pub fn run() { println!(\"hello\"); }",
                workspace_std_println(),
            ),
            (
                // Use Cargo-renamed indexed std independently of #15419. #14956: the
                // indexed workspace `std` has no sysroot provenance, so these closed
                // re-exports and globs resolve to its exact `std/src/lib.rs` source
                // declaration instead of `Standard`.
                "mod facade { pub use indexed::println; } pub fn run() { facade::println!(\"hello\"); }",
                workspace_std_println(),
            ),
            (
                "mod facade { pub use indexed::println; } use crate::facade::println; pub fn run() { println!(\"hello\"); }",
                workspace_std_println(),
            ),
            (
                "use indexed::*; pub fn run() { println!(\"hello\"); }",
                workspace_std_println(),
            ),
            (
                "#![no_std] pub fn run() { use std::*; println!(\"hello\"); }",
                workspace_std_println(),
            ),
            (
                "#[cfg(all())] use std as s; pub fn run() { s::println!(\"hello\"); }",
                workspace_std_println(),
            ),
            (
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*) => {} } mod custom { pub use crate::custom_println as println; } pub fn run() { use crate::custom as std; std::println!(\"hello\"); }",
                StandardMacroIdentity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "#[cfg(any())] use std::println as eprintln; pub fn run() { eprintln!(\"hello\"); }",
                StandardMacroIdentity::Shadowed,
            ),
            (
                "#[macro_use] mod macros; use std::println; pub fn run() { println!(\"hello\"); }",
                StandardMacroIdentity::Unknown(Unknown::Ambiguous),
            ),
            (
                // Use Cargo-renamed indexed std independently of #15419.
                "#[macro_use] mod macros; use indexed::*; pub fn run() { println!(\"hello\"); }",
                StandardMacroIdentity::Unknown(Unknown::Ambiguous),
            ),
            (
                SAME_DEFINITION,
                StandardMacroIdentity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/macros.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "macro_rules! println { ($($t:tt)*) => {} } use std::println; pub fn run() { println!(\"hello\"); }",
                StandardMacroIdentity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    r#"[package]
name="app"
version="0.1.0"
edition="2021"
[dependencies]
std={path="std"}
indexed={package="std",path="std"}
[workspace]
members=["std"]
"#,
                ),
                ("src/lib.rs", source),
                (
                    "src/macros.rs",
                    if source == SAME_DEFINITION {
                        "macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println;"
                    } else {
                        "macro_rules! println { ($($t:tt)*) => {} }"
                    },
                ),
                (
                    "std/Cargo.toml",
                    r#"[package]
name="std"
version="0.1.0"
edition="2021"
"#,
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*) => {} } #[macro_export] macro_rules! eprintln { ($($t:tt)*) => {} }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            assert!(
                !walks
                    .macro_declarations_named("println")
                    .unwrap()
                    .is_empty()
            );
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            let invocation = loop {
                let node = pending.pop().unwrap();
                if node.kind() == "macro_invocation" {
                    break node;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            };
            let full = ExportedMacroDefinitions::from_root(tree.root_node(), source);
            let inventory = MacroDefinitionInventory::build(&tree, source, &|| true).unwrap();
            let cached = inventory.exported(&tree);
            let expected = fixture_macro_identity(file.root(), expected);
            let projection_scans = analyzer.lexical_caches().import_projection_scans();
            for (view, exported) in [
                ("prepared", Some(&cached)),
                ("uncached", None),
                ("full", Some(&full)),
            ] {
                assert_eq!(
                    standard_macro_identity(
                        &analyzer,
                        walks.token(),
                        &|| true,
                        &file,
                        invocation,
                        source,
                        &tree,
                        exported,
                        invocation,
                        &[]
                    ),
                    expected,
                    "{source}: {view}"
                );
                if view == "prepared" {
                    assert_eq!(
                        analyzer.lexical_caches().import_projection_scans(),
                        projection_scans,
                        "prepared syntax must borrow imports without a lexical cache lookup"
                    );
                }
            }
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: invocation.start_byte(),
                end_byte: invocation.end_byte(),
                start_line: invocation.start_position().row + 1,
                end_line: invocation.end_position().row + 1,
            };
            let mut special_dispatch_memos = brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default();
            let answer = dispatch(
                CallDispatchLanguageRequest {
                    analyzer: &analyzer,
                    token: scope.token(),
                    file: &file,
                    source,
                    tree: &tree,
                    macro_inventory: Some(&inventory),
                    macro_source: None,
                    source_witness: None,
                    macro_proof_request: None,
                    call_span: &range,
                    member_selection: None,
                    cancellation: None,
                    work: Default::default(),
                    special_dispatch_memos: &mut special_dispatch_memos,
                },
                None,
            )
            .unwrap();
            match &expected {
                StandardMacroIdentity::Shadowed => {
                    assert!(answer.exact_external_call.is_none(), "{answer:?}");
                    continue;
                }
                StandardMacroIdentity::Unknown(Unknown::Ambiguous) => {
                    assert_eq!(
                        answer.status,
                        Some(DefinitionLookupStatus::Ambiguous),
                        "{answer:?}"
                    );
                    assert!(answer.targets.is_empty(), "{answer:?}");
                    assert!(answer.exact_external_call.is_none(), "{answer:?}");
                    continue;
                }
                StandardMacroIdentity::SourceDefinition { file, .. } => {
                    assert_eq!(
                        answer.status,
                        Some(DefinitionLookupStatus::Resolved),
                        "{answer:?}"
                    );
                    let [target] = answer.targets.as_slice() else {
                        panic!("{answer:?}");
                    };
                    assert!(target.definition.is_macro(), "{answer:?}");
                    assert_eq!(target.definition.source().rel_path(), file.as_path());
                    assert_eq!(target.proof, UsageProof::Proven);
                    assert!(answer.exact_external_call.is_none(), "{answer:?}");
                    continue;
                }
                StandardMacroIdentity::Standard { .. } => (),
                StandardMacroIdentity::NotStandard
                | StandardMacroIdentity::LocallyBound
                | StandardMacroIdentity::Unknown(_) => {
                    panic!("unexpected fixture identity: {expected:?}")
                }
            }
            let expected = rust_standard_macro_dispatch("std", "println", Default::default());
            assert_eq!(answer.status, expected.status);
            assert_eq!(
                format!("{:?}", answer.boundaries),
                format!("{:?}", expected.boundaries)
            );
            assert_eq!(
                format!("{:?}", answer.exact_external_call),
                format!("{:?}", expected.exact_external_call)
            );
            assert!(answer.targets.is_empty());
        }
    }

    #[test]
    #[hardwon("#14266: an early textual macro proof omitted Cargo and walked-file inputs")]
    fn textual_macro_reads_invalidate_after_cfg_and_child_edits() {
        use super::super::native_points::RustDefinitionOperationFactory;
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::ReadKey;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_read_set,
        };
        use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::{
            MacroDefinitionInventory, StandardMacroIdentity, StandardMacroInvocation,
        };

        const ENABLED: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[features]\ndefault=[\"custom\"]\ncustom=[]\n";
        // The selected workspace inventory enables every declared member
        // feature. Removing only its default activation would leave custom
        // enabled; remove its declaration to change the actual cfg profile.
        const DISABLED: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[features]\ndefault=[]\n";
        const MACRO: &str = "macro_rules! format { ($($arg:tt)*) => {} }";
        let prove = |analyzer: &RustAnalyzer, source: &str| {
            let file = exact_analyzed_file(analyzer, "src/lib.rs");
            let byte = source.rfind("format!(").unwrap();
            // Prepare the selected environment before the proof capture, as a
            // caller borrowing an existing dispatch operation does. Otherwise
            // preparation's own inputs can hide an unrecorded question.
            let expected =
                crate::test_support::standard_macro_identity_at(analyzer, &file, source, byte);
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut invocation = tree
                .root_node()
                .named_descendant_for_byte_range(byte, byte + 1)
                .unwrap();
            while invocation.kind() != "macro_invocation" {
                invocation = invocation.parent().unwrap();
            }
            let inventory = MacroDefinitionInventory::build(&tree, source, &|| true).unwrap();
            let exported = inventory.exported(&tree);
            let cancellation = CancellationToken::new();
            let scope = AnalyzerQueryScope::with_cancellation(analyzer, &cancellation);
            let factory = RustDefinitionOperationFactory::new(analyzer, &cancellation).unwrap();
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .unwrap()
            else {
                panic!("selected fixture operation")
            };
            let _frame = factory.operation_read_frame(operation.as_ref()).unwrap();
            let syntax = StandardMacroInvocation {
                tree: &tree,
                primary_tree: Some(&tree),
                lexical_caches: analyzer.inner.adapter().lexical_caches(),
                token: Some(scope.token()),
                invocation,
                source,
                exported: Some(&exported),
                lexical_context: invocation,
                enclosing_fragments: &[],
                import_inventories: &[(&tree, &inventory)],
            };
            let (outcome, reads) = capture_query_reads(analyzer, || {
                operation
                    .standard_macro_identity(
                        file.rel_path(),
                        &syntax,
                        &cancellation,
                        &mut |_| true,
                        &mut |root, oid| {
                            analyzer.standard_macro_root_prelude(
                                scope.token(),
                                &brokk_bifrost_core::analyzer::model::ProjectFile::new(
                                    file.root(),
                                    root,
                                ),
                                oid,
                            )
                        },
                        &mut || analyzer.missing_standard_macro_prelude_root(&file, &cancellation),
                    )
                    .unwrap()
            });
            let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Native(identity) = outcome else {
                panic!("fixture standard_macro_identity must stay Native");
            };
            assert_eq!(identity, expected, "borrowed and standalone identity");
            (identity, reads)
        };
        let verify =
            |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
             old: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
             keys: &[ReadKey]| {
                // These captured reads are source/derivation dependencies, not
                // policy or model inputs; no synthetic environment key can make
                // the invalidation pass independently of the native proof.
                let unused = StableDigest::from_array([0; 32]);
                verify_read_set(
                    workspace,
                    &ChangedFacts::between(old, workspace),
                    &HeadInputs {
                        models: unused,
                        policy_semantic_hash: unused,
                        policy_source: unused,
                        configuration: unused,
                        epoch: unused,
                    },
                    keys,
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                    &mut LookupMemo::default(),
                )
            };
        for (edited_path, source, child, changed, after_manifest, after_child, before_path) in [
            (
                "Cargo.toml",
                "#[cfg(feature = \"custom\")] macro_rules! format { ($($arg:tt)*) => {} } pub fn run() { format!(\"hello\"); }",
                "pub fn marker() {}",
                DISABLED,
                DISABLED,
                "pub fn marker() {}",
                "src/lib.rs",
            ),
            (
                "src/child.rs",
                "macro_rules! format { ($($arg:tt)*) => {} } #[macro_use] mod child; pub fn run() { format!(\"hello\"); }",
                MACRO,
                "pub fn marker() {}",
                ENABLED,
                "pub fn marker() {}",
                "src/child.rs",
            ),
        ] {
            let (temp, _) = project(&[
                ("Cargo.toml", ENABLED),
                ("src/lib.rs", source),
                ("src/child.rs", child),
            ]);
            let (workspace, analyzer) = certified_analyzer(temp.path());
            let (before, reads) = prove(&analyzer, source);
            assert!(
                matches!(&before, StandardMacroIdentity::SourceDefinition { file, .. }
                if file == std::path::Path::new(before_path)),
                "{edited_path}: {before:?}"
            );
            assert_eq!(reads.unattributed_reads(), 0, "{:?}", reads.keys());
            assert!(!reads.reuse_refused(), "{:?}", reads.first_refusal());
            let keys = reads.keys();
            let invoking_file = keys
                .iter()
                .filter(|key| {
                    matches!(key,
                        ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/lib.rs"
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            assert!(!invoking_file.is_empty(), "{keys:?}");
            assert!(
                verify(&workspace, &workspace, &keys).is_unchanged(),
                "{keys:?}"
            );

            std::fs::write(temp.path().join(edited_path), changed).unwrap();
            let updated = workspace.update_all();
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
            let warm = resolve_analyzer::<RustAnalyzer>(updated.analyzer()).unwrap();
            assert!(
                verify(&updated, &workspace, &invoking_file).is_unchanged(),
                "the invoking source did not change: {edited_path}"
            );
            let invalidation = verify(&updated, &workspace, &keys);
            assert!(
                !invalidation.is_unchanged(),
                "a warmed textual proof must reject the edited native input: {edited_path}: {keys:?}"
            );
            assert!(
                matches!(
                    invalidation.changed().map(|changed| &changed.key),
                    Some(ReadKey::Lookup {
                        kind: LookupKind::Derivation(_),
                        ..
                    })
                ),
                "{invalidation:?}"
            );

            let after = prove(warm, source).0;
            let (cold_temp, _) = project(&[
                ("Cargo.toml", after_manifest),
                ("src/lib.rs", source),
                ("src/child.rs", after_child),
            ]);
            let (_cold_workspace, cold) = certified_analyzer(cold_temp.path());
            assert_eq!(after, prove(&cold, source).0, "{edited_path}: warm vs cold");
            assert_ne!(before, after, "{edited_path}: the selected macro changed");
        }
    }

    #[test]
    #[hardwon("#11532: warm lexical macro identity must refuse a newly shadowing macro or import")]
    fn lexical_macro_shadow_edits_match_cold_identity() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::ReadKey;
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, ITEM_FREE_MACRO_STDLIB_REVISION, StandardMacroLexicalEffect,
            standard_macro_identity, standard_macro_lexical_effect,
        };
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n";
        const CALL: &str = "pub fn run() { println!(\"hello\"); }";
        let prove = |analyzer: &RustAnalyzer, source: &str| {
            let scope = AnalyzerQueryScope::new(analyzer);
            let walks = RustUsageWalks::new(analyzer, scope.token()).unwrap();
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let start = source.rfind("println!(").unwrap();
            let mut invocation = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + 1)
                .unwrap();
            while invocation.kind() != "macro_invocation" {
                invocation = invocation.parent().unwrap();
            }
            let exported = ExportedMacroDefinitions::from_root(tree.root_node(), source);
            let (identity, reads) = capture_query_reads(analyzer, || {
                standard_macro_identity(
                    analyzer,
                    walks.token(),
                    &|| true,
                    &exact_analyzed_file(analyzer, "src/lib.rs"),
                    invocation,
                    source,
                    &tree,
                    Some(&exported),
                    invocation,
                    &[],
                )
            });
            assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/lib.rs")), "identity must read selected source: {:?}", reads.keys());
            standard_macro_lexical_effect(&identity, ITEM_FREE_MACRO_STDLIB_REVISION)
        };
        for prefix in [
            "macro_rules! println { ($($t:tt)*) => { struct Generated; } }",
            "mod other { macro_rules! replacement { ($($t:tt)*) => {} } pub(crate) use replacement as println; } use other::println;",
        ] {
            let (temp, _) = project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", CALL)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            assert_eq!(
                prove(&analyzer, CALL),
                StandardMacroLexicalEffect::NoItemsIntroduced
            );
            assert_eq!(
                prove(&analyzer, CALL),
                StandardMacroLexicalEffect::NoItemsIntroduced
            );
            let changed = format!("{prefix}\n{CALL}");
            std::fs::write(temp.path().join("src/lib.rs"), &changed).unwrap();
            let updated = analyzer.update_all();
            let warm = prove(&updated, &changed);
            let (cold_temp, _) =
                project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", changed.as_str())]);
            let (_cold_workspace, cold) = certified_analyzer(cold_temp.path());
            assert_eq!(warm, prove(&cold, &changed));
            assert_eq!(warm, StandardMacroLexicalEffect::Unknown);
        }
    }

    #[test]
    fn forward_standard_macro_ignores_non_dependency_exports() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{StandardMacroIdentity, StandardMacroOwner};
        let source = "pub fn run() { println!(\"hello\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[workspace]\nmembers=[\"stranger\"]\n",
            ),
            ("src/lib.rs", source),
            (
                "stranger/Cargo.toml",
                "[package]\nname=\"stranger\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            (
                "stranger/src/lib.rs",
                "#[macro_export] macro_rules! println { ($($arg:tt)*) => {} }",
            ),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        assert_eq!(
            crate::test_support::standard_macro_identity_at(
                &analyzer,
                &file,
                source,
                source.find("println!").unwrap(),
            ),
            StandardMacroIdentity::Standard {
                owner: StandardMacroOwner::Std,
                member: "println".into()
            }
        );
    }

    #[test]
    #[hardwon("#14266: detached source ownership must not certify the Cargo macro prelude")]
    fn detached_source_does_not_supply_standard_macro_prelude() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity, StandardMacroIdentityUnknown,
        };
        for path in ["main.rs", "src/lib.rs"] {
            for (source, expected) in [
                (
                    "pub fn run() { println!(\"hello\"); }",
                    StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::PreludeDisabled),
                ),
                (
                    "pub fn run() { std::println!(\"hello\"); }",
                    StandardMacroIdentity::Standard {
                        owner: brokk_bifrost_rust::macro_matcher::StandardMacroOwner::Std,
                        member: "println".into(),
                    },
                ),
                (
                    "pub fn run() { ::std::println!(\"hello\"); }",
                    StandardMacroIdentity::Shadowed,
                ),
            ] {
                let (temp, _) = project(&[(path, source)]);
                let (_workspace, analyzer) = certified_analyzer(temp.path());
                let file = exact_analyzed_file(&analyzer, path);
                assert_eq!(
                    crate::test_support::standard_macro_identity_at(
                        &analyzer,
                        &file,
                        source,
                        source.find("println!").unwrap()
                    ),
                    expected,
                    "{path}: {source}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#14266: a block-local type glob hid the custom root of a qualified macro")]
    fn block_local_glob_supplies_the_selected_macro_qualifier() {
        use super::super::call_conversion::CALL_ARGUMENT_CONVERSION_PROVER;
        use super::super::test_support::{certified_project, exact_analyzed_file};
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            CallArgumentConversionProver, CallConversionCache, ConversionSyntax,
        };
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner as Owner,
        };

        const CUSTOM: &str = "#![no_std] #[macro_export] macro_rules! custom_println { ($($arg:tt)*) => {} } pub mod carriers { pub mod std { pub use crate::custom_println as println; } } mod child;";
        const CUSTOM_2015: &str = "#[macro_export] macro_rules! custom_println { ($($arg:tt)*) => {} } pub mod carriers { pub mod std { pub use custom_println as println; } } mod child;";
        const EMPTY: &str = "#![no_std] extern crate std; pub mod carriers {} mod child;";
        let custom = Identity::SourceDefinition {
            source_oid: git2::Oid::zero(),
            file: "src/lib.rs".into(),
            declaration: SourceDeclarationId::new(0),
        };
        let standard = Identity::Standard {
            owner: Owner::Std,
            member: "println".into(),
        };
        for (edition, root, import, invocation, indexed_std, expected) in [
            ("2021", CUSTOM, "", "std::println!", false, custom.clone()),
            ("2015", CUSTOM_2015, "", "std::println!", false, custom),
            ("2021", EMPTY, "", "std::println!", false, standard.clone()),
            (
                "2021",
                EMPTY,
                "use std::println;",
                "println!",
                false,
                Identity::Shadowed,
            ),
            (
                // #14956: `indexed_std=true` resolves through workspace crate
                // `std/src/lib.rs` (no sysroot provenance) -> exact `SourceDefinition`
                // rather than `Standard`; unindexed `std::println!` above still stays `Standard`.
                "2021",
                EMPTY,
                "use std::println;",
                "println!",
                true,
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
            ),
        ] {
            let mut manifest =
                format!("[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"{edition}\"\n");
            if indexed_std {
                manifest.push_str("[dependencies]\nstd={path=\"std\"}\n");
            }
            let child = format!(
                "struct Foo; pub fn run(x: &Foo) {{ use crate::carriers::*; {import} {invocation}(\"{{}}\", x); }}"
            );
            let mut files = vec![
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", root),
                ("src/child.rs", child.as_str()),
            ];
            if indexed_std {
                files.extend([
                    (
                        "std/Cargo.toml",
                        "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                    ),
                    (
                        "std/src/lib.rs",
                        "#[macro_export] macro_rules! println { ($($arg:tt)*) => {} }",
                    ),
                ]);
            }
            let (_fixture, analyzer) = certified_project(&files);
            let file = exact_analyzed_file(&analyzer, "src/child.rs");
            let source_macro = matches!(expected, Identity::SourceDefinition { .. });
            let expected_short_name = if indexed_std {
                "println"
            } else {
                "custom_println"
            };
            let status = if expected == Identity::Shadowed {
                DefinitionLookupStatus::Incomplete
            } else {
                DefinitionLookupStatus::Resolved
            };
            let answer = assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                &child,
                child.find(invocation).unwrap(),
                expected,
                status,
            );
            if source_macro {
                assert_eq!(
                    answer.targets[0].definition.short_name(),
                    expected_short_name
                );
                let cache = CallConversionCache::default();
                let source = cache.source(&analyzer, &file).unwrap();
                let byte = child.rfind(", x)").unwrap() + 2;
                let tree = source.tree_for_range(byte, byte + 1).unwrap();
                let operand = tree
                    .root_node()
                    .named_descendant_for_byte_range(byte, byte + 1)
                    .unwrap();
                assert!(
                    CALL_ARGUMENT_CONVERSION_PROVER.unknown_conversion_may_run_user_code(
                        &analyzer,
                        &cache,
                        Some(ConversionSyntax {
                            file: &file,
                            node: operand,
                            source: &child
                        }),
                        None,
                        None,
                    ),
                    "the custom macro cannot certify its operand conversion"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#14266: review found absolute aliases, textual imports, glob leaves and conditional roots need exact authority"
    )]
    fn forward_macro_authority_boundaries() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
            StandardMacroOwner,
        };
        for (manifest, root, child, expected) in [
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2015\"\n",
                "pub mod empty {} use empty::*; mod child;",
                "pub fn run() { ::std::println!(\"hello\"); }",
                Identity::Shadowed,
            ),
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2015\"\n[dependencies]\nexternal=\"1\"\n",
                "mod child;",
                "use external::*; pub fn run() { std::println!(\"hello\"); }",
                // An unindexed external glob keeps crate::child's type
                // inventory open, so relative Rust 2015 `std::println!`
                // honestly reports ExternalGlobInventoryUnavailable rather than
                // assuming `external` cannot re-export `::std`.
                Identity::Unknown(Unknown::ExternalGlobInventoryUnavailable),
            ),
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2015\"\n",
                "pub mod empty {} mod child;",
                "use crate::empty::*; pub fn run() { std::println!(\"hello\"); }",
                Identity::Shadowed,
            ),
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2015\"\n",
                "pub mod empty {} mod child;",
                "pub fn run() { use crate::empty::*; std::println!(\"hello\"); }",
                Identity::Shadowed,
            ),
            (
                MANIFEST,
                "mod a; mod child;",
                "pub fn run() { println!(\"hello\"); }",
                Identity::Standard {
                    owner: StandardMacroOwner::Std,
                    member: "println".into(),
                },
            ),
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2015\"\n",
                "#[macro_export] macro_rules! custom_println { ($($arg:tt)*) => {} } pub mod carriers { pub mod std { pub use custom_println as println; } } mod child;",
                "pub fn run() { use crate::carriers::*; std::println!(\"hello\"); }",
                // S-1: the closed local type glob proves the custom module
                // and its exact macro source declaration.
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                MANIFEST,
                "mod child;",
                "fn malformed() { let = ; } pub fn run() { println!(\"hello\"); }",
                Identity::Unknown(Unknown::Unresolved),
            ),
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\ncustom=\"1\"\n",
                "#![no_std] extern crate custom as std; mod child;",
                "pub fn run() { ::std::println!(\"hello\"); }",
                Identity::Shadowed,
            ),
            (
                MANIFEST,
                "#[macro_use] mod macros; pub fn root_run() { println!(\"hello\"); } mod child;",
                "pub fn run() { println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/macros.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2015\"\n",
                "#![no_std]\n#[macro_export] macro_rules! custom_println { ($($arg:tt)*) => {} } pub mod std { pub use custom_println as println; } mod child;",
                "pub fn run() { ::std::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nexternal=\"1\"\n",
                "pub mod empty {} mod child;",
                "pub fn run() { use {crate::empty::*, external::*}; println!(\"hello\"); }",
                Identity::Standard {
                    owner: StandardMacroOwner::Std,
                    member: "println".into(),
                },
            ),
            (
                MANIFEST,
                "#![cfg_attr(feature = \"embedded\", no_std)]\nmod child;",
                "pub fn run() { println!(\"hello\"); }",
                Identity::Unknown(Unknown::PreludeDisabled),
            ),
            (
                MANIFEST,
                "#![cfg_attr(all(), no_implicit_prelude)]\nmod child;",
                "pub fn run() { println!(\"hello\"); }",
                Identity::Unknown(Unknown::PreludeDisabled),
            ),
            (
                MANIFEST,
                "#![cfg_attr(all(), allow(dead_code))]\nmod child;",
                "pub fn run() { println!(\"hello\"); }",
                Identity::Standard {
                    owner: StandardMacroOwner::Std,
                    member: "println".into(),
                },
            ),
        ] {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest),
                ("src/lib.rs", root),
                ("src/child.rs", child),
                (
                    "src/a.rs",
                    "#[macro_export] macro_rules! println { ($($arg:tt)*) => {} }",
                ),
                (
                    "src/macros.rs",
                    "macro_rules! println { ($($arg:tt)*) => {} }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let expected = fixture_macro_identity(temp.path(), expected);
            if let Some(byte) = root.find("println!") {
                let root_file = exact_analyzed_file(&analyzer, "src/lib.rs");
                assert_eq!(
                    crate::test_support::standard_macro_identity_at(
                        &analyzer, &root_file, root, byte
                    ),
                    expected,
                    "root textual macro: {root}"
                );
            }
            let file = exact_analyzed_file(&analyzer, "src/child.rs");
            assert_eq!(
                crate::test_support::standard_macro_identity_at(
                    &analyzer,
                    &file,
                    child,
                    child.find("println!").unwrap(),
                ),
                expected,
                "{root}\n{child}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#16450: an unindexed external glob, direct or through use super::*, made std prelude macros Unresolved"
    )]
    fn unindexed_glob_preserves_standard_macro_prelude() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner as Owner,
        };

        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\next=\"1\"\n";
        let body = "pub fn run() { let _ = vec![1]; let _ = format!(\"x\"); println!(\"x\"); assert!(true); panic!(\"x\"); }";
        let child = format!("use super::*; {body}");
        let direct = format!("use ext::prelude::*; {body}");
        let inline = format!("mod parent {{ use ext::prelude::*; mod child {{ {child} }} }}");
        let root_glob = format!("use ext::prelude::*; {body}");
        let cases = [
            (
                "file chain",
                "mod parent;",
                "use ext::prelude::*; mod child;",
                child.as_str(),
                "src/parent/child.rs",
            ),
            ("inline chain", inline.as_str(), "", "", "src/lib.rs"),
            (
                "direct child",
                "mod parent;",
                "mod child;",
                direct.as_str(),
                "src/parent/child.rs",
            ),
            ("crate root", root_glob.as_str(), "", "", "src/lib.rs"),
        ];
        let mut failures = Vec::new();
        for (label, root, parent, child, path) in cases {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest),
                ("src/lib.rs", root),
                ("src/parent.rs", parent),
                ("src/parent/child.rs", child),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, path);
            let source = if path == "src/lib.rs" { root } else { child };
            for (member, owner) in [
                ("vec", Owner::Alloc),
                ("format", Owner::Alloc),
                ("println", Owner::Std),
                ("assert", Owner::Core),
            ] {
                let needle = format!("{member}!");
                let actual = crate::test_support::standard_macro_identity_at(
                    &analyzer,
                    &file,
                    source,
                    source.find(&needle).unwrap(),
                );
                let expected = Identity::Standard {
                    owner,
                    member: member.into(),
                };
                if actual != expected {
                    failures.push(format!(
                        "{label} {member}: expected {expected:?}, got {actual:?}"
                    ));
                }
            }
            let panic = crate::test_support::standard_macro_identity_at(
                &analyzer,
                &file,
                source,
                source.find("panic!").unwrap(),
            );
            if !matches!(panic, Identity::Unknown(_)) {
                failures.push(format!(
                    "{label} panic: expected open identity, got {panic:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    #[hardwon("#16450: an unindexed glob cannot certify a disabled standard macro prelude")]
    fn unindexed_glob_disabled_macro_prelude() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;

        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\next=\"1\"\n";
        let body = "let _ = vec![1]; let _ = format!(\"x\"); println!(\"x\"); assert!(true);";
        let cases = [
            (
                "no_std",
                format!("#![no_std] use ext::prelude::*; pub fn run() {{ {body} }}"),
            ),
            (
                "no_std alloc",
                format!(
                    "#![no_std] extern crate alloc; use ext::prelude::*; pub fn run() {{ {body} }}"
                ),
            ),
            (
                "no_std macro_use alloc",
                format!(
                    "#![no_std] #[macro_use] extern crate alloc; use ext::prelude::*; pub fn run() {{ {body} }}"
                ),
            ),
            (
                "no_std chain",
                format!(
                    "#![no_std] mod parent {{ use ext::prelude::*; mod child {{ use super::*; pub fn run() {{ {body} }} }} }}"
                ),
            ),
            (
                "no_implicit_prelude",
                format!("#![no_implicit_prelude] use ext::prelude::*; pub fn run() {{ {body} }}"),
            ),
            (
                "block glob no_std",
                format!("#![no_std] pub fn run() {{ use ext::prelude::*; {body} }}"),
            ),
        ];
        let mut failures = Vec::new();
        for (label, source) in cases {
            let (temp, _) = project(&[("Cargo.toml", manifest), ("src/lib.rs", &source)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            for member in ["vec", "format", "println", "assert"] {
                let actual = crate::test_support::standard_macro_identity_at(
                    &analyzer,
                    &file,
                    &source,
                    source.find(&format!("{member}!")).unwrap(),
                );
                if matches!(actual, Identity::Standard { .. }) {
                    failures.push(format!("{label} {member}: got {actual:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    #[hardwon(
        "#16450: an unindexed external glob, direct or through use super::*, made std prelude macros Unresolved"
    )]
    fn unindexed_glob_macro_prelude_controls() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;

        let package =
            "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\n";
        let cases = [
            (
                "indexed chain",
                format!("{package}ext={{path=\"ext\"}}\n"),
                "mod parent { use ext::prelude::*; mod child { use super::*; pub fn run() { vec![1]; } } }",
                "vec!",
            ),
            (
                "indexed direct",
                format!("{package}ext={{path=\"ext\"}}\n"),
                "use ext::prelude::*; pub fn run() { vec![1]; }",
                "vec!",
            ),
            // Longer local-glob chains remain open until their full authority is proven.
            (
                "two local hops",
                format!("{package}ext=\"1\"\n"),
                "mod top { use ext::prelude::*; mod parent { use super::*; mod child { use super::*; pub fn run() { vec![1]; } } } }",
                "vec!",
            ),
            (
                "mixed unresolved glob",
                format!("{package}ext=\"1\"\n"),
                "mod parent { use ext::prelude::*; use crate::missing::*; mod child { use super::*; pub fn run() { vec![1]; } } }",
                "vec!",
            ),
            (
                "mixed open inventory",
                format!("{package}ext=\"1\"\n"),
                "mod parent { use ext::prelude::*; mystery!(); mod child { use super::*; pub fn run() { vec![1]; } } }",
                "vec!",
            ),
            (
                "macro_use",
                format!("{package}ext=\"1\"\n"),
                "#[macro_use] extern crate ext; pub fn run() { vec![1]; }",
                "vec!",
            ),
            (
                "nonstandard",
                format!("{package}ext=\"1\"\n"),
                "use ext::prelude::*; pub fn run() { hit!(); }",
                "hit!",
            ),
        ];
        let mut failures = Vec::new();
        for (label, manifest, source, needle) in cases {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", source),
                (
                    "ext/Cargo.toml",
                    "[package]\nname=\"ext\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                (
                    "ext/src/lib.rs",
                    "#[macro_export] macro_rules! vec { ($($t:tt)*) => {} } pub mod prelude { pub use crate::vec; }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let actual = crate::test_support::standard_macro_identity_at(
                &analyzer,
                &file,
                source,
                source.find(needle).unwrap(),
            );
            let valid = if matches!(
                label,
                "macro_use"
                    | "nonstandard"
                    | "two local hops"
                    | "mixed unresolved glob"
                    | "mixed open inventory"
            ) {
                matches!(actual, Identity::Unknown(_))
            } else {
                matches!(
                    actual,
                    Identity::Unknown(_)
                        | Identity::Shadowed
                        | Identity::SourceDefinition { .. }
                        | Identity::LocallyBound
                )
            };
            if !valid {
                failures.push(format!(
                    "{label}: expected an open or custom binding, got {actual:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    #[hardwon(
        "#16450: an unindexed glob's blob-local import ordinal was read from another include!d member"
    )]
    fn prelude_macro_glob_evidence_keeps_its_source_member() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;

        // One module, two include!d members. Both members' first glob is import
        // ordinal 0 in its own blob. The first member's glob is an unindexed
        // external glob; the second member's glob is local and its module
        // inventory is open (an unmodeled external macro generates its items).
        // Pairing the local glob's gap with the external glob by ordinal alone
        // certifies `vec!` as std; the member identity must keep them apart.
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\next=\"1\"\next2=\"1\"\n";
        let root =
            "mod m { include!(\"m/a.rs\"); include!(\"m/b.rs\"); pub fn run() { vec![1]; } }";
        let first = "use ext::prelude::*;";
        let second = "use self::open_mod::*; mod open_mod { use ext2::generate; generate!(); }";
        let (temp, _) = project(&[
            ("Cargo.toml", manifest),
            ("src/lib.rs", root),
            ("src/m/a.rs", first),
            ("src/m/b.rs", second),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let actual = crate::test_support::standard_macro_identity_at(
            &analyzer,
            &file,
            root,
            root.find("vec!").unwrap(),
        );
        assert!(
            !matches!(actual, Identity::Standard { .. }),
            "an unindexed glob in another include!d member cannot certify vec!: {actual:?}"
        );
    }

    #[test]
    #[hardwon("#14266: an intermediate macro qualifier behind an open facade certified std")]
    fn intermediate_macro_qualifier_requires_a_complete_binding() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            CallArgumentConversionProver, CallConversionCache, ConversionSyntax,
        };
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };

        for open in [false, true] {
            let (external_dependency, external_glob, definition, identity, status) = if open {
                (
                    "ext=\"1.0\"\n",
                    "pub use ext::*;",
                    "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
                    Identity::Unknown(Unknown::Unresolved),
                    DefinitionLookupStatus::Incomplete,
                )
            } else {
                (
                    "",
                    "",
                    "#[macro_export] macro_rules! custom_println { ($($t:tt)*) => {} } pub use crate::custom_println as println;",
                    Identity::SourceDefinition {
                        source_oid: git2::Oid::zero(),
                        file: "std/src/lib.rs".into(),
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                    },
                    DefinitionLookupStatus::Resolved,
                )
            };
            let manifest = format!(
                "{MANIFEST}[dependencies]\nindexed_mod={{package=\"provider\",path=\"provider\"}}\n{external_dependency}"
            );
            let source = format!(
                "mod facade {{ pub use indexed_mod::*; {external_glob} }}\nstruct Foo; pub fn run(x: &Foo) {{ crate::facade::inner::println!(\"{{}}\", x); }}"
            );
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", source.as_str()),
                (
                    "provider/Cargo.toml",
                    "[package]\nname=\"provider\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nindexed_endpoint={package=\"std\",path=\"../std\"}\n",
                ),
                (
                    "provider/src/lib.rs",
                    "pub mod inner { pub use indexed_endpoint::println; }",
                ),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", definition),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let answer = assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                &source,
                source.rfind("crate::facade::inner::println").unwrap(),
                identity,
                status,
            );
            assert!(answer.exact_external_call.is_none(), "{answer:?}");
            if !open {
                let [target] = answer.targets.as_slice() else {
                    panic!("expected one source target, got {answer:?}");
                };
                assert_eq!(
                    target.definition.source().rel_path(),
                    std::path::Path::new("std/src/lib.rs")
                );
                assert_eq!(target.proof, UsageProof::Proven);
                continue;
            }
            assert!(answer.targets.is_empty(), "{answer:?}");
            let conversion_cache = CallConversionCache::default();
            let parsed = conversion_cache.source(&analyzer, &file).unwrap();
            let operand_byte = source.rfind(", x)").unwrap() + 2;
            let operand_tree = parsed
                .tree_for_range(operand_byte, operand_byte + 1)
                .unwrap();
            let operand = operand_tree
                .root_node()
                .named_descendant_for_byte_range(operand_byte, operand_byte + 1)
                .unwrap();
            assert!(
                super::super::call_conversion::CALL_ARGUMENT_CONVERSION_PROVER
                    .unknown_conversion_may_run_user_code(
                        &analyzer,
                        &conversion_cache,
                        Some(ConversionSyntax {
                            file: &file,
                            node: operand,
                            source: &source
                        }),
                        None,
                        None,
                    )
            );
        }
    }

    #[test]
    #[hardwon("#14266: review found operand fragments retain block-local crate-root shadows")]
    fn parsed_operand_root_shadow_stays_local() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionCache;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, StandardMacroIdentity, standard_macro_identity,
        };
        let source = "#[macro_export] macro_rules! custom_format { ($($arg:tt)*) => {} } pub fn run() { println!(\"{}\", { mod std { pub use crate::custom_format as format; } std::format!(\"hello\") }); }";
        let (temp, _) = project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", source)]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let cache = CallConversionCache::default();
        let parsed = cache.source(&analyzer, &file).unwrap();
        let physical = parsed.prepared_macro_source().unwrap().prepared.tree();
        let byte = source.find("std::format!").unwrap();
        let operand = parsed.tree_for_range(byte, byte + 1).unwrap();
        assert!(!std::ptr::eq(physical, operand));
        let fragments = [operand.clone()];
        let mut invocation = fragments[0]
            .root_node()
            .named_descendant_for_byte_range(byte, byte + 1)
            .unwrap();
        while invocation.kind() != "macro_invocation" {
            invocation = invocation.parent().unwrap();
        }
        let outer_byte = source.find("println!").unwrap();
        let mut lexical_context = physical
            .root_node()
            .named_descendant_for_byte_range(outer_byte, outer_byte + 1)
            .unwrap();
        while lexical_context.kind() != "macro_invocation" {
            lexical_context = lexical_context.parent().unwrap();
        }
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks =
            brokk_bifrost_rust::usage_walks::RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        let exported = ExportedMacroDefinitions::from_root(physical.root_node(), source);
        assert_eq!(
            standard_macro_identity(
                &analyzer,
                walks.token(),
                &|| true,
                &file,
                invocation,
                source,
                physical,
                Some(&exported),
                lexical_context,
                &fragments
            ),
            StandardMacroIdentity::Shadowed
        );

        let physical_source = "#[macro_export] macro_rules! custom { ($($arg:tt)*) => {} } pub fn run() { mod std { pub use crate::custom as println; } std::println!(\"hello\"); }";
        let (physical_temp, _) =
            project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", physical_source)]);
        let (_physical_workspace, physical_analyzer) = certified_analyzer(physical_temp.path());
        let physical_file = exact_analyzed_file(&physical_analyzer, "src/lib.rs");
        assert_macro_identity_and_dispatch(
            &physical_analyzer,
            &physical_file,
            physical_source,
            physical_source.find("std::println!").unwrap(),
            StandardMacroIdentity::SourceDefinition {
                source_oid: git2::Oid::zero(),
                file: "src/lib.rs".into(),
                declaration: SourceDeclarationId::new(0),
            },
            DefinitionLookupStatus::Resolved,
        );
    }

    #[test]
    #[hardwon(
        "#14266: review found closer aliases and re-export declarations must own standard identity"
    )]
    fn forward_macro_endpoint_authority() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        let std_macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} } #[macro_export] macro_rules! format { ($($t:tt)*) => {} }";
        for (source, std_source, app_dependencies, std_dependencies, expected) in [
            (
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*) => {} } mod custom { pub mod sub { pub use crate::custom_println as println; } } mod m { pub mod sub { pub use std::println; } } pub fn run() { use crate::custom as m; m::sub::println!(\"hello\"); }",
                std_macros,
                "std={path=\"std\"}",
                "",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "#[cfg(any())] use std::println as eprintln; pub fn run() { eprintln!(\"hello\"); }",
                std_macros,
                "std={path=\"std\"}",
                "",
                Identity::Shadowed,
            ),
            (
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*) => {} } mod s { pub use crate::custom_println as println; } #[cfg(any())] use std as s; pub fn run() { s::println!(\"hello\"); }",
                std_macros,
                "std={path=\"std\"}",
                "",
                Identity::NotStandard,
            ),
            (
                // #14956: `std` is an indexed workspace crate without sysroot provenance,
                // so active `#[cfg(all())] use std as s; s::println!` resolves to
                // `SourceDefinition` in `std/src/lib.rs` (never `Standard`).
                "#[cfg(all())] use std as s; pub fn run() { s::println!(\"hello\"); }",
                std_macros,
                "std={path=\"std\"}",
                "",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "use std::println; pub fn run() { println!(\"hello\"); }",
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*) => {} } pub use crate::custom_println as println;",
                "std={path=\"std\"}",
                "",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "#[macro_export] macro_rules! custom_println { ($($t:tt)*) => {} } mod custom { pub use crate::custom_println as println; } use std as s; pub fn run() { use crate::custom as s; s::println!(\"hello\"); }",
                std_macros,
                "std={path=\"std\"}",
                "",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "use std::println; pub fn run() { println!(\"hello\"); }",
                "pub use custom::println;",
                "std={path=\"std\"}",
                "custom={path=\"../custom\"}",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "custom/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                // Use Cargo-renamed `indexed_alloc` (package `alloc`) inside std
                // independently of #15419. #14956: workspace `std` re-exporting that
                // workspace `alloc` follows the endpoint chain to `alloc/src/lib.rs`
                // (`SourceDefinition`), never `Standard`.
                "use std::format; pub fn run() { format!(\"hello\"); }",
                "pub use indexed_alloc::format;",
                "std={path=\"std\"}",
                "indexed_alloc={package=\"alloc\",path=\"../alloc\"}",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "alloc/src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    format!(
                        "{MANIFEST}[dependencies]\n{app_dependencies}\n[workspace]\nmembers=[\"std\",\"custom\",\"alloc\"]\n"
                    ),
                ),
                ("src/lib.rs", source.into()),
                (
                    "std/Cargo.toml",
                    format!(
                        "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\n{std_dependencies}\n"
                    ),
                ),
                ("std/src/lib.rs", std_source.into()),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.1.0\"\nedition=\"2021\"\n".into(),
                ),
                ("custom/src/lib.rs", std_macros.into()),
                (
                    "alloc/Cargo.toml",
                    "[package]\nname=\"alloc\"\nversion=\"0.1.0\"\nedition=\"2021\"\n".into(),
                ),
                (
                    "alloc/src/lib.rs",
                    "#[macro_export] macro_rules! format { ($($t:tt)*) => {} }".into(),
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let expected = fixture_macro_identity(temp.path(), expected);
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path() == std::path::Path::new("src/lib.rs"))
                .expect("the endpoint proof uses the exact caller file");
            let name = if source.contains("format!") {
                "format!"
            } else {
                "println!"
            };
            // This case requires dependency macro endpoints to be indexed.
            {
                use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
                use brokk_bifrost_core::analyzer::query_token::QueryScope;
                let scope = AnalyzerQueryScope::new(&analyzer);
                let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
                assert!(
                    !walks
                        .macro_declarations_named(name.trim_end_matches('!'))
                        .unwrap()
                        .is_empty()
                );
            }

            assert_eq!(
                crate::test_support::standard_macro_identity_at(
                    &analyzer,
                    &file,
                    source,
                    source.rfind(name).unwrap()
                ),
                expected,
                "{source}\n{std_source}"
            );
        }
    }

    #[test]
    #[hardwon("#14266: review found a stopped textual lookup was recorded as unavailable")]
    fn standard_macro_textual_progress_preserves_cancellation() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::graph_support::{RustFactSource, RustSource};
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, StandardMacroIdentity, StandardMacroIdentityUnknown,
            StandardMacroInvocation,
        };
        let source = "pub fn run() { println!(\"hello\"); }";
        let (temp, _) = project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", source)]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let byte = source.find("println!").unwrap();
        let mut invocation = tree
            .root_node()
            .named_descendant_for_byte_range(byte, byte + 1)
            .unwrap();
        while invocation.kind() != "macro_invocation" {
            invocation = invocation.parent().unwrap();
        }
        let exported = ExportedMacroDefinitions::from_root(tree.root_node(), source);
        let syntax = StandardMacroInvocation {
            tree: &tree,
            primary_tree: Some(&tree),
            lexical_caches: analyzer.lexical_caches(),
            token: Some(scope.token()),
            invocation,
            source,
            exported: Some(&exported),
            lexical_context: invocation,
            enclosing_fragments: &[],
            import_inventories: &[],
        };
        let mut charged = 0;
        let identity =
            analyzer.selected_standard_macro_identity(&file, &syntax, &mut |statements| {
                charged += statements;
                charged < 7
            });
        assert!(
            charged >= 7,
            "stop must occur after selected textual producers start"
        );
        assert_eq!(
            identity,
            StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Route(
                RustCargoRouteError::Cancelled
            ))
        );
    }

    #[test]
    #[hardwon("#14266: macro-use child lookup lost the declaring inline module placement")]
    fn macro_use_sibling_helpers_keep_their_declaring_module() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
            StandardMacroOwner,
        };
        let later_source = "pub fn run() { println!(\"hello\"); }";
        let mut failures = Vec::new();
        for (source, variant) in [
            (
                "pub mod a { #[macro_use] mod helpers; mod later; pub fn run() { println!(\"hello\"); } } pub mod b { #[macro_use] mod helpers; }",
                "plain",
            ),
            (
                "#[macro_use] pub mod a { #[macro_use] mod helpers; mod later; pub fn run() { println!(\"hello\"); } } #[macro_use] pub mod b { #[macro_use] mod helpers; }",
                "outer-macro-use",
            ),
        ] {
            for (case, a_source, own) in [
                ("sibling-only", "// A helpers\npub fn marker() {}", false),
                (
                    "own-helper-control",
                    "// A custom macro\nmacro_rules! println { ($($t:tt)*) => {} }",
                    true,
                ),
            ] {
                let case = format!("{variant}/{case}");
                // #14956: test bare `println!` fallback against the real unindexed stdlib
                // prelude (removing the unused fake workspace `std={path="std"}` dep that
                // now rightly shadows the implicit `std` prelude).
                let (temp, _) = project(&[
                    (
                        "Cargo.toml",
                        "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                    ),
                    ("src/lib.rs", source),
                    ("src/a/helpers.rs", a_source),
                    ("src/a/later.rs", later_source),
                    (
                        "src/b/helpers.rs",
                        "// B custom macro\nmacro_rules! println { ($($t:tt)*) => {} }",
                    ),
                ]);
                let (_workspace, analyzer) = certified_analyzer(temp.path());
                let file = exact_analyzed_file(&analyzer, "src/lib.rs");
                let (identities, answer) = macro_identity_and_dispatch(
                    &analyzer,
                    &file,
                    source,
                    source.find("println!").unwrap(),
                );
                let expected = if own {
                    Identity::SourceDefinition {
                        file: "src/a/helpers.rs".into(),
                        source_oid: fixture_macro_source_oid(
                            temp.path(),
                            std::path::Path::new("src/a/helpers.rs"),
                        ),
                        declaration: SourceDeclarationId::new(0),
                    }
                } else {
                    Identity::Standard {
                        owner: StandardMacroOwner::Std,
                        member: "println".into(),
                    }
                };
                let correct_target = if own {
                    answer.targets.len() == 1
                        && answer.targets[0].definition.source().rel_path()
                            == std::path::Path::new("src/a/helpers.rs")
                        && answer.targets[0].proof == UsageProof::Proven
                } else {
                    answer.targets.is_empty() && answer.exact_external_call.is_some()
                };
                if identities.iter().any(|identity| identity != &expected)
                    || answer.status != Some(DefinitionLookupStatus::Resolved)
                    || !correct_target
                {
                    failures.push(format!("{case}: {identities:?}, {answer:?}"));
                }

                if own && variant == "plain" {
                    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
                    use brokk_bifrost_analysis::analyzer::{LookupKind, ReadKey};
                    let later = exact_analyzed_file(&analyzer, "src/a/later.rs");
                    let inspect = |rust: &RustAnalyzer| {
                        let (identities, lookup) = macro_identity_and_dispatch(
                            rust,
                            &later,
                            later_source,
                            later_source.find("println!").unwrap(),
                        );
                        let targets = lookup
                            .targets
                            .iter()
                            .map(|target| {
                                (
                                    target.definition.source().rel_path().to_path_buf(),
                                    target.definition.short_name().to_owned(),
                                    target.proof,
                                )
                            })
                            .collect::<Vec<_>>();
                        (
                            identities,
                            lookup.status,
                            targets,
                            lookup.exact_external_call.is_some(),
                        )
                    };
                    // The invoking descendant never changes; the edited direct
                    // attribute belongs to its declaring parent's source file.
                    let mut warm_base = analyzer.clone();
                    let mut previous_inputs = None;
                    for (selected_source, enabled) in [
                        (
                            source.replacen("#[macro_use] mod helpers;", "mod helpers;", 1),
                            false,
                        ),
                        (source.to_owned(), true),
                    ] {
                        std::fs::write(temp.path().join("src/lib.rs"), &selected_source).unwrap();
                        let selected = crate::inline_project::certified_project_at(temp.path());
                        let warm = warm_base.update_all();
                        crate::analyzer::rust::test_support::prepare_rust_for_test(&warm);
                        drop(inspect(&warm));
                        let (observed, reads) = capture_query_reads(&warm, || inspect(&warm));
                        let cold_workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
                            selected, Default::default(),
                        ).unwrap();
                        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(
                            &cold_workspace,
                        );
                        let cold =
                            resolve_analyzer::<RustAnalyzer>(cold_workspace.analyzer()).unwrap();
                        let cold = inspect(cold);
                        let expected = if enabled {
                            expected.clone()
                        } else {
                            Identity::Standard {
                                owner: StandardMacroOwner::Std,
                                member: "println".into(),
                            }
                        };
                        assert!(
                            cold.0.iter().all(|identity| identity == &expected),
                            "cold enabled={enabled}: {cold:?}"
                        );
                        assert_eq!(cold.1, Some(DefinitionLookupStatus::Resolved), "{cold:?}");
                        // P-A: an edited root cannot supply an inherited
                        // prelude proof until its publication is current.
                        let stale_root_refusal =
                            observed.0.iter().all(|identity| {
                                *identity == Identity::Unknown(Unknown::Unresolved)
                            }) && observed.1 == Some(DefinitionLookupStatus::Incomplete)
                                && observed.2.is_empty()
                                && !observed.3;
                        assert!(
                            observed == cold || stale_root_refusal,
                            "edited attribute enabled={enabled}: warm={observed:?}, cold={cold:?}"
                        );
                        assert_eq!(reads.unattributed_reads(), 0, "{:?}", reads.keys());
                        let inputs = reads
                            .keys()
                            .iter()
                            .filter(|key| {
                                matches!(key,
                                    ReadKey::Lookup { kind: LookupKind::Derivation(kind), .. }
                                    if kind.0 == "derivation:rust_unit_inputs:v4"
                                )
                            })
                            .cloned()
                            .collect::<Vec<_>>();
                        assert!(
                            !inputs.is_empty(),
                            "parent attributes require the selected input closure: {:?}",
                            reads.keys()
                        );
                        if let Some(previous) = previous_inputs {
                            assert_ne!(
                                previous, inputs,
                                "changing only the parent attribute must invalidate its recorded inputs"
                            );
                        }
                        previous_inputs = Some(inputs);
                        warm_base = warm;
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "sibling child routes must stay local: {failures:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14266: source macro projection reused a declaration ID from a replacement blob"
    )]
    fn source_macro_projection_does_not_rebind_after_publication() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity;
        let source = "#[macro_use] mod macros; pub fn run() { format!(); }";
        let before = "macro_rules! format { () => {} }";
        let after = "macro_rules! replacement { () => {} }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", source),
            ("src/macros.rs", before),
        ]);
        let (workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let identity = crate::test_support::standard_macro_identity_at(
            &analyzer,
            &file,
            source,
            source.rfind("format!").unwrap(),
        );
        let StandardMacroIdentity::SourceDefinition {
            file: definition_file,
            source_oid,
            declaration,
        } = identity
        else {
            panic!("fixture must select the original source declaration");
        };
        std::fs::write(temp.path().join("src/macros.rs"), after).unwrap();
        let updated = workspace.update_all();
        let warm = resolve_analyzer::<RustAnalyzer>(updated.analyzer()).unwrap();
        let definition =
            brokk_bifrost_core::analyzer::model::ProjectFile::new(file.root(), &definition_file);
        let replacement = warm
            .canonical_rust_hierarchy_source_facts(&definition, &|| true)
            .unwrap();
        assert!(
            replacement
                .declaration_units
                .iter()
                .any(|(id, unit)| *id == declaration && unit.short_name() == "replacement"),
            "replacement must reuse the selected blob-local declaration ID"
        );
        let answer = super::source_macro_dispatch(
            warm,
            &file,
            &definition_file,
            source_oid,
            declaration,
            None,
            super::CallRelationWork::default(),
        );
        assert!(
            answer
                .targets
                .iter()
                .all(|target| target.definition.short_name() == "format"),
            "the original proof must never select the replacement: {answer:?}"
        );
        assert!(
            answer.status == Some(DefinitionLookupStatus::Incomplete) || answer.targets.len() == 1,
            "{answer:?}"
        );
        std::fs::remove_file(temp.path().join("src/macros.rs")).unwrap();
        let deleted = updated.update_all();
        let current = resolve_analyzer::<RustAnalyzer>(deleted.analyzer()).unwrap();
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(current);
        assert!(
            scope.store_error().is_none(),
            "fresh request must be unpoisoned"
        );
        let missing = super::source_macro_dispatch(
            current,
            &file,
            &definition_file,
            source_oid,
            declaration,
            None,
            super::CallRelationWork::default(),
        );
        assert_eq!(
            missing.status,
            Some(DefinitionLookupStatus::Incomplete),
            "{missing:?}"
        );
        assert!(missing.targets.is_empty(), "{missing:?}");
        assert!(
            scope.store_error().is_none(),
            "deleted selected source is an ordinary refusal: {:?}",
            scope.store_error()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14266: source macro projection charged cache hits and memory rows as SQL work"
    )]
    fn source_macro_projection_counts_only_executed_inventory_sql() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::carried_context::RustProducerMeter;
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            (
                "src/lib.rs",
                "macro_rules! format { () => {} } pub fn run() { format!(); }",
            ),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        analyzer.rust_hierarchy_source_facts.invalidate_all();
        let meter = std::sync::Arc::new(RustProducerMeter::new());
        let _meter = meter.install();
        let project = || {
            super::source_macro_dispatch(
                &analyzer,
                &file,
                file.rel_path(),
                analyzer.live_path_snapshot().oid_for_path(&file).unwrap(),
                SourceDeclarationId::new(0),
                None,
                super::CallRelationWork::default(),
            )
        };
        let cold = project();
        let cold_work = meter.performed();
        let warm = project();
        let warm_work = meter.performed().saturating_sub(cold_work);
        for lookup in [&cold, &warm] {
            assert_eq!(lookup.status, Some(super::DefinitionLookupStatus::Resolved));
            assert_eq!(lookup.targets.len(), 1);
            assert!(lookup.targets[0].definition.is_macro());
            assert!(lookup.work.examined_candidates > 0);
        }
        assert_eq!(cold.work.examined_candidates, warm.work.examined_candidates);
        assert!(cold_work.rust_inventory_statements > 0, "{cold_work:?}");
        assert_eq!(warm_work.rust_inventory_statements, 0, "{warm_work:?}");
        assert_eq!(cold_work.rust_comparison_rows, 0, "{cold_work:?}");
        assert_eq!(warm_work.rust_comparison_rows, 0, "{warm_work:?}");
    }

    #[test]
    fn standard_macro_identity_outcomes() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, StandardMacroIdentity as Identity,
            StandardMacroIdentityUnknown as Unknown, StandardMacroOwner as Owner,
            standard_macro_identity,
        };
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n";
        for (source, expected) in [
            (
                "pub fn run() { std::println!(\"hello\"); }",
                Identity::Standard {
                    owner: Owner::Std,
                    member: "println".into(),
                },
            ),
            (
                "pub fn run() { core::panic!(\"hello\"); }",
                Identity::Standard {
                    owner: Owner::Core,
                    member: "panic".into(),
                },
            ),
            (
                "macro_rules! println { () => {} } pub fn run() { println!(); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "src/lib.rs".into(),
                    declaration:
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                },
            ),
            (
                "use other::println; pub fn run() { println!(); }",
                Identity::Shadowed,
            ),
            (
                "use std::println; pub fn run() { println!(); }",
                Identity::Shadowed,
            ),
            (
                "use std as s; pub fn run() { s::println!(); }",
                Identity::NotStandard,
            ),
            ("pub fn run() { other!(); }", Identity::NotStandard),
            (
                "#![no_implicit_prelude] pub fn run() { println!(); }",
                Identity::Unknown(Unknown::PreludeDisabled),
            ),
            (
                "pub fn run() { println!(); }",
                Identity::Unknown(Unknown::Route(RustCargoRouteError::Unavailable)),
            ),
        ] {
            let partial = matches!(expected, Identity::Unknown(Unknown::Route(_)));
            let source_path = if partial {
                "src/orphan.rs"
            } else {
                "src/lib.rs"
            };
            let partial_manifest = format!("{manifest}[lib]\nmystery = true\n");
            let (temp, uncertified) = if partial {
                project(&[
                    ("Cargo.toml", partial_manifest.as_str()),
                    ("src/lib.rs", ""),
                    (source_path, source),
                ])
            } else {
                project(&[("Cargo.toml", manifest), (source_path, source)])
            };
            let (_workspace, analyzer) = if matches!(expected, Identity::Unknown(Unknown::Route(_)))
            {
                (None, uncertified)
            } else {
                let (workspace, analyzer) = certified_analyzer(temp.path());
                (Some(workspace), analyzer)
            };
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            if partial {
                let routes = walks.file_routes(&exact_analyzed_file(&analyzer, source_path));
                assert!(!routes.is_complete());
                assert!(
                    routes
                        .target_roots(&exact_analyzed_file(&analyzer, source_path))
                        .is_empty()
                );
            }
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            let mut invocation = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "macro_invocation" {
                    invocation = Some(node);
                    break;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            let invocation = invocation.unwrap();
            let exported = ExportedMacroDefinitions::from_root(tree.root_node(), source);
            assert_eq!(
                standard_macro_identity(
                    &analyzer,
                    walks.token(),
                    &|| true,
                    &exact_analyzed_file(&analyzer, source_path),
                    invocation,
                    source,
                    &tree,
                    Some(&exported),
                    invocation,
                    &[]
                ),
                fixture_macro_identity(temp.path(), expected),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#10972: macro-only log import falsely shadowed the crate path")]
    fn candidate_macro_qualified_with_macro_namespace_import() {
        for prefix in ["", "use log::log;"] {
            let source = format!("{prefix}\n{SOURCE}");
            let manifest = format!("{MANIFEST}[dependencies]\nlog=\"0.4\"\n");
            let answer = candidate_admission(&[("Cargo.toml", &manifest)], "src/lib.rs", &source);
            assert!(answer.proof.is_ok(), "{prefix}: {:?}", answer.proof);
        }
    }

    #[test]
    fn candidate_macro_admission_accepts_registry_workspace_and_real_package_rename() {
        let cases = [
            (
                "registry dependency",
                vec![("Cargo.toml", format!("{MANIFEST}[dependencies]\nlog=\"0.4\"\n"))],
            ),
            (
                "inherited workspace dependency",
                vec![
                    (
                        "Cargo.toml",
                        "[workspace]\nmembers=[\"app\"]\nresolver=\"2\"\n[workspace.dependencies]\nlog=\"0.4\"\n".to_owned(),
                    ),
                    (
                        "app/Cargo.toml",
                        "[package]\nname=\"candidate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog={workspace=true}\n".to_owned(),
                    ),
                ],
            ),
            (
                "renamed real log package",
                vec![(
                    "Cargo.toml",
                    format!("{MANIFEST}[dependencies]\nrenamed={{package=\"log\",version=\"0.4\"}}\n"),
                )],
            ),
        ];

        for (label, manifest_files) in cases {
            let mut files: Vec<(&str, &str)> = manifest_files
                .iter()
                .map(|(path, contents)| (*path, contents.as_str()))
                .collect();
            let source_path = if label == "inherited workspace dependency" {
                "app/src/lib.rs"
            } else {
                "src/lib.rs"
            };
            let source = if label == "renamed real log package" {
                "pub fn run() { renamed::info!(\"message\"); }"
            } else {
                SOURCE
            };
            files.push((source_path, source));
            let admission = candidate_admission(&files, source_path, source);
            // Qualified dependency paths are unaffected by unrelated macro names
            // and by edition-2021 glob imports (rustc rejects ambiguous roots).
            for prefix in ["macro_rules! info { ($($t:tt)*) => {} }", "use std::io::*;"] {
                let decorated = format!("{prefix}\n{source}");
                let mut decorated_files = files.clone();
                decorated_files.retain(|(path, _)| *path != source_path);
                decorated_files.push((source_path, decorated.as_str()));
                assert!(
                    candidate_admission(&decorated_files, source_path, &decorated)
                        .proof
                        .is_ok(),
                    "{label}: {prefix}"
                );
            }

            let proof = admission
                .proof
                .as_ref()
                .unwrap_or_else(|reason| panic!("{label}: {reason:?}"));
            assert_eq!(proof.package, "log", "{label}");
            assert!(!format!("{:?}", proof.layout).is_empty(), "{label}");
            assert_receipt(&admission);
        }
    }

    #[test]
    #[hardwon("#10972: unproved macro identity exposed executable operands")]
    fn candidate_macro_admission_refuses_unproved_scope_and_package_identities() {
        let patch_manifest = format!(
            "{MANIFEST}[dependencies]\nlog=\"0.4\"\n[patch.crates-io]\nlog={{path=\"vendor/log\"}}\n"
        );
        type RefusalCase<'a> = (&'a str, &'a str, Vec<(&'a str, String)>, &'a str);
        let cases: [RefusalCase<'_>; 6] = [
            (
                "local module re-export",
                "src/lib.rs",
                vec![
                    ("Cargo.toml", format!("{MANIFEST}[dependencies]\nlog=\"0.4\"\n")),
                    ("src/lib.rs", "mod log { pub use ::log::info; }\npub fn run() { log::info!(\"message\"); }".to_owned()),
                ],
                "shadow",
            ),
            (
                "shadowing import",
                "src/lib.rs",
                vec![
                    ("Cargo.toml", format!("{MANIFEST}[dependencies]\nlog=\"0.4\"\n")),
                    ("src/lib.rs", "mod fake {}\nuse crate::fake as log;\npub fn run() { log::info!(\"message\"); }".to_owned()),
                ],
                "shadow",
            ),
            (
                "renamed different package",
                "src/lib.rs",
                vec![("Cargo.toml", format!("{MANIFEST}[dependencies]\nlog={{package=\"notlog\",version=\"0.4\"}}\n"))],
                "not log",
            ),
            (
                "patched registry package",
                "src/lib.rs",
                vec![
                    ("Cargo.toml", patch_manifest),
                    ("vendor/log/Cargo.toml", "[package]\nname=\"log\"\nversion=\"0.4.0\"\nedition=\"2021\"\n".to_owned()),
                ],
                "patch",
            ),
            (
                "Cargo config override",
                "src/lib.rs",
                vec![
                    ("Cargo.toml", format!("{MANIFEST}[dependencies]\nlog=\"0.4\"\n")),
                    (".cargo/config.toml", "[patch.crates-io]\nlog={path=\"vendor/log\"}\n".to_owned()),
                ],
                "config",
            ),
            (
                "unavailable selected identity",
                "Cargo.toml",
                vec![
                    ("Cargo.toml", "[workspace]\nmembers=[\"app\",\"neighbor\"]\nresolver=\"2\"\n".to_owned()),
                    ("app/Cargo.toml", "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"../neighbor/src/actual.rs\"\n[dependencies]\nlog={package=\"notlog\",version=\"0.4\"}\n".to_owned()),
                    ("neighbor/Cargo.toml", "[package]\nname=\"neighbor\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n".to_owned()),
                    ("neighbor/src/lib.rs", "pub fn unrelated() {}".to_owned()),
                ],
                "unavailable",
            ),
        ];

        for (label, source_path, setup, reason_fragment) in cases {
            let mut files: Vec<(&str, &str)> = setup
                .iter()
                .map(|(path, contents)| (*path, contents.as_str()))
                .collect();
            let source = if label == "local module re-export" {
                "mod log { pub use ::log::info; }\npub fn run() { log::info!(\"message\"); }"
            } else if label == "macro_rules shadow" {
                "macro_rules! info { ($($t:tt)*) => {} }\npub fn run() { log::info!(\"message\"); }"
            } else if label == "shadowing import" {
                "mod fake {}\nuse crate::fake as log;\npub fn run() { log::info!(\"message\"); }"
            } else if label == "glob import" {
                "mod fake {}\nuse crate::fake::*;\npub fn run() { log::info!(\"message\"); }"
            } else {
                SOURCE
            };
            files.push(("neighbor/src/actual.rs", source));
            let path = if source_path == "Cargo.toml" {
                "neighbor/src/actual.rs"
            } else {
                source_path
            };
            if !files.iter().any(|(file, _)| *file == path) {
                files.push((path, source));
            }
            let admission = candidate_admission(&files, path, source);
            let reason = admission.proof.as_ref().expect_err(label);
            assert!(
                format!("{reason:?}")
                    .to_lowercase()
                    .contains(reason_fragment),
                "{label}: {reason:?}"
            );
            assert_receipt(&admission);
        }
    }

    #[test]
    fn candidate_macro_admission_digest_tracks_manifest_and_cargo_config() {
        let source_path = "src/lib.rs";
        let base_manifest = format!("{MANIFEST}[dependencies]\nlog=\"0.4\"\n");
        let base_files = [
            ("Cargo.toml", base_manifest.as_str()),
            (source_path, SOURCE),
        ];
        let base = candidate_admission(&base_files, source_path, SOURCE);
        let repeat = candidate_admission(&base_files, source_path, SOURCE);
        assert_eq!(base.answer_digest, repeat.answer_digest);
        assert_eq!(base.proof.is_ok(), repeat.proof.is_ok());
        assert_receipt(&base);

        let wrong_manifest =
            format!("{MANIFEST}[dependencies]\nlog={{package=\"notlog\",version=\"0.4\"}}\n");
        let wrong_files = [
            ("Cargo.toml", wrong_manifest.as_str()),
            (source_path, SOURCE),
        ];
        let wrong = candidate_admission(&wrong_files, source_path, SOURCE);
        assert_ne!(base.proof.is_ok(), wrong.proof.is_ok());
        assert_ne!(base.answer_digest, wrong.answer_digest);
        assert_receipt(&wrong);

        let config = "[source.crates-io]\nreplace-with=\"mirror\"\n[source.mirror]\nregistry=\"sparse+https://example.invalid/index/\"\n";
        let config_files = [
            ("Cargo.toml", base_manifest.as_str()),
            (source_path, SOURCE),
            (".cargo/config.toml", config),
        ];
        let configured = candidate_admission(&config_files, source_path, SOURCE);
        // Cargo source replacement must serve exactly the same packages.
        assert_eq!(
            configured
                .proof
                .as_ref()
                .expect("source replacement preserves identity")
                .package,
            "log"
        );
        assert_eq!(base.answer_digest, configured.answer_digest);
        assert_receipt(&configured);
        for config in [
            "[patch.crates-io]\nlog={path=\"vendor/log\"}\n",
            "paths=[\"vendor/log\"]\n",
        ] {
            let configured = candidate_admission(
                &[
                    ("Cargo.toml", base_manifest.as_str()),
                    (source_path, SOURCE),
                    (".cargo/config.toml", config),
                ],
                source_path,
                SOURCE,
            );
            let reason = format!("{:?}", configured.proof.as_ref().unwrap_err());
            assert!(reason.contains("config-overridden"), "{reason}");
            assert_ne!(base.answer_digest, configured.answer_digest);
            assert_receipt(&configured);
        }
    }

    #[test]
    #[hardwon("#11036: a crate-local log item shadowing the log crate was admitted as log")]
    fn local_log_shadow_refuses_and_tracks_cross_file_edits() {
        use super::super::test_support::{
            certified_analyzer, exact_analyzed_file, project as base_project,
        };
        use brokk_bifrost_analysis::IAnalyzer;

        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\nother=\"0.1\"\n";
        const CALL: &str = "pub fn run() { log::info!(\"message\"); }";
        let project = |files: &[(&str, &str)]| {
            let (temp, _) = base_project(files);
            let (workspace, analyzer) = certified_analyzer(temp.path());
            (temp, workspace, analyzer)
        };
        let answer = |analyzer: &RustAnalyzer, path: &str, source: &str| {
            let file = exact_analyzed_file(analyzer, path);
            let start = source.find("log::info!").unwrap();
            qualified_logging_dispatch_answer(analyzer, &file, source, start)
        };
        for (prefix, expected) in [
            ("", Some("log.__private_api")),
            ("mod log { pub use ::log::info; }", None),
            ("mod other {} use other as log;", None),
            ("extern crate other as log;", None),
            ("extern crate log;", Some("log.__private_api")),
            ("extern crate log as log;", Some("log.__private_api")),
            ("use log;", None),
            ("use ::log;", None),
            ("use unknown::*;", Some("log.__private_api")),
            ("fn log() {}", Some("log.__private_api")),
            ("static log: i32 = 0;", Some("log.__private_api")),
            ("const log: i32 = 0;", Some("log.__private_api")),
            // The qualified root proof does not model an import's namespace, so a
            // value-namespace alias of `log` stays open rather than fail open.
            ("fn value() {} use value as log;", None),
        ] {
            let source = format!("{prefix}\n{CALL}");
            let (_temp, _workspace, analyzer) =
                project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", &source)]);
            let answer = answer(&analyzer, "src/lib.rs", &source);
            assert_eq!(
                external_dispatch_owner(&answer),
                expected,
                "{prefix}: {answer:?}"
            );
            assert_eq!(
                answer.status == Some(DefinitionLookupStatus::Resolved),
                expected.is_some(),
                "{prefix}: {answer:?}"
            );
        }
        for (edition, source, expected) in [
            (
                Some("2021"),
                "extern crate other as log; pub fn run() { ::log::info!(\"message\"); }",
                None,
            ),
            (
                Some("2021"),
                "extern crate other as log; pub fn run() { log::info!(\"message\"); }",
                None,
            ),
            (
                Some("2015"),
                "extern crate log; pub fn run() { log::info!(\"message\"); }",
                Some("log.__private_api"),
            ),
            (
                Some("2018"),
                "use log; pub fn run() { log::info!(\"message\"); }",
                None,
            ),
            (
                Some("2018"),
                "use std::io::*; pub fn run() { log::info!(\"message\"); }",
                Some("log.__private_api"),
            ),
            (
                Some("2018"),
                "mod tests { use super::*; pub fn run() { log::info!(\"message\"); } }",
                Some("log.__private_api"),
            ),
            // In 2015 a visible glob leaves the root binder Unknown: the
            // extern-prelude discharge needs the prelude binding proven.
            (
                Some("2015"),
                "use std::io::*; pub fn run() { log::info!(\"message\"); }",
                None,
            ),
            (
                None,
                "use std::io::*; pub fn run() { log::info!(\"message\"); }",
                None,
            ),
            (
                Some("2018"),
                "mod log; pub fn run() { log::info!(\"message\"); }",
                None,
            ),
            (
                Some("2018"),
                "mod log {} pub fn run() { ::log::info!(\"message\"); }",
                None,
            ),
            (
                Some("2021"),
                "mod log {} pub fn run() { ::log::info!(\"message\"); }",
                None,
            ),
            (
                Some("2015"),
                "mod log {} pub fn run() { ::log::info!(\"message\"); }",
                None,
            ),
        ] {
            let manifest = match edition {
                Some(edition) => MANIFEST.replace("2021", edition),
                None => MANIFEST.replace("edition=\"2021\"\n", ""),
            };
            let (_temp, _workspace, analyzer) =
                project(&[("Cargo.toml", manifest.as_str()), ("src/lib.rs", source)]);
            let answer = answer(&analyzer, "src/lib.rs", source);
            assert_eq!(
                external_dispatch_owner(&answer),
                expected,
                "{edition:?}: {source}"
            );
            assert_eq!(
                answer.status == Some(DefinitionLookupStatus::Resolved),
                expected.is_some(),
                "{edition:?}: {source}: {answer:?}"
            );
        }
        let (_temp, _workspace, mut analyzer) =
            project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", CALL)]);
        assert_eq!(
            external_dispatch_owner(&answer(&analyzer, "src/lib.rs", CALL)),
            Some("log.__private_api")
        );
        let root = exact_analyzed_file(&analyzer, "src/lib.rs");
        let added = format!("mod log; {CALL}");
        std::fs::write(root.abs_path(), &added).unwrap();
        let log = brokk_bifrost_core::analyzer::model::ProjectFile::new(root.root(), "src/log.rs");
        std::fs::write(log.abs_path(), "pub use ::log::info;").unwrap();
        analyzer =
            analyzer.update_with_listing(&std::collections::BTreeSet::from([root, log]), None);
        assert_eq!(
            external_dispatch_owner(&answer(&analyzer, "src/lib.rs", &added)),
            None,
            "the added local module must shadow the log package"
        );
        let (_fresh_temp, _fresh_workspace, fresh) = project(&[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", added.as_str()),
            ("src/log.rs", "pub use ::log::info;"),
        ]);
        assert_eq!(
            external_dispatch_owner(&answer(&fresh, "src/lib.rs", &added)),
            None
        );
    }

    #[test]
    #[hardwon("#11036: leading absolute macro paths cannot reuse a legacy crate-root walk")]
    fn leading_absolute_log_macros_stay_open() {
        use super::super::test_support::{
            certified_analyzer, exact_analyzed_file, project as base_project,
        };
        const CHILD: &str = "pub fn run() { ::log::info!(\"message\"); }";
        let check = |edition: &str, dependency: &str, root: &str| {
            let manifest = format!(
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"{edition}\"\n[dependencies]\n{dependency}\n"
            );
            let (temp, _) = base_project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", root),
                ("src/child.rs", CHILD),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let child = exact_analyzed_file(&analyzer, "src/child.rs");
            let start = CHILD.find("log::info!").unwrap();
            let answer = qualified_logging_dispatch_answer(&analyzer, &child, CHILD, start);
            // The qualified root proof accepts only a relative literal root, so
            // a leading `::` stays open rather than trusting the old walk.
            assert_eq!(external_dispatch_owner(&answer), None, "{edition}: {root}");
            assert_eq!(answer.status, Some(DefinitionLookupStatus::Incomplete));
        };
        check(
            "2015",
            "log=\"0.4\"",
            "extern crate log as other; mod log { pub use other::info; } mod child;",
        );
        check(
            "2021",
            "other={package=\"log\",version=\"0.4\"}",
            "extern crate other as log; mod child;",
        );
        check("2021", "log=\"0.4\"", "mod log {} mod child;");
    }

    #[test]
    fn use_import_root_does_not_certify_the_external_log() {
        use super::super::test_support::{analyzed_file, certified_project};

        const SOURCE: &str = "mod m { pub fn m() {} }\nmod log { pub mod info { pub use crate::m::m as info; } }\npub fn run() { use log::info as log; log::info!(\"m\"); }\n";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let start = SOURCE.rfind("log::info!").unwrap();
        let answer = qualified_logging_dispatch_answer(&analyzer, &file, SOURCE, start);
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Incomplete),
            "{answer:?}"
        );
        assert!(
            external_dispatch_owner(&answer).is_none(),
            "a use-import root must not certify the external log: {answer:?}"
        );
        assert!(
            answer
                .boundaries
                .iter()
                .all(|boundary| !matches!(boundary, CallDispatchBoundaryKind::External { .. })),
            "{answer:?}"
        );
    }

    fn wrapped_logging_dispatch_answer(
        analyzer: &RustAnalyzer,
        file: &ProjectFile,
        source: &str,
        outer_start: usize,
    ) -> CallDispatchLookup {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let physical = parser.parse(source, None).unwrap();
        let mut outer = physical
            .root_node()
            .named_descendant_for_byte_range(outer_start, outer_start + 1)
            .expect("outer invocation node");
        while outer.kind() != "macro_invocation" || outer.start_byte() != outer_start {
            outer = outer.parent().expect("outer invocation");
        }
        let inner_start = source.find("log::info!").unwrap();
        let operands = brokk_bifrost_rust::macro_matcher::parse_macro_operands(outer, source)
            .expect("wrapper operands parse");
        let operand = operands
            .iter()
            .find(|operand| {
                operand.binding.start_byte <= inner_start && inner_start < operand.binding.end_byte
            })
            .expect("operand contains the inner logging site");
        let mut inner = operand
            .tree
            .root_node()
            .named_descendant_for_byte_range(inner_start, inner_start + 1)
            .expect("inner invocation node");
        while inner.kind() != "macro_invocation" || inner.start_byte() != inner_start {
            inner = inner.parent().expect("inner invocation");
        }
        let range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: inner.start_byte(),
            end_byte: inner.end_byte(),
            start_line: inner.start_position().row + 1,
            end_line: inner.end_position().row + 1,
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut memos =
            brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default(
            );
        dispatch(
            CallDispatchLanguageRequest {
                analyzer,
                token: scope.token(),
                file,
                source,
                source_witness: None,
                tree: &operand.tree,
                macro_inventory: None,
                macro_source: None,
                macro_proof_request: None,
                call_span: &range,
                member_selection: None,
                cancellation: None,
                work: Default::default(),
                special_dispatch_memos: &mut memos,
            },
            None,
        )
        .expect("dispatch")
    }

    #[test]
    fn non_log_alias_is_not_a_logging_capture() {
        use super::super::test_support::{analyzed_file, certified_project};

        const SOURCE: &str =
            "extern crate other as log;\npub fn run(s: &str) { log::info!(\"{}\", s); }";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\nother=\"0.1\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let start = SOURCE.find("log::info!").unwrap();
        let answer = qualified_logging_dispatch_answer(&analyzer, &file, SOURCE, start);
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Incomplete),
            "{answer:?}"
        );
        assert!(
            external_dispatch_owner(&answer).is_none(),
            "an external package aliased as log must not become a logging capture: {answer:?}"
        );
        assert!(
            answer
                .boundaries
                .iter()
                .all(|boundary| !matches!(boundary, CallDispatchBoundaryKind::External { .. })),
            "{answer:?}"
        );
    }

    #[test]
    fn qualified_logging_inside_a_proven_std_vec_operand_resolves() {
        use super::super::test_support::{analyzed_file, certified_project};

        const SOURCE: &str = "fn run() { let password = \"sensitive\"; let _ = std::vec![{ log::info!(\"password={password}\"); 0 }]; }";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let outer = SOURCE.find("std::vec!").unwrap();
        let answer = wrapped_logging_dispatch_answer(&analyzer, &file, SOURCE, outer);
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Resolved),
            "{answer:?}"
        );
        assert_eq!(external_dispatch_owner(&answer), Some("log.__private_api"));
    }

    #[test]
    fn qualified_logging_inside_a_std_vec_operand_with_a_sibling_mod_stays_unproven() {
        use super::super::test_support::{analyzed_file, certified_project};

        const SOURCE: &str = "fn run() { let _ = std::vec![{ mod log {} log::info!(\"x\"); 0 }]; }";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let outer = SOURCE.find("std::vec!").unwrap();
        let answer = wrapped_logging_dispatch_answer(&analyzer, &file, SOURCE, outer);
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Incomplete),
            "{answer:?}"
        );
        assert!(external_dispatch_owner(&answer).is_none(), "{answer:?}");
    }

    #[test]
    fn qualified_logging_inside_a_bare_vec_operand_stays_unproven() {
        use super::super::test_support::{analyzed_file, certified_project};

        const SOURCE: &str = "fn run() { let _ = vec![{ log::info!(\"x\"); 0 }]; }";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let outer = SOURCE.find("vec!").unwrap();
        let answer = wrapped_logging_dispatch_answer(&analyzer, &file, SOURCE, outer);
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Incomplete),
            "{answer:?}"
        );
        assert!(external_dispatch_owner(&answer).is_none(), "{answer:?}");
    }

    #[test]
    #[hardwon("#4304: built-in macro lowering must target CodeQL's exact Rust sink identities")]
    fn rust_value_macro_dispatch_uses_exact_external_identities() {
        let cases = [
            ("assert", "core.panicking", "panic_fmt"),
            ("assert_eq", "core.panicking", "assert_failed"),
            ("assert_ne", "core.panicking", "assert_failed"),
            ("debug_assert", "core.panicking", "panic_fmt"),
            ("debug_assert_eq", "core.panicking", "assert_failed"),
            ("debug_assert_ne", "core.panicking", "assert_failed"),
            ("panic", "core.panicking", "panic_fmt"),
            ("unreachable", "core.panicking", "panic_fmt"),
            ("todo", "core.panicking", "panic_fmt"),
            ("unimplemented", "core.panicking", "panic_fmt"),
            ("dbg", "std.io.stdio", "_eprint"),
            ("matches", "core", "matches"),
            ("vec", "alloc", "vec"),
        ];

        for (macro_name, expected_owner, expected_member) in cases {
            let lookup = rust_standard_macro_dispatch(
                rust_standard_macro_prelude_owner(macro_name).expect("standard macro owner"),
                macro_name,
                CallRelationWork::default(),
            );
            assert!(
                matches!(lookup.status, Some(DefinitionLookupStatus::Resolved)),
                "{macro_name}: {lookup:?}"
            );
            let [
                CallDispatchBoundaryKind::External {
                    external_callee_identity: Some(identity),
                    ..
                },
            ] = lookup.boundaries.as_slice()
            else {
                panic!("{macro_name} must produce one exact external identity: {lookup:?}");
            };
            assert_eq!(identity.language(), Language::Rust, "{macro_name}");
            assert_eq!(identity.owner_fqn(), expected_owner, "{macro_name}");
            assert_eq!(identity.member(), expected_member, "{macro_name}");
        }
    }

    #[test]
    #[hardwon("#14266: stand-in re-review: root shadow guard limited to 2-segment std paths")]
    fn unshadowed_qualified_standard_reexports_preserve_identity() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner as Owner,
        };
        // #14956: the workspace `std` crate (`std={path="std"}`) has no sysroot
        // provenance, so unshadowed re-exports/aliases/absolute paths reaching it
        // resolve to `SourceDefinition` in `std/src/lib.rs` (never `Standard`).
        for (source, expected, status) in [
            (
                "use std::fmt; pub fn run() { fmt::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                "pub fn run() { use std::fmt; fmt::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                // Block-local `mod std` re-exporting from a closed indexed std crate,
                // reached through the Cargo rename `indexed` independently of #15419.
                "pub fn run() { mod std { pub use ::indexed::println; } std::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                // The literal `::std` root reaches the same indexed declaration.
                "#![no_std] pub fn run() { mod std { pub use ::std::println; } std::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                "pub fn run() { struct m; { use std as m; m::println!(\"hello\"); } }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                "pub fn run() { struct std; ::std::println!(\"hello\"); }",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\nindexed={package=\"std\",path=\"std\"}\n",
                ),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export] macro_rules! println { ($($t:tt)*) => {} } pub mod fmt { pub use crate::println; }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
                expected,
                status,
            );
        }
        // Real unindexed stdlib control: `::std::println!` past a local `struct std;`
        // still resolves to `Standard { Std, println }` when no Cargo `std` dep shadows it.
        let unindexed_source = "pub fn run() { struct std; ::std::println!(\"hello\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", unindexed_source),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            unindexed_source,
            unindexed_source.rfind("println!").unwrap(),
            Identity::Standard {
                owner: Owner::Std,
                member: "println".into(),
            },
            DefinitionLookupStatus::Resolved,
        );
    }

    #[test]
    #[hardwon("#14266: stand-in re-review: root shadow guard limited to 2-segment std paths")]
    fn host_tree_crate_root_shadow_blocks_dispatch_and_native_identity() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::CancellationToken;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity;

        let cases: &[(&str, &str)] = &[
            (
                "operand_mod_std",
                "#[macro_export] macro_rules! custom_format { ($($arg:tt)*) => {} }\npub fn run() { println!(\"{}\", { mod std { pub use crate::custom_format as format; } std::format!(\"hello\") }); }",
            ),
            (
                "block_struct_std",
                "pub fn run() { struct std; std::format!(\"hello\"); }",
            ),
            (
                "block_enum_std",
                "pub fn run() { enum std {} std::format!(\"hello\"); }",
            ),
            (
                "block_type_std",
                "pub fn run() { type std = (); std::format!(\"hello\"); }",
            ),
            (
                "block_trait_std",
                "pub fn run() { trait std {} std::format!(\"hello\"); }",
            ),
            (
                "block_mod_std_custom",
                "#[macro_export] macro_rules! custom_format { ($($arg:tt)*) => {} }\npub fn run() { mod std { pub use crate::custom_format as format; } std::format!(\"hello\"); }",
            ),
            (
                "indexed_multisegment_std",
                "pub fn run() { struct std; std::prelude::v1::println!(\"hello\"); }",
            ),
            (
                "indexed_operand_module_qualifier",
                "mod m { pub use ::std::format; } #[macro_export] macro_rules! custom_format { ($($arg:tt)*) => {} } pub fn run() { println!(\"{}\", { mod m { pub use crate::custom_format as format; } m::format!(\"hello\") }); }",
            ),
            (
                "indexed_primary_std",
                "pub fn run() { struct std; std::format!(\"hello\"); }",
            ),
        ];
        for &(name, source) in cases {
            let manifest = if name.starts_with("indexed_") {
                "[package]\nname=\"candidate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n"
            } else {
                MANIFEST
            };
            let mut files = vec![("Cargo.toml", manifest), ("src/lib.rs", source)];
            if name.starts_with("indexed_") {
                files.extend([
                ("std/Cargo.toml", "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n"),
                ("std/src/lib.rs", "#[macro_export] macro_rules! format { ($($t:tt)*) => {} } #[macro_export] macro_rules! println { ($($t:tt)*) => {} } pub mod prelude { pub mod v1 { pub use crate::println; } }"),
                ]);
            }
            let (temp, _) = project(&files);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let physical = parser.parse(source, None).unwrap();
            let backing = brokk_bifrost_analysis::analyzer::usages::rust_source::exact_rust_source(
                std::sync::Arc::from(source),
                physical,
                None,
            )
            .unwrap();
            let spelling = match name {
                "indexed_operand_module_qualifier" => "m::format!",
                "indexed_multisegment_std" => "std::prelude::v1::println!",
                _ => "std::format!",
            };
            let byte = source.find(spelling).unwrap();
            let forest = backing.embedded.as_ref().unwrap();
            let embedded_hit = forest.trees().iter().find_map(|fragment| {
                let mut node = fragment
                    .tree
                    .root_node()
                    .named_descendant_for_byte_range(byte, byte + 1)?;
                loop {
                    if node.kind() == "macro_invocation" && node.start_byte() == byte {
                        return Some((&fragment.tree, node));
                    }
                    node = node.parent()?;
                }
            });
            let (tree, invocation) = embedded_hit.unwrap_or_else(|| {
                let t = backing.prepared.tree();
                let mut node = t
                    .root_node()
                    .named_descendant_for_byte_range(byte, byte + 1)
                    .unwrap();
                while node.kind() != "macro_invocation" || node.start_byte() != byte {
                    node = node.parent().unwrap();
                }
                (t, node)
            });
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: invocation.start_byte(),
                end_byte: invocation.end_byte(),
                start_line: invocation.start_position().row + 1,
                end_line: invocation.end_position().row + 1,
            };
            let mut memos =
                brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default();
            let answer = dispatch(
                CallDispatchLanguageRequest {
                    analyzer: &analyzer,
                    token: scope.token(),
                    file: &file,
                    source,
                    tree,
                    macro_inventory: Some(backing.macro_inventory(tree)),
                    macro_source: Some(&backing),
                    source_witness: None,
                    macro_proof_request: None,
                    call_span: &range,
                    member_selection: None,
                    cancellation: None,
                    work: Default::default(),
                    special_dispatch_memos: &mut memos,
                },
                None,
            )
            .unwrap();
            assert_eq!(
                answer.status,
                Some(if name == "block_mod_std_custom" {
                    DefinitionLookupStatus::Resolved
                } else {
                    DefinitionLookupStatus::Incomplete
                }),
                "{name}: only an exactly proved custom module may dispatch to source: {answer:?}"
            );
            assert!(
                answer.exact_external_call.is_none(),
                "{name}: shadowed std::format! must not produce an exact external call: {answer:?}"
            );
            if name == "block_mod_std_custom" {
                let [target] = answer.targets.as_slice() else {
                    panic!("the indexed module must retain its exact custom source: {answer:?}");
                };
                assert_eq!(
                    target.definition.terminal_name(),
                    "custom_format",
                    "{answer:?}"
                );
                assert_eq!(target.proof, UsageProof::Proven, "{answer:?}");
                assert!(answer.boundaries.is_empty(), "{answer:?}");
            } else {
                assert!(answer.targets.is_empty(), "{answer:?}");
                assert_eq!(
                    answer.boundaries,
                    [CallDispatchBoundaryKind::Unresolved(
                        DefinitionLookupStatus::Incomplete
                    )],
                    "{name}: an unproved root cannot acquire a source or external boundary: {answer:?}"
                );
            }

            let cancellation = CancellationToken::new();
            let factory = super::super::native_points::RustDefinitionOperationFactory::new(
                &analyzer,
                &cancellation,
            )
            .unwrap();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .unwrap()
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
                outcome => panic!("{outcome:?}"),
            };
            let _frame = factory.operation_read_frame(operation.as_ref()).unwrap();
            let enclosing = forest.enclosing_tree_hosts(backing.prepared.tree(), tree, invocation);
            let inventories = std::iter::once(tree)
                .chain(enclosing.iter().copied())
                .map(|t| (t, backing.macro_inventory(t).as_ref()))
                .collect::<Vec<_>>();
            let exported = backing.macro_inventory(tree).exported(tree);
            let syntax = brokk_bifrost_rust::macro_matcher::StandardMacroInvocation {
                tree,
                primary_tree: Some(backing.prepared.tree()),
                lexical_caches: analyzer.inner.adapter().lexical_caches(),
                token: Some(scope.token()),
                invocation,
                source,
                exported: Some(&exported),
                lexical_context: invocation,
                enclosing_fragments: &enclosing,
                import_inventories: &inventories,
            };
            let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Native(identity) = operation
                .standard_macro_identity(
                    file.rel_path(),
                    &syntax,
                    &cancellation,
                    &mut |_| true,
                    &mut |root, oid| {
                        analyzer.standard_macro_root_prelude(
                            scope.token(),
                            &brokk_bifrost_core::analyzer::model::ProjectFile::new(
                                file.root(),
                                root,
                            ),
                            oid,
                        )
                    },
                    &mut || analyzer.missing_standard_macro_prelude_root(&file, &cancellation),
                )
                .unwrap()
            else {
                panic!("fixture standard_macro_identity must stay Native");
            };
            assert_eq!(
                identity,
                if name == "block_mod_std_custom" {
                    StandardMacroIdentity::SourceDefinition {
                        source_oid: fixture_macro_source_oid(
                            file.root(),
                            std::path::Path::new("src/lib.rs"),
                        ),
                        file: "src/lib.rs".into(),
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                    }
                } else {
                    StandardMacroIdentity::Shadowed
                },
                "{name}: only the proved custom source may survive, never Standard"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14266: stand-in delta review: block-local non-module type item did not shadow an exactly certified macro path root"
    )]
    fn host_tree_crate_root_shadow_blocks_nonmodule_type_exact_certification() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::CancellationToken;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity;

        let cases: &[(&str, &str, &str, bool)] = &[
            (
                "outer_mod_m_struct_shadow",
                "mod m { pub use ::std::format; } pub fn run() { struct m; m::format!(\"hello\"); }",
                "m::format!",
                false,
            ),
            (
                "outer_mod_std_struct_shadow",
                "mod std { pub use ::std::println; } pub fn run() { struct std; std::println!(\"hello\"); }",
                "std::println!",
                false,
            ),
            (
                "ext_crate_m_struct_shadow",
                "pub fn run() { struct m; m::format!(\"hello\"); }",
                "m::format!",
                true,
            ),
            (
                "mod_use_fmt_struct_shadow",
                "use std::fmt; pub fn run() { struct fmt; fmt::println!(\"hello\"); }",
                "fmt::println!",
                false,
            ),
        ];
        for &(name, source, spelling, with_ext_m) in cases {
            let manifest = if with_ext_m {
                "[package]\nname=\"candidate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\nm={path=\"m\"}\n"
            } else {
                "[package]\nname=\"candidate\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n"
            };
            let mut files = vec![
                ("Cargo.toml", manifest),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export] macro_rules! format { ($($t:tt)*) => {} } #[macro_export] macro_rules! println { ($($t:tt)*) => {} } pub mod fmt { pub use crate::println; }",
                ),
            ];
            if with_ext_m {
                files.extend([
                    (
                        "m/Cargo.toml",
                        "[package]\nname=\"m\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"../std\"}\n",
                    ),
                    ("m/src/lib.rs", "pub use ::std::format;"),
                ]);
            }
            let (temp, _) = project(&files);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path() == std::path::Path::new("src/lib.rs"))
                .expect("src/lib.rs is analyzed");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let physical = parser.parse(source, None).unwrap();
            let backing = brokk_bifrost_analysis::analyzer::usages::rust_source::exact_rust_source(
                std::sync::Arc::from(source),
                physical,
                None,
            )
            .unwrap();
            let byte = source.find(spelling).unwrap();
            let tree = backing.prepared.tree();
            let mut invocation = tree
                .root_node()
                .named_descendant_for_byte_range(byte, byte + 1)
                .unwrap();
            while invocation.kind() != "macro_invocation" || invocation.start_byte() != byte {
                invocation = invocation.parent().unwrap();
            }
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: invocation.start_byte(),
                end_byte: invocation.end_byte(),
                start_line: invocation.start_position().row + 1,
                end_line: invocation.end_position().row + 1,
            };
            let mut memos =
                brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default();
            let answer = dispatch(
                CallDispatchLanguageRequest {
                    analyzer: &analyzer,
                    token: scope.token(),
                    file: &file,
                    source,
                    tree,
                    macro_inventory: Some(backing.macro_inventory(tree)),
                    macro_source: Some(&backing),
                    source_witness: None,
                    macro_proof_request: None,
                    call_span: &range,
                    member_selection: None,
                    cancellation: None,
                    work: Default::default(),
                    special_dispatch_memos: &mut memos,
                },
                None,
            )
            .unwrap();
            assert_eq!(
                answer.status,
                Some(DefinitionLookupStatus::Incomplete),
                "{name}: shadowed {spelling} must not dispatch as Resolved: {answer:?}"
            );
            assert!(
                answer.exact_external_call.is_none(),
                "{name}: shadowed {spelling} must not produce an exact external call: {answer:?}"
            );
            assert_eq!(
                answer.boundaries,
                [CallDispatchBoundaryKind::Unresolved(
                    DefinitionLookupStatus::Incomplete
                )],
                "{name}: shadowed {spelling} must emit only Unresolved(Incomplete): {answer:?}"
            );

            let cancellation = CancellationToken::new();
            let factory = super::super::native_points::RustDefinitionOperationFactory::new(
                &analyzer,
                &cancellation,
            )
            .unwrap();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .unwrap()
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
                outcome => panic!("{outcome:?}"),
            };
            let _frame = factory.operation_read_frame(operation.as_ref()).unwrap();
            let forest = backing.embedded.as_ref().unwrap();
            let enclosing = forest.enclosing_tree_hosts(backing.prepared.tree(), tree, invocation);
            let inventories = std::iter::once(tree)
                .chain(enclosing.iter().copied())
                .map(|t| (t, backing.macro_inventory(t).as_ref()))
                .collect::<Vec<_>>();
            let exported = backing.macro_inventory(tree).exported(tree);
            let syntax = brokk_bifrost_rust::macro_matcher::StandardMacroInvocation {
                tree,
                primary_tree: Some(backing.prepared.tree()),
                lexical_caches: analyzer.inner.adapter().lexical_caches(),
                token: Some(scope.token()),
                invocation,
                source,
                exported: Some(&exported),
                lexical_context: invocation,
                enclosing_fragments: &enclosing,
                import_inventories: &inventories,
            };
            let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Native(identity) = operation
                .standard_macro_identity(
                    file.rel_path(),
                    &syntax,
                    &cancellation,
                    &mut |_| true,
                    &mut |root, oid| {
                        analyzer.standard_macro_root_prelude(
                            scope.token(),
                            &brokk_bifrost_core::analyzer::model::ProjectFile::new(
                                file.root(),
                                root,
                            ),
                            oid,
                        )
                    },
                    &mut || analyzer.missing_standard_macro_prelude_root(&file, &cancellation),
                )
                .unwrap()
            else {
                panic!("fixture standard_macro_identity must stay Native");
            };
            assert_eq!(
                identity,
                StandardMacroIdentity::Shadowed,
                "{name}: shadowed {spelling} must resolve as Shadowed, never Standard"
            );
        }
    }
    #[test]
    #[hardwon("#14266: complete intermediate macro qualifiers must retain indexed std proofs")]
    fn indexed_std_intermediate_macro_qualifiers_remain_certified() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        // #14956: `std` here is an indexed workspace `#![no_std]` crate without
        // sysroot provenance, so complete intermediate qualifiers resolve to its
        // exact `SourceDefinition` in `std/src/lib.rs` (never `Standard`).
        for source in [
            "pub fn run() { ::std::outer::inner::println!(\"ok\"); }",
            "extern crate std; pub fn run() { std::outer::inner::println!(\"ok\"); }",
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
                ),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#![no_std]\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} } pub mod outer { pub mod inner { pub use crate::println; } }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.find("println!").unwrap(),
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "std/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            );
        }
    }
    #[test]
    #[hardwon("#14266: standard macro root shadows leaked across an enclosing module boundary")]
    fn standard_macro_root_shadows_stop_at_module_boundaries() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_rust::macro_matcher::{StandardMacroIdentity, StandardMacroOwner};
        let mut failures = Vec::new();
        for (case, edition, source) in [
            (
                "parent-2021",
                "2021",
                "mod outer { mod std {} pub mod child { pub fn run() { std::println!(\"hello\"); } } }",
            ),
            (
                "same-module-2021",
                "2021",
                "mod outer { mod std {} pub fn run() { std::println!(\"hello\"); } }",
            ),
            (
                "parent-2015",
                "2015",
                "mod outer { mod std {} pub mod child { pub fn run() { std::println!(\"hello\"); } } }",
            ),
            (
                "same-module-2015",
                "2015",
                "mod outer { mod std {} pub fn run() { std::println!(\"hello\"); } }",
            ),
        ] {
            let manifest = format!(
                "[package]\nname=\"shadow_scope\"\nversion=\"0.0.0\"\nedition=\"{edition}\"\n"
            );
            let (temp, _) = project(&[("Cargo.toml", manifest.as_str()), ("src/lib.rs", source)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("std::println!").unwrap(),
            );
            let standard = identities.iter().all(|identity|
                matches!(identity, StandardMacroIdentity::Standard { owner: StandardMacroOwner::Std, member } if member == "println"));
            let expected = if case.starts_with("same-module") {
                identities
                    .iter()
                    .all(|identity| matches!(identity, StandardMacroIdentity::Shadowed))
                    && answer.status == Some(DefinitionLookupStatus::Incomplete)
            } else {
                standard && answer.status == Some(DefinitionLookupStatus::Resolved)
            };
            if !expected {
                failures.push(format!("{case}: {identities:?} {answer:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "module boundary shadows: {failures:#?}"
        );
    }
    #[test]
    #[hardwon(
        "#14266: module glob declarations corrupted a block-local proof across Cargo placements"
    )]
    fn block_local_macro_glob_wins_over_module_scope() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        // #14956: `standard={package="std",path="std"}` is an indexed workspace crate
        // without sysroot provenance, so it resolves to its exact `SourceDefinition`
        // in `std/src/lib.rs` (distinct from `custom/src/lib.rs`, never `Standard`).
        let standard = Identity::SourceDefinition {
            source_oid: git2::Oid::zero(),
            file: "std/src/lib.rs".into(),
            declaration: SourceDeclarationId::new(0),
        };
        let custom = Identity::SourceDefinition {
            source_oid: git2::Oid::zero(),
            file: "custom/src/lib.rs".into(),
            declaration: SourceDeclarationId::new(0),
        };
        let ambiguous = Identity::Unknown(Unknown::Ambiguous);
        let mut failures = Vec::new();
        for (case, source, expected) in [
            (
                // rustc GlobVsOuter (E0659): an inner block glob conflicts with
                // a distinct outer module glob (#15550).
                "local-standard",
                "use custom::*; pub fn run() { use standard::*; println!(\"hello\"); }",
                ambiguous.clone(),
            ),
            (
                "local-custom",
                "use standard::*; pub fn run() { use custom::*; println!(\"hello\"); }",
                ambiguous.clone(),
            ),
            (
                // A block-local named import shadows an outer module glob.
                "local-named-standard",
                "use custom::*; pub fn run() { use standard::println; println!(\"hello\"); }",
                standard.clone(),
            ),
            (
                "module-custom",
                "use custom::*; pub fn run() { println!(\"hello\"); }",
                custom,
            ),
            (
                "module-standard",
                "use standard::*; pub fn run() { println!(\"hello\"); }",
                standard,
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstandard={package=\"std\",path=\"std\"}\ncustom={path=\"custom\"}\n",
                ),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "// Standard test fixture\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
                ),
                (
                    "custom/Cargo.toml",
                    "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
                ),
                (
                    "custom/src/lib.rs",
                    "// Custom test fixture\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|f| f.rel_path() == std::path::Path::new("src/lib.rs"))
                .unwrap();
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
            );
            let expected = fixture_macro_identity(file.root(), expected);
            let (expected_status, exact) = match &expected {
                Identity::Standard { .. } => (
                    DefinitionLookupStatus::Resolved,
                    answer.targets.is_empty() && answer.exact_external_call.is_some(),
                ),
                Identity::SourceDefinition { file, .. } => (
                    DefinitionLookupStatus::Resolved,
                    answer.exact_external_call.is_none()
                        && answer.targets.len() == 1
                        && answer.targets[0].definition.source().rel_path() == file.as_path()
                        && answer.targets[0].proof == UsageProof::Proven
                        && answer.targets[0].definition.is_macro(),
                ),
                Identity::Unknown(Unknown::Ambiguous) => (
                    DefinitionLookupStatus::Ambiguous,
                    answer.targets.is_empty() && answer.exact_external_call.is_none(),
                ),
                _ => unreachable!("fixture endpoints are exact"),
            };
            if identities.iter().any(|actual| actual != &expected)
                || answer.status != Some(expected_status)
                || !exact
            {
                failures.push(format!(
                    "{case}: expected {expected:?}, actual {identities:?}, {answer:?}"
                ));
            }
        }

        // Both Cargo placements have differing module globs (`custom_a` vs
        // `custom_b`): a block-local glob hits `GlobVsOuter` ambiguity in both
        // placements, while a block-local named import preserves the same
        // standard proof across both placements.
        let source =
            "use crate::supplier::*; pub fn run() { use standard::*; println!(\"hello\"); }";
        let shared_named =
            "use crate::supplier::*; pub fn run() { use standard::println; println!(\"hello\"); }";
        let library = "pub mod supplier { pub use custom_a::println; } mod shared; mod shared_named; mod proof_control; pub fn probe() { crate::supplier::println!(\"hello\"); }";
        let binary = "pub mod supplier { pub use custom_b::println; } mod shared; mod shared_named; mod proof_control; pub fn probe() { crate::supplier::println!(\"hello\"); } fn main() {}";
        // The disabled extern prelude requires an explicit crate binder.
        let proof_control = "#![no_implicit_prelude]\nextern crate standard;\npub fn run() { use standard::*; println!(\"hello\"); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstandard={package=\"std\",path=\"std\"}\ncustom_a={path=\"custom_a\"}\ncustom_b={path=\"custom_b\"}\n",
            ),
            ("src/lib.rs", library),
            ("src/main.rs", binary),
            ("src/shared.rs", source),
            ("src/shared_named.rs", shared_named),
            ("src/proof_control.rs", proof_control),
            (
                "std/Cargo.toml",
                "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
            ),
            (
                "std/src/lib.rs",
                "// Standard test fixture\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
            ),
            (
                "custom_a/Cargo.toml",
                "[package]\nname=\"custom_a\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
            ),
            (
                "custom_a/src/lib.rs",
                "// First custom fixture\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
            ),
            (
                "custom_b/Cargo.toml",
                "[package]\nname=\"custom_b\"\nversion=\"0.0.0\"\nedition=\"2021\"\n",
            ),
            (
                "custom_b/src/lib.rs",
                "// Second custom fixture\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }",
            ),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        // Premises: each module route has its own custom declaration, while
        // the same block-local standard proof agrees across both placements.
        for (path, root_source, target) in [
            ("src/lib.rs", library, "custom_a/src/lib.rs"),
            ("src/main.rs", binary, "custom_b/src/lib.rs"),
        ] {
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path() == std::path::Path::new(path))
                .unwrap();
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                root_source,
                root_source.rfind("println!").unwrap(),
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: target.into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            );
        }
        let proof_file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path() == std::path::Path::new("src/proof_control.rs"))
            .unwrap();
        let expected_workspace_std = fixture_macro_identity(
            temp.path(),
            Identity::SourceDefinition {
                source_oid: git2::Oid::zero(),
                file: "std/src/lib.rs".into(),
                declaration: SourceDeclarationId::new(0),
            },
        );
        // #14956: `standard` is an indexed workspace crate (`std/src/lib.rs`), so both
        // placements agree on its exact `SourceDefinition` without certifying `Standard`.
        assert_macro_identity_and_dispatch(
            &analyzer,
            &proof_file,
            proof_control,
            proof_control.rfind("println!").unwrap(),
            expected_workspace_std.clone(),
            DefinitionLookupStatus::Resolved,
        );
        let file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path() == std::path::Path::new("src/shared.rs"))
            .unwrap();
        let (identities, answer) = macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.rfind("println!").unwrap(),
        );
        if !identities
            .iter()
            .all(|identity| matches!(identity, Identity::Unknown(Unknown::Ambiguous)))
            || answer.status != Some(DefinitionLookupStatus::Ambiguous)
            || !answer.targets.is_empty()
            || answer.exact_external_call.is_some()
        {
            failures.push(format!("shared-local-glob: {identities:?}, {answer:?}"));
        }
        let shared_named_file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path() == std::path::Path::new("src/shared_named.rs"))
            .unwrap();
        let (identities, answer) = macro_identity_and_dispatch(
            &analyzer,
            &shared_named_file,
            shared_named,
            shared_named.rfind("println!").unwrap(),
        );
        if !identities
            .iter()
            .all(|identity| identity == &expected_workspace_std)
            || answer.status != Some(DefinitionLookupStatus::Resolved)
            || answer.targets.len() != 1
            || answer.exact_external_call.is_some()
        {
            failures.push(format!(
                "shared-local-named-standard: {identities:?}, {answer:?}"
            ));
        }
        assert!(
            failures.is_empty(),
            "block-local glob precedence: {failures:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#14620: published_macro_identity accepted a published std endpoint without checking binding completeness"
    )]
    fn open_published_facade_macro_bindings_fail_closed() {
        use super::super::call_conversion::CALL_ARGUMENT_CONVERSION_PROVER;
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            CallArgumentConversionProver, CallConversionCache, ConversionSyntax,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, resolve_definition_batch_with_source,
        };
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let manifest = format!(
            "{MANIFEST}[dependencies]\nstd={{path=\"std\"}}\nindexed={{package=\"std\",path=\"std\"}}\nfirst={{package=\"std\",path=\"std1\"}}\nsecond={{package=\"std\",path=\"std2\"}}\nfacade_dep={{path=\"facade_dep\"}}\nclosed_facade_dep={{path=\"closed_facade_dep\"}}\next=\"1.0\"\n[workspace]\nexclude=[\"std\",\"std1\",\"std2\",\"facade_dep\",\"closed_facade_dep\"]\n"
        );
        let std_manifest = "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let std_macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        let facade_dep_manifest = "[package]\nname=\"facade_dep\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"../std\"}\next=\"1.0\"\n";
        let facade_dep_src = "pub use std::*; pub use ext::*;";
        // Closed macro-use provider uses Cargo-renamed indexed std independently of #15419.
        let closed_facade_dep_manifest = "[package]\nname=\"closed_facade_dep\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nindexed={package=\"std\",path=\"../std\"}\n";
        let closed_facade_dep_src = "pub use indexed::*;";
        let mut failures = Vec::new();
        for (label, source, expect_kind, check_get_def_incomplete) in [
            (
                "qualified-open-facade",
                "mod facade { pub use std::*; pub use ext::*; } pub fn run(x: i32) { crate::facade::println!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "named-import-open-facade",
                "mod facade { pub use std::*; pub use ext::*; } use crate::facade::println; pub fn run(x: i32) { println!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "block-local-named-import-open-facade",
                "mod facade { pub use std::*; pub use ext::*; } pub fn run(x: i32) { use crate::facade::println; println!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "aliased-named-import-open-facade",
                "mod facade { pub use std::*; pub use ext::*; } use crate::facade::println as eprintln; pub fn run(x: i32) { eprintln!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "block-local-alias-named-import-open-facade",
                "mod facade { pub use std::*; pub use ext::*; } pub fn run(x: i32) { use crate::facade as f; use f::println; println!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "chained-open-facade",
                "mod inner { pub use std::*; pub use ext::*; } mod outer { pub use crate::inner::println; } pub fn run(x: i32) { crate::outer::println!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "body-local-glob-open-facade",
                "mod facade { pub use std::*; pub use ext::*; } pub fn run(x: i32) { use crate::facade::*; println!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "module-scope-glob-open-facade",
                "mod facade { pub use std::*; pub use ext::*; } use crate::facade::*; pub fn run(x: i32) { println!(\"{}\", x); }",
                "unknown",
                true,
            ),
            (
                "macro-use-open-provider-submodule",
                "#[macro_use] extern crate facade_dep; mod child { pub fn run(x: i32) { println!(\"{}\", x); } }",
                "unknown",
                false,
            ),
            (
                "macro-use-indexed-std-plus-unindexed-ext",
                "#[macro_use] extern crate std; #[macro_use] extern crate ext; mod child { pub fn run(x: i32) { println!(\"{}\", x); } }",
                "unknown",
                false,
            ),
            (
                "module-glob-closed-with-unindexed-macro-use",
                "#[macro_use] extern crate ext; mod facade { pub use indexed::*; } mod child { use crate::facade::*; pub fn run(x: i32) { println!(\"{}\", x); } }",
                "unknown",
                false,
            ),
            (
                // Closed controls use `indexed` (`package = "std"`) independently of #15419.
                "control-closed-qualified-facade",
                "mod facade { pub use indexed::println; } pub fn run(x: i32) { crate::facade::println!(\"{}\", x); }",
                "source-no-getdef",
                false,
            ),
            (
                "control-closed-named-import-facade",
                "mod facade { pub use indexed::println; } use crate::facade::println; pub fn run(x: i32) { println!(\"{}\", x); }",
                "source",
                false,
            ),
            (
                "control-closed-module-glob-facade",
                "mod facade { pub use indexed::*; } use crate::facade::*; pub fn run(x: i32) { println!(\"{}\", x); }",
                "source",
                false,
            ),
            (
                "control-closed-macro-use-provider-submodule",
                "#[macro_use] extern crate closed_facade_dep; mod child { pub fn run(x: i32) { println!(\"{}\", x); } }",
                "source",
                false,
            ),
            (
                "control-ambiguous-known-endpoints-alongside-open-glob",
                "mod facade { pub use first::*; pub use second::*; pub use ext::*; } pub fn run(x: i32) { crate::facade::println!(\"{}\", x); }",
                "ambiguous",
                true,
            ),
        ] {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", source),
                ("std/Cargo.toml", std_manifest),
                ("std/src/lib.rs", std_macros),
                (
                    "std1/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"1.0.0\"\nedition=\"2021\"\n",
                ),
                ("std1/src/lib.rs", std_macros),
                (
                    "std2/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"2.0.0\"\nedition=\"2021\"\n",
                ),
                ("std2/src/lib.rs", std_macros),
                ("facade_dep/Cargo.toml", facade_dep_manifest),
                ("facade_dep/src/lib.rs", facade_dep_src),
                ("closed_facade_dep/Cargo.toml", closed_facade_dep_manifest),
                ("closed_facade_dep/src/lib.rs", closed_facade_dep_src),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let (macro_name, invocation_start) = if let Some(pos) = source.rfind("eprintln!") {
                ("eprintln", pos)
            } else {
                ("println", source.rfind("println!").unwrap())
            };
            let (identities, answer) =
                macro_identity_and_dispatch(&analyzer, &file, source, invocation_start);

            // Real consumer #1: get_definition at the macro name token.
            let def_outcome = resolve_definition_batch_with_source(
                &analyzer,
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(invocation_start),
                    end_byte: Some(invocation_start + macro_name.len()),
                }],
                file.clone(),
                std::sync::Arc::from(source),
            )
            .pop()
            .expect("single get_definition outcome");

            // Real consumer #2: call_conversion prover on the formatted operand `x`.
            let cache = CallConversionCache::default();
            let parsed = cache.source(&analyzer, &file).unwrap();
            let operand_byte = source.rfind(", x)").unwrap() + 2;
            let tree = parsed
                .tree_for_range(operand_byte, operand_byte + 1)
                .unwrap();
            let operand = tree
                .root_node()
                .named_descendant_for_byte_range(operand_byte, operand_byte + 1)
                .unwrap();
            let may_run = CALL_ARGUMENT_CONVERSION_PROVER.unknown_conversion_may_run_user_code(
                &analyzer,
                &cache,
                Some(ConversionSyntax {
                    file: &file,
                    node: operand,
                    source,
                }),
                None,
                None,
            );

            let ok = match expect_kind {
                "unknown" => {
                    identities.iter().all(|id| {
                        matches!(id, Identity::Unknown(reason) if !matches!(reason, Unknown::Ambiguous))
                    }) && answer.status == Some(DefinitionLookupStatus::Incomplete)
                        && answer.targets.is_empty()
                        && answer.exact_external_call.is_none()
                        && (!check_get_def_incomplete
                            || def_outcome.status == DefinitionLookupStatus::Incomplete)
                        && may_run
                }
                "source" | "source-no-getdef" => {
                    // #14956: a closed facade over workspace `std` (or its Cargo
                    // rename `indexed`) has no sysroot provenance, so it certifies
                    // the exact `std/src/lib.rs` source declaration instead of
                    // `Standard`. #14620 completeness still governs the open cases.
                    let expected = fixture_macro_identity(
                        temp.path(),
                        Identity::SourceDefinition {
                            source_oid: git2::Oid::zero(),
                            file: "std/src/lib.rs".into(),
                            declaration: SourceDeclarationId::new(0),
                        },
                    );
                    identities.iter().all(|id| id == &expected)
                        && answer.status == Some(DefinitionLookupStatus::Resolved)
                        && matches!(
                            answer.targets.as_slice(),
                            [target]
                                if target.definition.source().rel_path()
                                    == std::path::Path::new("std/src/lib.rs")
                                    && target.proof == UsageProof::Proven
                        )
                        && answer.exact_external_call.is_none()
                        && (expect_kind == "source-no-getdef"
                            || def_outcome.status == DefinitionLookupStatus::Resolved)
                }
                "ambiguous" => {
                    identities
                        .iter()
                        .all(|id| *id == Identity::Unknown(Unknown::Ambiguous))
                        && answer.status == Some(DefinitionLookupStatus::Ambiguous)
                        && answer.targets.is_empty()
                        && answer.exact_external_call.is_none()
                        && def_outcome.status == DefinitionLookupStatus::Incomplete
                        && may_run
                }
                _ => unreachable!(),
            };
            if !ok {
                failures.push(format!(
                    "{label} (expected {expect_kind}): identities={identities:?}, dispatch={answer:?}, get_definition={def_outcome:?}, may_run={may_run}"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "#14620 facade checks failed: {failures:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#15491: block-local macro alias shadowing a module-scope alias bypassed completeness and currency checks"
    )]
    fn block_local_alias_shadowing_macro_completeness() {
        use super::super::call_conversion::CALL_ARGUMENT_CONVERSION_PROVER;
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            CallArgumentConversionProver, CallConversionCache, ConversionSyntax,
        };
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let manifest = format!(
            "{MANIFEST}[dependencies]\nstd={{path=\"std\"}}\nindexed={{package=\"std\",path=\"std\"}}\nfacade_dep={{path=\"facade_dep\"}}\next=\"1.0\"\n[workspace]\nexclude=[\"std\",\"facade_dep\"]\n"
        );
        let std_manifest = "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let std_macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        let facade_dep_manifest = "[package]\nname=\"facade_dep\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nindexed={package=\"std\",path=\"../std\"}\next=\"1.0\"\n";
        let facade_dep_src = "pub use indexed::*; pub use ext::*;";
        let mut failures = Vec::new();
        for (label, source, expect_kind) in [
            (
                "module-closed-shadowed-by-block-open-alias",
                "mod closed { pub use indexed::println; } mod open { pub use indexed::*; pub use ext::*; } use crate::closed as f; pub fn run(x: i32) { use crate::open as f; use f::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-closed-shadowed-by-block-open-multi-segment",
                "mod closed { pub mod sub { pub use indexed::println; } } mod open { pub mod sub { pub use indexed::*; pub use ext::*; } } use crate::closed as f; pub fn run(x: i32) { use crate::open as f; use f::sub::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-closed-shadowed-by-block-glob-alias",
                "mod closed { pub use indexed::println; } mod open { pub use indexed::*; pub use ext::*; } mod open_holder { pub use crate::open as f; } use crate::closed as f; pub fn run(x: i32) { use crate::open_holder::*; use f::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-closed-shadowed-by-block-cross-crate-open-facade",
                "mod closed { pub use indexed::println; } mod dep_holder { pub use facade_dep as dep; } use crate::closed as f; pub fn run(x: i32) { use crate::dep_holder::dep as f; use f::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-closed-shadowed-by-block-extern-prelude-open-facade",
                "mod closed { pub use indexed::println; } use crate::closed as f; pub fn run(x: i32) { use facade_dep as f; use f::println; println!(\"{}\", x); }",
                "unknown-or-ambiguous",
            ),
            (
                "outer-block-closed-shadowed-by-inner-block-open",
                "mod closed { pub use indexed::println; } mod open { pub use indexed::*; pub use ext::*; } pub fn run(x: i32) { use crate::closed as f; { use crate::open as f; use f::println; println!(\"{}\", x); } }",
                "unknown",
            ),
            (
                "module-closed-shadowed-by-block-open-glob-present",
                "mod closed { pub use indexed::println; } mod open { pub use indexed::*; pub use ext::*; } use crate::closed as f; pub fn run(x: i32) { use crate::open as f; use f::*; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-closed-shadowed-by-block-open-glob-absent",
                "mod closed { pub use indexed::println; } mod open { pub use ext::*; } use crate::closed as f; pub fn run(x: i32) { use crate::open as f; use f::*; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "value-only-block-fn-does-not-shadow-open-module-alias",
                "mod open { pub use indexed::*; pub use ext::*; } use crate::open as f; pub fn run(x: i32) { fn f() {} use f::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-closed-shadowed-by-inline-block-mod",
                "mod closed { pub use indexed::println; } mod open { pub use indexed::*; pub use ext::*; } use crate::closed as f; pub fn run(x: i32) { mod f { pub use crate::open::println; } use f::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "block-closed-alias-beside-cfg-unknown-competing-local-import",
                "mod closed { pub use indexed::println; } mod other { #[macro_export] macro_rules! other_println { ($($t:tt)*) => {} } pub use crate::other_println as println; } pub fn run(x: i32) { use crate::closed as f; use f::println; #[cfg(unknown_cfg)] use crate::other::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "block-closed-alias-beside-unindexed-competing-local-import",
                "mod closed { pub use indexed::println; } pub fn run(x: i32) { use crate::closed as f; use f::println; use ext::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "block-indexed-std-beside-cfg-unknown-competing-local-import",
                "mod other { #[macro_export] macro_rules! other_println { ($($t:tt)*) => {} } pub use crate::other_println as println; } pub fn run(x: i32) { use std::println; #[cfg(unknown_cfg)] use crate::other::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "block-indexed-std-beside-unindexed-competing-local-import",
                "pub fn run(x: i32) { use std::println; use ext::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "block-indexed-std-beside-unindexed-core-competing-import",
                "pub fn run(x: i32) { use std::println; use core::println; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "control-block-closed-alias-beside-cfg-disabled-unindexed-alias",
                "mod closed { pub use indexed::println; } pub fn run(x: i32) { use crate::closed as f; #[cfg(any())] use ext::sub as f; use f::println; println!(\"{}\", x); }",
                "source",
            ),
            (
                "control-deep-acyclic-local-alias-chain",
                "mod closed { pub use indexed::println; } mod m0 { pub use crate::closed as next; } mod m1 { pub use crate::m0 as next; } mod m2 { pub use crate::m1 as next; } mod m3 { pub use crate::m2 as next; } pub fn run(x: i32) { use crate::m3 as a3; use a3::next as a2; use a2::next as a1; use a1::next as a0; use a0::next as f; use f::println; println!(\"{}\", x); }",
                "source",
            ),
            (
                "control-module-open-shadowed-by-block-closed-alias",
                "mod closed { pub use indexed::println; } mod open { pub use indexed::*; pub use ext::*; } use crate::open as f; pub fn run(x: i32) { use crate::closed as f; use f::println; println!(\"{}\", x); }",
                "source",
            ),
            (
                "control-module-unindexed-shadowed-by-block-closed-alias",
                "mod closed { pub use indexed::println; } use ext as f; pub fn run(x: i32) { use crate::closed as f; use f::println; println!(\"{}\", x); }",
                "source",
            ),
            (
                "control-module-unindexed-shadowed-by-block-closed-glob",
                "mod closed { pub use indexed::println; } use ext as f; pub fn run(x: i32) { use crate::closed as f; use f::*; println!(\"{}\", x); }",
                "source",
            ),
            (
                "control-nested-closed-block-shadow",
                "mod c1 { pub use indexed::println; } mod c2 { pub use indexed::println; } pub fn run(x: i32) { use crate::c1 as f; { use crate::c2 as f; use f::println; println!(\"{}\", x); } }",
                "source",
            ),
            (
                "control-value-only-block-fn-does-not-shadow-closed-module-alias",
                "mod closed { pub use indexed::println; } use crate::closed as f; pub fn run(x: i32) { fn f() {} use f::println; println!(\"{}\", x); }",
                "source",
            ),
        ] {
            // The fixture's indexed crate named std has no sysroot prelude.
            let source = if expect_kind == "source" {
                format!("#![no_std] {source}")
            } else {
                source.to_owned()
            };
            let source = source.as_str();
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", source),
                ("std/Cargo.toml", std_manifest),
                ("std/src/lib.rs", std_macros),
                ("facade_dep/Cargo.toml", facade_dep_manifest),
                ("facade_dep/src/lib.rs", facade_dep_src),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let invocation_start = source.rfind("println!").unwrap();
            let (identities, answer) =
                macro_identity_and_dispatch(&analyzer, &file, source, invocation_start);
            let cache = CallConversionCache::default();
            let parsed = cache.source(&analyzer, &file).unwrap();
            let operand_byte = source.rfind(", x)").unwrap() + 2;
            let tree = parsed
                .tree_for_range(operand_byte, operand_byte + 1)
                .unwrap();
            let operand = tree
                .root_node()
                .named_descendant_for_byte_range(operand_byte, operand_byte + 1)
                .unwrap();
            let may_run = CALL_ARGUMENT_CONVERSION_PROVER.unknown_conversion_may_run_user_code(
                &analyzer,
                &cache,
                Some(ConversionSyntax {
                    file: &file,
                    node: operand,
                    source,
                }),
                None,
                None,
            );
            let ok = match expect_kind {
                "unknown" => {
                    identities.iter().all(|id| {
                        matches!(id, Identity::Unknown(reason) if !matches!(reason, Unknown::Ambiguous))
                    }) && answer.status == Some(DefinitionLookupStatus::Incomplete)
                        && answer.targets.is_empty()
                        && answer.exact_external_call.is_none()
                        && may_run
                }
                "unknown-or-ambiguous" => {
                    identities
                        .iter()
                        .all(|id| matches!(id, Identity::Unknown(_)))
                        && matches!(
                            answer.status,
                            Some(
                                DefinitionLookupStatus::Incomplete
                                    | DefinitionLookupStatus::Ambiguous
                            )
                        )
                        && answer.targets.is_empty()
                        && answer.exact_external_call.is_none()
                        && may_run
                }
                "source" => {
                    let expected = fixture_macro_identity(
                        file.root(),
                        Identity::SourceDefinition {
                            source_oid: git2::Oid::zero(),
                            file: "std/src/lib.rs".into(),
                            declaration: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(0),
                        },
                    );
                    identities.iter().all(|id| *id == expected)
                        && answer.status == Some(DefinitionLookupStatus::Resolved)
                        && matches!(answer.targets.as_slice(), [target]
                            if target.definition.source().rel_path() == std::path::Path::new("std/src/lib.rs")
                                && target.definition.is_macro()
                                && target.proof == UsageProof::Proven)
                        && answer.exact_external_call.is_none()
                        && may_run
                }
                _ => unreachable!(),
            };
            if !ok {
                failures.push(format!(
                    "{label} (expected {expect_kind}): identities={identities:?}, dispatch={answer:?}, may_run={may_run}"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "#15491 block-local alias checks failed: {failures:#?}"
        );
    }

    fn assert_unqualified_macro_lexical_scope_cases(cases: &[(&str, &str, &str)]) {
        use super::super::call_conversion::CALL_ARGUMENT_CONVERSION_PROVER;
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            CallArgumentConversionProver, CallConversionCache, ConversionSyntax,
        };
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
            StandardMacroOwner as Owner,
        };
        let manifest = format!(
            "{MANIFEST}[dependencies]\nindexed={{package=\"std\",path=\"std\"}}\ncustom={{path=\"custom\"}}\next=\"1.0\"\n[workspace]\nexclude=[\"std\",\"custom\"]\n"
        );
        let std_manifest = "[package]\nname=\"std\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let std_macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        let custom_manifest = "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let custom_macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        let mut failures = Vec::new();
        for &(label, source, expect_kind) in cases {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", source),
                ("std/Cargo.toml", std_manifest),
                ("std/src/lib.rs", std_macros),
                ("custom/Cargo.toml", custom_manifest),
                ("custom/src/lib.rs", custom_macros),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let invocation_start = source.rfind("println!").unwrap();
            let (identities, answer) =
                macro_identity_and_dispatch(&analyzer, &file, source, invocation_start);
            let cache = CallConversionCache::default();
            let parsed = cache.source(&analyzer, &file).unwrap();
            let operand_byte = source.rfind(", x)").unwrap() + 2;
            let tree = parsed
                .tree_for_range(operand_byte, operand_byte + 1)
                .unwrap();
            let operand = tree
                .root_node()
                .named_descendant_for_byte_range(operand_byte, operand_byte + 1)
                .unwrap();
            let may_run = CALL_ARGUMENT_CONVERSION_PROVER.unknown_conversion_may_run_user_code(
                &analyzer,
                &cache,
                Some(ConversionSyntax {
                    file: &file,
                    node: operand,
                    source,
                }),
                None,
                None,
            );
            let ok = match expect_kind {
                "unknown" => {
                    identities.iter().all(|id| {
                        matches!(id, Identity::Unknown(reason) if !matches!(reason, Unknown::Ambiguous))
                    }) && answer.status == Some(DefinitionLookupStatus::Incomplete)
                        && answer.targets.is_empty()
                        && answer.exact_external_call.is_none()
                        && may_run
                }
                "ambiguous" => {
                    identities
                        .iter()
                        .all(|id| matches!(id, Identity::Unknown(Unknown::Ambiguous)))
                        && answer.status == Some(DefinitionLookupStatus::Ambiguous)
                        && answer.targets.is_empty()
                        && answer.exact_external_call.is_none()
                        && may_run
                }
                "local" => {
                    identities.iter().all(|id| {
                        matches!(id, Identity::SourceDefinition { file, .. } if file == std::path::Path::new("src/lib.rs"))
                    }) && answer.status == Some(DefinitionLookupStatus::Resolved)
                        && answer.exact_external_call.is_none()
                        && answer.targets.len() == 1
                        && answer.targets[0].definition.source().rel_path()
                            == std::path::Path::new("src/lib.rs")
                        && answer.targets[0].definition.is_macro()
                        && answer.targets[0].proof == UsageProof::Proven
                        && may_run
                }
                "custom" => {
                    identities.iter().all(|id| {
                        matches!(id, Identity::SourceDefinition { file, .. } if file == std::path::Path::new("custom/src/lib.rs"))
                    }) && answer.status == Some(DefinitionLookupStatus::Resolved)
                        && answer.exact_external_call.is_none()
                        && answer.targets.len() == 1
                        && answer.targets[0].definition.source().rel_path()
                            == std::path::Path::new("custom/src/lib.rs")
                        && answer.targets[0].proof == UsageProof::Proven
                        && may_run
                }
                "indexed" => {
                    identities.iter().all(|id| matches!(id, Identity::SourceDefinition { file, .. } if file == std::path::Path::new("std/src/lib.rs")))
                        && answer.status == Some(DefinitionLookupStatus::Resolved)
                        && answer.targets.len() == 1 && answer.targets[0].proof == UsageProof::Proven
                        && answer.exact_external_call.is_none() && may_run
                }
                "standard" => {
                    identities.iter().all(|id| {
                        *id == Identity::Standard {
                            owner: Owner::Std,
                            member: "println".into(),
                        }
                    }) && answer.status == Some(DefinitionLookupStatus::Resolved)
                        && answer.targets.is_empty()
                        && answer.exact_external_call.is_some()
                }
                _ => unreachable!(),
            };
            if !ok {
                failures.push(format!(
                    "{label} (expected {expect_kind}): identities={identities:?}, dispatch={answer:?}, may_run={may_run}"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "#15550 unqualified macro lexical scope checks failed: {failures:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#15550: unqualified macro resolution walks lexical scopes innermost-to-outermost with named-before-glob per scope and rustc GlobVsOuter ambiguity checking against outer bindings and implicit prelude"
    )]
    fn unqualified_macro_lexical_scope_order_inner_shadows_outer() {
        assert_unqualified_macro_lexical_scope_cases(&[
            (
                "control-implicit-sysroot-prelude",
                "pub fn run(x: i32) { println!(\"{}\", x); }",
                "standard",
            ),
            (
                "module-named-shadowed-by-block-open-glob",
                "mod open { pub use ext::*; } use indexed::println; pub fn run(x: i32) { use crate::open::*; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-named-glob-vs-outer-block-custom-glob",
                "use indexed::println; pub fn run(x: i32) { use custom::*; println!(\"{}\", x); }",
                "ambiguous",
            ),
            (
                "outer-block-named-shadowed-by-inner-block-open-glob",
                "mod open { pub use ext::*; } pub fn run(x: i32) { use indexed::println; { use crate::open::*; println!(\"{}\", x); } }",
                "unknown",
            ),
            (
                "outer-block-named-glob-vs-outer-inner-block-custom-glob",
                "pub fn run(x: i32) { use indexed::println; { use custom::*; println!(\"{}\", x); } }",
                "ambiguous",
            ),
            (
                "module-named-shadowed-by-block-cfg-unknown-glob",
                "use indexed::println; pub fn run(x: i32) { #[cfg(unknown_cfg)] use custom::*; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "module-named-shadowed-by-block-named-custom",
                "use indexed::println; pub fn run(x: i32) { use custom::println; println!(\"{}\", x); }",
                "custom",
            ),
            (
                "module-custom-named-shadowed-by-block-named-standard",
                "use custom::println; pub fn run(x: i32) { use indexed::println; println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "outer-block-named-shadowed-by-inner-block-named-custom",
                "pub fn run(x: i32) { use indexed::println; { use custom::println; println!(\"{}\", x); } }",
                "custom",
            ),
            (
                "outer-block-glob-vs-outer-inner-block-custom-glob",
                "pub fn run(x: i32) { use indexed::*; { use custom::*; println!(\"{}\", x); } }",
                "ambiguous",
            ),
            (
                "outer-block-open-glob-may-shadow-inner-relative-glob-prefix",
                "mod open { pub use ext::*; } pub fn run(x: i32) { use crate::open::*; { use custom::*; println!(\"{}\", x); } }",
                "unknown",
            ),
            (
                "outer-block-open-glob-blocks-inner-block-absolute-custom-glob",
                "mod open { pub use ext::*; } pub fn run(x: i32) { use crate::open::*; { use ::custom::*; println!(\"{}\", x); } }",
                "unknown",
            ),
            (
                "outer-block-open-glob-shadowed-by-inner-block-absolute-custom-named",
                "mod open { pub use ext::*; } pub fn run(x: i32) { use crate::open::*; { use ::custom::println; println!(\"{}\", x); } }",
                "custom",
            ),
            (
                "inner-block-custom-glob-vs-implicit-std-prelude",
                "pub fn run(x: i32) { use custom::*; println!(\"{}\", x); }",
                "ambiguous",
            ),
            (
                "inner-block-custom-glob-under-no-std",
                "#![no_std] pub fn run(x: i32) { use custom::*; println!(\"{}\", x); }",
                "custom",
            ),
            (
                "outer-named-other-mid-named-custom-inner-glob-custom-under-no-std",
                "#![no_std] use indexed::println; pub fn run(x: i32) { use custom::println; { use custom::*; println!(\"{}\", x); } }",
                "ambiguous",
            ),
        ]);
    }

    #[test]
    #[hardwon(
        "#15550: unqualified macro lexical scope walk preserves closed-absent glob fallthrough, value-only named import non-shadowing, same-definition GlobVsOuter agreement, same-scope named-over-glob precedence, and same-scope ambiguity"
    )]
    fn unqualified_macro_lexical_scope_order_precedence_controls() {
        assert_unqualified_macro_lexical_scope_cases(&[
            // Review of the #15799 port: rustc accepts agreement and rejects disagreement.
            (
                "textual-and-inner-glob-outrank-macro-use-prelude",
                "#[macro_use] extern crate custom; #[macro_use] mod defs { macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println; } mod facade { pub(crate) use crate::defs::println; } pub fn run(x: i32) { use crate::facade::*; println!(\"{}\", x); }",
                "local",
            ),
            (
                "textual-and-inner-glob-conflict-with-outer-module-named",
                "#[macro_use] mod defs { macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println; } mod facade { pub(crate) use crate::defs::println; } use custom::println; pub fn run(x: i32) { use crate::facade::*; println!(\"{}\", x); }",
                "ambiguous",
            ),
            (
                "textual-and-inner-glob-conflict-with-outer-module-glob",
                "#[macro_use] mod defs { macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println; } mod facade { pub(crate) use crate::defs::println; } use custom::*; pub fn run(x: i32) { use crate::facade::*; println!(\"{}\", x); }",
                "ambiguous",
            ),
            (
                "textual-and-inner-glob-conflict-with-outer-block-named",
                "#[macro_use] mod defs { macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println; } mod facade { pub(crate) use crate::defs::println; } pub fn run(x: i32) { use custom::println; { use crate::facade::*; println!(\"{}\", x); } }",
                "ambiguous",
            ),
            (
                "textual-and-inner-glob-conflict-with-outer-block-glob",
                "#[macro_use] mod defs { macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println; } mod facade { pub(crate) use crate::defs::println; } pub fn run(x: i32) { use custom::*; { use crate::facade::*; println!(\"{}\", x); } }",
                "ambiguous",
            ),
            (
                "textual-macro-and-inner-glob-same-definition-with-prelude",
                "#[macro_use] mod defs { macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println; } mod facade { pub(crate) use crate::defs::println; } pub fn run(x: i32) { use crate::facade::*; println!(\"{}\", x); }",
                "local",
            ),
            (
                "textual-macro-and-inner-glob-different-definitions-with-prelude",
                "#[macro_use] mod defs { macro_rules! println { ($($t:tt)*) => {} } } pub fn run(x: i32) { use custom::*; println!(\"{}\", x); }",
                "ambiguous",
            ),
            (
                "inner-block-value-named-beside-inner-open-glob",
                "mod vals { pub fn println() {} } mod open { pub use ext::*; } use indexed::println; pub fn run(x: i32) { use crate::vals::println; use crate::open::*; println!(\"{}\", x); }",
                "unknown",
            ),
            (
                "control-inner-block-value-named-does-not-shadow-outer-macro",
                "mod vals { pub fn println() {} } use indexed::println; pub fn run(x: i32) { use crate::vals::println; println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "control-same-block-value-named-beside-standard-named",
                "mod vals { pub fn println() {} } pub fn run(x: i32) { use crate::vals::println; use indexed::println; println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "control-outer-named-same-as-inner-glob-standard",
                "#![no_std] use indexed::println; pub fn run(x: i32) { use indexed::*; println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "control-no-std-outer-named-same-as-inner-glob-custom",
                "#![no_std] use custom::println; pub fn run(x: i32) { use custom::*; println!(\"{}\", x); }",
                "custom",
            ),
            (
                "control-module-named-past-block-closed-absent-glob",
                "mod empty {} use indexed::println; pub fn run(x: i32) { use crate::empty::*; println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "control-outer-block-named-past-inner-closed-absent-glob",
                "mod empty {} pub fn run(x: i32) { use indexed::println; { use crate::empty::*; println!(\"{}\", x); } }",
                "indexed",
            ),
            (
                "control-module-named-past-block-cfg-disabled-glob",
                "use indexed::println; pub fn run(x: i32) { #[cfg(any())] use custom::*; println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "control-outer-block-named-past-inner-cfg-disabled-open-glob",
                "mod open { pub use ext::*; } pub fn run(x: i32) { use indexed::println; { #[cfg(any())] use crate::open::*; println!(\"{}\", x); } }",
                "indexed",
            ),
            (
                "control-same-block-named-beats-custom-glob",
                "pub fn run(x: i32) { use custom::*; use indexed::println; println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "control-same-module-named-beats-custom-glob",
                "use custom::*; use indexed::println; pub fn run(x: i32) { println!(\"{}\", x); }",
                "indexed",
            ),
            (
                "control-same-block-competing-globs-ambiguous",
                "pub fn run(x: i32) { use custom::*; use indexed::*; println!(\"{}\", x); }",
                "ambiguous",
            ),
            (
                "control-same-block-competing-named-ambiguous",
                "pub fn run(x: i32) { use custom::println; use indexed::println; println!(\"{}\", x); }",
                "ambiguous",
            ),
        ]);
    }

    #[test]
    #[hardwon(
        "#16122: built-in macro bindings survive no_implicit_prelude and conflict with a block glob"
    )]
    fn implicit_macro_prelude_glob_tiers() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
            SelectedResolutionOperationOpenOutcome, SelectedResolutionOperationOutcome,
        };
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use brokk_bifrost_rust::graph_support::{RustFactSource, RustSource};
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, StandardMacroIdentity as Identity,
            StandardMacroIdentityUnknown as Unknown, StandardMacroInvocation,
        };
        let manifest = format!(
            "{MANIFEST}[dependencies]\ncustom={{path=\"custom\"}}\next=\"1\"\n[workspace]\nexclude=[\"custom\"]\n"
        );
        let custom_manifest = "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        for (member, environment, expected) in [
            ("println", "outer", "glob"),
            ("todo", "outer", "glob"),
            ("format_args", "outer", "ambiguous"),
            ("panic", "outer", "ambiguous"),
            ("assert", "outer", "ambiguous"),
            ("unreachable", "outer", "ambiguous"),
            ("cfg", "outer", "ambiguous"),
            ("env", "outer", "ambiguous"),
            ("println", "inner", "glob"),
            ("todo", "nested", "glob"),
            ("println", "raw", "glob"),
            ("println", "conditional", "unknown"),
            ("println", "root_no_std_conditional", "unknown"),
            ("println", "root_unrelated", "ambiguous"),
            ("println", "root_nested", "ambiguous"),
            ("println", "root_nested_child", "glob"),
            ("println", "root_conditional", "unknown"),
            ("format_args", "no_core", "glob"),
            ("assert", "no_core", "glob"),
            ("format_args_nl", "macro_use", "unknown"),
            ("assert_matches", "macro_use", "unknown"),
            ("println", "outer_open", "unknown"),
        ] {
            let custom = format!("#[macro_export] macro_rules! {member} {{ ($($t:tt)*) => {{}} }}");
            let body = format!("pub fn run() {{ use crate::facade::*; {member}!(); }}");
            let prefix = if environment.starts_with("root_") {
                "mod facade { macro_rules! println { ($($t:tt)*) => {} } pub(crate) use println; }"
            } else {
                "mod facade { pub use custom::*; }"
            };
            let source = match environment {
                "outer" => format!("{prefix} #[no_implicit_prelude] mod m {{ {body} }}"),
                "inner" => format!("{prefix} mod m {{ #![no_implicit_prelude] {body} }}"),
                "nested" => {
                    format!("{prefix} #[no_implicit_prelude] mod m {{ mod child {{ {body} }} }}")
                }
                "raw" => format!("{prefix} #[r#no_implicit_prelude] mod m {{ {body} }}"),
                "conditional" => {
                    format!("{prefix} #[cfg_attr(unknown, no_implicit_prelude)] mod m {{ {body} }}")
                }
                "root_no_std_conditional" => {
                    format!("#![cfg_attr(feature = \"x\", no_std)] {prefix} {body}")
                }
                "root_unrelated" => format!("#![cfg_attr(test, allow(dead_code))] {prefix} {body}"),
                "root_nested" => format!(
                    "#![cfg_attr(all(), cfg_attr(all(), allow(dead_code)))] {prefix} {body}"
                ),
                "root_nested_child" => format!(
                    "#![cfg_attr(all(), cfg_attr(all(), allow(dead_code)))] {prefix} #[no_implicit_prelude] mod m {{ {body} }}"
                ),
                "root_conditional" => {
                    format!("#![cfg_attr(feature = \"x\", no_implicit_prelude)] {prefix} {body}")
                }
                "no_core" => format!("#![no_core] {prefix} {body}"),
                "macro_use" => format!("#[macro_use] extern crate std; {prefix} {body}"),
                "outer_open" => format!("#![no_std] use ext::*; {prefix} {body}"),
                _ => unreachable!(),
            };
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", source.as_str()),
                ("custom/Cargo.toml", custom_manifest),
                ("custom/src/lib.rs", custom.as_str()),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let byte = source.rfind(&format!("{member}!")).unwrap();
            let mut invocation = tree
                .root_node()
                .named_descendant_for_byte_range(byte, byte + 1)
                .unwrap();
            while invocation.kind() != "macro_invocation" {
                invocation = invocation.parent().unwrap();
            }
            let exported = ExportedMacroDefinitions::from_root(tree.root_node(), &source);
            let syntax = StandardMacroInvocation {
                tree: &tree,
                primary_tree: Some(&tree),
                lexical_caches: analyzer.lexical_caches(),
                token: Some(scope.token()),
                invocation,
                source: &source,
                exported: Some(&exported),
                lexical_context: invocation,
                enclosing_fragments: &[],
                import_inventories: &[],
            };
            let cancellation = CancellationToken::new();
            let factory = super::super::native_points::RustDefinitionOperationFactory::new(
                &analyzer,
                &cancellation,
            )
            .unwrap();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .unwrap()
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
                other => panic!("{other:?}"),
            };
            let _frame = factory.operation_read_frame(operation.as_ref()).unwrap();
            let SelectedResolutionOperationOutcome::Native(identity) = operation
                .standard_macro_identity(
                    file.rel_path(),
                    &syntax,
                    &cancellation,
                    &mut |_| true,
                    &mut |root, oid| {
                        analyzer.standard_macro_root_prelude(
                            scope.token(),
                            &ProjectFile::new(file.root(), root),
                            oid,
                        )
                    },
                    &mut || analyzer.missing_standard_macro_prelude_root(&file, &cancellation),
                )
                .unwrap()
            else {
                panic!("native identity required");
            };
            if environment == "root_nested_child" {
                let mut used = 0;
                let full = operation
                    .standard_macro_identity(
                        file.rel_path(),
                        &syntax,
                        &cancellation,
                        &mut |n| {
                            used += n;
                            true
                        },
                        &mut |root, oid| {
                            analyzer.standard_macro_root_prelude(
                                scope.token(),
                                &ProjectFile::new(file.root(), root),
                                oid,
                            )
                        },
                        &mut || analyzer.missing_standard_macro_prelude_root(&file, &cancellation),
                    )
                    .unwrap();
                assert!(matches!(
                    full,
                    SelectedResolutionOperationOutcome::Native(Identity::SourceDefinition { .. })
                ));
                assert!(used > 1);
                let mut remaining = used - 1;
                let limited = operation
                    .standard_macro_identity(
                        file.rel_path(),
                        &syntax,
                        &cancellation,
                        &mut |n| {
                            if n > remaining {
                                false
                            } else {
                                remaining -= n;
                                true
                            }
                        },
                        &mut |root, oid| {
                            analyzer.standard_macro_root_prelude(
                                scope.token(),
                                &ProjectFile::new(file.root(), root),
                                oid,
                            )
                        },
                        &mut || analyzer.missing_standard_macro_prelude_root(&file, &cancellation),
                    )
                    .unwrap();
                assert!(
                    matches!(
                        limited,
                        SelectedResolutionOperationOutcome::Native(Identity::Unknown(_))
                    ),
                    "{limited:?}"
                );
            }
            drop(_frame);
            drop(operation);
            let inventory_identity =
                analyzer.selected_standard_macro_identity(&file, &syntax, &mut |_| true);
            assert_eq!(
                inventory_identity, identity,
                "inventory route {environment}/{member}"
            );
            match expected {
                "glob" => assert!(
                    matches!(identity, Identity::SourceDefinition { ref file, .. } if file == std::path::Path::new(if environment.starts_with("root_") { "src/lib.rs" } else { "custom/src/lib.rs" })),
                    "{environment}/{member}: {identity:?}"
                ),
                "ambiguous" => assert_eq!(
                    identity,
                    Identity::Unknown(Unknown::Ambiguous),
                    "{environment}/{member}"
                ),
                "unknown" => assert!(
                    matches!(identity, Identity::Unknown(ref reason) if *reason != Unknown::Ambiguous),
                    "{environment}/{member}: {identity:?}"
                ),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    #[hardwon(
        "#16122: an out-of-line child must inherit its declaring module's suppressed macro prelude"
    )]
    fn inventory_macro_glob_reads_out_of_line_ancestor() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity as Identity;
        let manifest = format!(
            "{MANIFEST}[dependencies]\ncustom={{path=\"custom\"}}\n[workspace]\nexclude=[\"custom\"]\n"
        );
        let custom_manifest = "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let custom = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        let source = "pub fn run() { use crate::facade::*; println!(); }";
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            (
                "src/lib.rs",
                "mod facade { pub use custom::*; } #[no_implicit_prelude] mod child;",
            ),
            ("src/child.rs", "mod grandchild;"),
            ("src/child/grandchild.rs", source),
            ("custom/Cargo.toml", custom_manifest),
            ("custom/src/lib.rs", custom),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/child/grandchild.rs");
        assert_macro_identity_and_dispatch(
            &analyzer,
            &file,
            source,
            source.find("println!").unwrap(),
            Identity::SourceDefinition {
                source_oid: git2::Oid::zero(),
                file: "custom/src/lib.rs".into(),
                declaration: SourceDeclarationId::new(0),
            },
            DefinitionLookupStatus::Resolved,
        );
    }

    #[test]
    #[hardwon("#16122: editing an ancestor module attribute must invalidate cached macro identity")]
    fn incremental_macro_prelude_tracks_out_of_line_ancestor() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let manifest = format!(
            "{MANIFEST}[dependencies]\ncustom={{path=\"custom\"}}\n[workspace]\nexclude=[\"custom\"]\n"
        );
        let custom_manifest = "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let custom = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        let child = "pub fn run() { use crate::facade::*; println!(); }";
        let make_project = |root: &str| {
            project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", root),
                ("src/child.rs", child),
                ("custom/Cargo.toml", custom_manifest),
                ("custom/src/lib.rs", custom),
            ])
        };
        let bare = "mod facade { pub use custom::*; } mod child;";
        let suppressed = "mod facade { pub use custom::*; } #[no_implicit_prelude] mod child;";
        let observe = |analyzer: &RustAnalyzer| {
            let file = exact_analyzed_file(analyzer, "src/child.rs");
            macro_identity_and_dispatch(analyzer, &file, child, child.find("println!").unwrap()).0
        };
        let (temp, _) = make_project(bare);
        let (_workspace, disk) = certified_analyzer(temp.path());
        assert!(
            observe(&disk)
                .iter()
                .all(|identity| *identity == Identity::Unknown(Unknown::Ambiguous))
        );
        // Chain the updates so removing suppression starts from the warm,
        // suppressed analyzer rather than the original snapshot.
        let mut warm = disk;
        for (root, is_glob) in [(suppressed, true), (bare, false)] {
            std::fs::write(temp.path().join("src/lib.rs"), root).unwrap();
            warm = warm.update_all();
            crate::analyzer::rust::test_support::prepare_rust_for_test(&warm);
            let observed = observe(&warm);
            let (cold_temp, _) = make_project(root);
            let (_cold_workspace, cold) = certified_analyzer(cold_temp.path());
            assert_eq!(observed, observe(&cold), "warm and fresh after {root}");
            if is_glob {
                assert!(observed.iter().all(|identity| matches!(identity, Identity::SourceDefinition { file, .. } if file == std::path::Path::new("custom/src/lib.rs"))));
            } else {
                assert!(
                    observed
                        .iter()
                        .all(|identity| *identity == Identity::Unknown(Unknown::Ambiguous))
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#15550: a child module block glob importing a custom core-prelude macro respects crate-root #![no_implicit_prelude] in #![no_std] crates instead of reporting spurious GlobVsOuter ambiguity"
    )]
    fn unqualified_macro_child_module_respects_root_no_implicit_prelude() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        let manifest = format!(
            "{MANIFEST}[dependencies]\ncustom={{path=\"custom\"}}\n[workspace]\nexclude=[\"custom\"]\n"
        );
        let custom_manifest = "[package]\nname=\"custom\"\nversion=\"0.0.0\"\nedition=\"2021\"\n";
        let custom_macros = "#[macro_export] macro_rules! write { ($($t:tt)*) => {} }";
        // Both cases use the same explicit crate binding so only the implicit
        // macro prelude changes whether the block glob is ambiguous.
        let child = "pub fn run(x: i32) { use crate::custom::*; write!(\"{}\", x); }";
        for (root_source, expected_identity, expected_status) in [
            (
                "#![no_std]\n#![no_implicit_prelude]\nextern crate custom;\nmod child;\n",
                Identity::SourceDefinition {
                    source_oid: git2::Oid::zero(),
                    file: "custom/src/lib.rs".into(),
                    declaration: SourceDeclarationId::new(0),
                },
                DefinitionLookupStatus::Resolved,
            ),
            (
                "#![no_std]\nextern crate custom;\nmod child;\n",
                Identity::Unknown(Unknown::Ambiguous),
                DefinitionLookupStatus::Ambiguous,
            ),
        ] {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest.as_str()),
                ("src/lib.rs", root_source),
                ("src/child.rs", child),
                ("custom/Cargo.toml", custom_manifest),
                ("custom/src/lib.rs", custom_macros),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/child.rs");
            assert_macro_identity_and_dispatch(
                &analyzer,
                &file,
                child,
                child.rfind("write!").unwrap(),
                expected_identity,
                expected_status,
            );
        }
    }
    #[test]
    #[hardwon(
        "#14956: pin the invariant that toolchain sysroot sources never enter Rust summaries or selected mounts"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer diagnostic invariant test inspecting Rust summaries and selected mounts"
    )]
    fn sysroot_sources_never_enter_rust_summaries_or_selected_mounts() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
        };
        use brokk_bifrost_core::cancellation::CancellationToken;

        let source = r#"
use std::string::String;
pub fn run(s: String) {
    println!("{s}");
    std::println!("{s}");
    core::assert!(true);
    let _ = alloc::vec![1_u8];
}
"#;
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", source),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        let summary_crates: Vec<String> = conn
            .prepare(
                "SELECT crate_name FROM rust_resolution_unit_summary_contexts ORDER BY crate_name",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            summary_crates,
            vec!["app".to_owned()],
            "toolchain sysroot crates must never enter rust_resolution_unit_summary_contexts"
        );
        let std_boundaries: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM resolution_unit_summary_dependencies d JOIN resolution_unit_summary_versions v USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND d.boundary='standard' AND EXISTS(SELECT 1 FROM resolution_unit_summary_versions mounted WHERE mounted.lang='rust' AND mounted.valid_until IS NULL AND mounted.unit_key=d.dependency_unit_key)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            std_boundaries, 0,
            "implicit stdlib has no mounted Rust summary"
        );
        drop(conn);

        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let rust_snapshot = snapshots.get("rust").expect("rust snapshot");
        let languages = [SelectedResolutionLanguage::new(
            "rust",
            brokk_bifrost_core::analyzer::Language::Rust,
        )];
        let cancellation = CancellationToken::default();
        let SelectedResolutionMountInventoryOutcome::Ready(inventory) = store
            .open_selected_resolution_mount_inventory(
                &rust_snapshot.workspace_id,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected mount inventory must be ready");
        };
        let mounts: Vec<String> = inventory
            .connection()
            .prepare("SELECT persisted_relative_path FROM temp.selected_resolution_mounts WHERE storage_language='rust' ORDER BY 1")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            mounts,
            vec!["src/lib.rs".to_owned()],
            "selected_resolution_mounts must contain only workspace Rust sources, never mounted sysroot files"
        );
    }

    #[test]
    #[hardwon(
        "#14956: std macro identity must require standard-library provenance and reject workspace or registry std crates"
    )]
    fn std_macro_identity_rejects_unproven_workspace_and_registry_std_crates() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroOwner as Owner,
        };

        let mut failures = Vec::new();

        // 1. Indexed workspace crate named `std` (#![no_std]) defining same-name `println!`:
        // must resolve to SourceDefinition, never Standard { Std, println }.
        for (label, source) in [
            (
                "self-no-std-bare",
                "#![no_std]\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }\npub fn run() { println!(\"hello\"); }",
            ),
            (
                "self-no-std-crate-path",
                "#![no_std]\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }\npub fn run() { crate::println!(\"hello\"); }",
            ),
            (
                "self-no-std-use",
                "#![no_std]\n#[macro_export] macro_rules! println { ($($t:tt)*) => {} }\nuse crate::println;\npub fn run() { println!(\"hello\"); }",
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("src/lib.rs", source),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let expected = Identity::SourceDefinition {
                file: "src/lib.rs".into(),
                source_oid: fixture_macro_source_oid(
                    temp.path(),
                    std::path::Path::new("src/lib.rs"),
                ),
                declaration: SourceDeclarationId::new(0),
            };
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
            );
            if identities.iter().any(|id| id != &expected)
                || answer.status != Some(DefinitionLookupStatus::Resolved)
                || answer.exact_external_call.is_some()
                || answer.targets.len() != 1
                || answer.targets[0].definition.source().rel_path()
                    != std::path::Path::new("src/lib.rs")
            {
                failures.push(format!("{label}: expected SourceDefinition, got identities={identities:?}, dispatch={answer:?}"));
            }
        }

        // 2. Path dependency `[dependencies] std = { path = "std" }` defining same-name `println!`:
        // every route through the indexed workspace `std` crate must resolve to SourceDefinition, never Standard.
        let std_macros = "#[macro_export] macro_rules! println { ($($t:tt)*) => {} }";
        for (label, source) in [
            (
                "path-dep-qualified",
                "pub fn run() { std::println!(\"hello\"); }",
            ),
            (
                "path-dep-absolute",
                "pub fn run() { ::std::println!(\"hello\"); }",
            ),
            (
                "path-dep-use",
                "use std::println; pub fn run() { println!(\"hello\"); }",
            ),
            (
                "path-dep-alias",
                "use std as s; pub fn run() { s::println!(\"hello\"); }",
            ),
            (
                "path-dep-macro-use",
                "#[macro_use] extern crate std; pub fn run() { println!(\"hello\"); }",
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
                ),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", std_macros),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let expected = Identity::SourceDefinition {
                file: "std/src/lib.rs".into(),
                source_oid: fixture_macro_source_oid(
                    temp.path(),
                    std::path::Path::new("std/src/lib.rs"),
                ),
                declaration: SourceDeclarationId::new(0),
            };
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
            );
            if identities.iter().any(|id| id != &expected)
                || answer.status != Some(DefinitionLookupStatus::Resolved)
                || answer.exact_external_call.is_some()
                || answer.targets.len() != 1
                || answer.targets[0].definition.source().rel_path()
                    != std::path::Path::new("std/src/lib.rs")
            {
                failures.push(format!("{label}: expected SourceDefinition, got identities={identities:?}, dispatch={answer:?}"));
            }
        }

        // 2b. Path dependency `[dependencies] std = { path = "std" }` where workspace `std` does NOT define `println`:
        // must fail closed as Shadowed (never fall through to Standard).
        for (label, source) in [
            (
                "path-dep-missing-qualified",
                "pub fn run() { std::println!(\"hello\"); }",
            ),
            (
                "path-dep-missing-absolute",
                "pub fn run() { ::std::println!(\"hello\"); }",
            ),
            (
                "path-dep-missing-bare",
                "pub fn run() { println!(\"hello\"); }",
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"std\"}\n",
                ),
                ("src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("std/src/lib.rs", "pub fn other() {}"),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
            );
            if identities
                .iter()
                .any(|id| matches!(id, Identity::Standard { .. }))
                || answer.exact_external_call.is_some()
            {
                failures.push(format!("{label}: must never certify Standard, got identities={identities:?}, dispatch={answer:?}"));
            }
        }

        // 3. Unindexed registry dependencies named `std` / `core` / `alloc`:
        // must refuse Standard (`Shadowed` or `Unknown`), never fall through to Standard.
        for (label, dep_line, source, needle) in [
            (
                "registry-std-qualified",
                "std = \"0.1\"",
                "pub fn run() { std::println!(\"hello\"); }",
                "println!",
            ),
            (
                "registry-std-absolute",
                "std = \"0.1\"",
                "pub fn run() { ::std::println!(\"hello\"); }",
                "println!",
            ),
            (
                "registry-std-bare",
                "std = \"0.1\"",
                "pub fn run() { println!(\"hello\"); }",
                "println!",
            ),
            (
                "registry-std-macro-use",
                "std = \"0.1\"",
                "#[macro_use] extern crate std; pub fn run() { println!(\"hello\"); }",
                "println!",
            ),
            (
                "registry-std-renamed-qualified",
                "std = { package = \"fake\", version = \"0.1\" }",
                "pub fn run() { std::println!(\"hello\"); }",
                "println!",
            ),
            (
                "registry-std-renamed-absolute",
                "std = { package = \"fake\", version = \"0.1\" }",
                "pub fn run() { ::std::println!(\"hello\"); }",
                "println!",
            ),
            (
                "registry-std-renamed-bare",
                "std = { package = \"fake\", version = \"0.1\" }",
                "pub fn run() { println!(\"hello\"); }",
                "println!",
            ),
            (
                "registry-core-qualified",
                "core = \"0.1\"",
                "pub fn run() { core::assert!(true); }",
                "assert!",
            ),
            (
                "registry-core-absolute",
                "core = \"0.1\"",
                "pub fn run() { ::core::assert!(true); }",
                "assert!",
            ),
            (
                "registry-alloc-qualified",
                "alloc = \"0.1\"",
                "pub fn run() { let _ = alloc::vec![1_u8]; }",
                "vec!",
            ),
            (
                "registry-alloc-absolute",
                "alloc = \"0.1\"",
                "pub fn run() { let _ = ::alloc::vec![1_u8]; }",
                "vec!",
            ),
        ] {
            let manifest = format!(
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\n{dep_line}\n"
            );
            let (temp, _) = project(&[("Cargo.toml", manifest.as_str()), ("src/lib.rs", source)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind(needle).unwrap(),
            );
            if identities
                .iter()
                .any(|id| !matches!(id, Identity::Shadowed | Identity::Unknown(_)))
                || answer.status != Some(DefinitionLookupStatus::Incomplete)
                || answer.exact_external_call.is_some()
            {
                failures.push(format!("{label}: expected Shadowed/Unknown + Incomplete, got identities={identities:?}, dispatch={answer:?}"));
            }
        }

        // 4. Unindexed `use std::println;` and `use std as s;` stay fail-closed (never Standard).
        for (label, source, expected) in [
            (
                "unindexed-use-std-println",
                "use std::println; pub fn run() { println!(\"hello\"); }",
                Identity::Shadowed,
            ),
            (
                "unindexed-use-std-alias",
                "use std as s; pub fn run() { s::println!(\"hello\"); }",
                Identity::NotStandard,
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("src/lib.rs", source),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind("println!").unwrap(),
            );
            if identities.iter().any(|id| id != &expected)
                || answer.status != Some(DefinitionLookupStatus::Incomplete)
                || answer.exact_external_call.is_some()
            {
                failures.push(format!("{label}: expected {expected:?} + Incomplete, got identities={identities:?}, dispatch={answer:?}"));
            }
        }

        // 5. Real-std control (no Cargo `[dependencies]` for std/core/alloc): stays Standard.
        for (label, source, needle, owner, member) in [
            (
                "real-std-bare",
                "pub fn run() { println!(\"hello\"); }",
                "println!",
                Owner::Std,
                "println",
            ),
            (
                "real-std-qualified",
                "pub fn run() { std::println!(\"hello\"); }",
                "println!",
                Owner::Std,
                "println",
            ),
            (
                "real-std-absolute",
                "pub fn run() { ::std::println!(\"hello\"); }",
                "println!",
                Owner::Std,
                "println",
            ),
            (
                "real-core-qualified",
                "pub fn run() { core::assert!(true); }",
                "assert!",
                Owner::Core,
                "assert",
            ),
            (
                "real-core-absolute",
                "pub fn run() { ::core::assert!(true); }",
                "assert!",
                Owner::Core,
                "assert",
            ),
            (
                "real-alloc-bare",
                "pub fn run() { let _ = vec![1_u8]; }",
                "vec!",
                Owner::Alloc,
                "vec",
            ),
            (
                "real-alloc-qualified",
                "pub fn run() { let _ = alloc::vec![1_u8]; }",
                "vec!",
                Owner::Alloc,
                "vec",
            ),
        ] {
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("src/lib.rs", source),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let expected = Identity::Standard {
                owner,
                member: member.into(),
            };
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind(needle).unwrap(),
            );
            if identities.iter().any(|id| id != &expected)
                || answer.status != Some(DefinitionLookupStatus::Resolved)
                || !answer.targets.is_empty()
                || answer.exact_external_call.is_none()
            {
                failures.push(format!("{label}: expected Standard control, got identities={identities:?}, dispatch={answer:?}"));
            }
        }

        // 5b. A crate's own package name (`name = "std"` / `name = "core"`) does NOT
        // bind itself into its own extern prelude in Rust 2018+: without a conflicting
        // dependency or local binding, calls to sysroot `::core::assert!`, `::std::println!`,
        // and the implicit `std` prelude stay `Standard`.
        for (label, crate_name, source, needle, owner, member) in [
            (
                "self-named-core-absolute",
                "core",
                "pub fn run() { ::core::assert!(true); }",
                "assert!",
                Owner::Core,
                "assert",
            ),
            (
                "self-named-core-qualified",
                "core",
                "pub fn run() { core::assert!(true); }",
                "assert!",
                Owner::Core,
                "assert",
            ),
            (
                "self-named-std-absolute",
                "std",
                "pub fn run() { ::std::println!(\"hello\"); }",
                "println!",
                Owner::Std,
                "println",
            ),
            (
                "self-named-std-bare",
                "std",
                "pub fn run() { println!(\"hello\"); }",
                "println!",
                Owner::Std,
                "println",
            ),
        ] {
            let manifest =
                format!("[package]\nname=\"{crate_name}\"\nversion=\"0.1.0\"\nedition=\"2021\"\n");
            let (temp, _) = project(&[("Cargo.toml", manifest.as_str()), ("src/lib.rs", source)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let expected = Identity::Standard {
                owner,
                member: member.into(),
            };
            let (identities, answer) = macro_identity_and_dispatch(
                &analyzer,
                &file,
                source,
                source.rfind(needle).unwrap(),
            );
            if identities.iter().any(|id| id != &expected)
                || answer.status != Some(DefinitionLookupStatus::Resolved)
                || !answer.targets.is_empty()
                || answer.exact_external_call.is_none()
            {
                failures.push(format!("{label}: expected Standard in self-named crate, got identities={identities:?}, dispatch={answer:?}"));
            }
        }

        // 6. Enclosing-macro root shadow helper (`rust_standard_macro_root_is_shadowed_in_scopes`,
        // used by candidate macro admission) must reject an active Cargo dependency named
        // `std`, preserve uncertainty (`Err(Unavailable)`) for an undecidable target-specific
        // `std` dependency, and keep real unindexed `std` unshadowed (`Ok(false)`).
        // Meanwhile, logging macro admission for a Cargo alias named `core` (`core = { package = "log" }`)
        // must remain admitted via the lexical root-shadow helper.
        for (label, manifest, expected) in [
            (
                "root-shadow-registry-std",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd=\"0.1\"\n",
                Ok(true),
            ),
            (
                "root-shadow-undecidable-target-std",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[target.'cfg(custom_unknown_flag)'.dependencies]\nstd=\"0.1\"\n",
                Err(RustCargoRouteError::Unavailable),
            ),
            (
                "root-shadow-real-std",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                Ok(false),
            ),
        ] {
            let source = "pub fn run() { std::format!(\"hello\"); }";
            let (temp, _) = project(&[("Cargo.toml", manifest), ("src/lib.rs", source)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let shadowed = rust_standard_macro_root_is_shadowed_in_scopes(
                &analyzer,
                &walks,
                &file,
                "std",
                &RustMacroSourceScope {
                    byte: source.find("std::format!").unwrap(),
                    leading_absolute: false,
                    fragments: &[],
                    source,
                },
            );
            if shadowed != expected {
                failures.push(format!("{label}: expected {expected:?}, got {shadowed:?}"));
            }
        }
        {
            let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\ncore={package=\"log\",version=\"0.4\"}\n";
            let source = "pub fn run() { core::info!(\"hello\"); }";
            let (temp, _) = project(&[("Cargo.toml", manifest), ("src/lib.rs", source)]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let admission =
                super::super::candidate_macro_admission::admit_candidate_macro_in_scopes(
                    &analyzer,
                    &walks,
                    &file,
                    "core",
                    "info",
                    &RustMacroSourceScope {
                        byte: source.find("core::info!").unwrap(),
                        leading_absolute: false,
                        fragments: &[],
                        source,
                    },
                );
            if admission.proof.is_err() {
                failures.push(format!(
                    "log-alias-named-core: expected Ok logging admission, got {:?}",
                    admission.proof
                ));
            }
        }
        // Unrenamed path dependency whose `[lib] name = "core"` exposes Cargo extern name `core`
        // must shadow `::core::format!` in `rust_standard_macro_root_is_shadowed_in_scopes`.
        {
            let source = "pub fn run() { ::core::format!(\"hello\"); }";
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers=[\"app\",\"fake\"]\nresolver=\"2\"\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nfake={path=\"../fake\"}\n",
                ),
                ("app/src/lib.rs", source),
                (
                    "fake/Cargo.toml",
                    "[package]\nname=\"fake\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\nname=\"core\"\n",
                ),
                (
                    "fake/src/lib.rs",
                    "#[macro_export]\nmacro_rules! format { ($($t:tt)*) => { String::new() }; }\n",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let shadowed = rust_standard_macro_root_is_shadowed_in_scopes(
                &analyzer,
                &walks,
                &file,
                "core",
                &RustMacroSourceScope {
                    byte: source.find("::core::format!").unwrap(),
                    leading_absolute: true,
                    fragments: &[],
                    source,
                },
            );
            if shadowed != Ok(true) {
                failures.push(format!(
                    "root-shadow-path-dep-lib-name-core: expected Ok(true), got {shadowed:?}"
                ));
            }
        }
        // Conversely, an unrenamed path dependency whose manifest key is `std` but whose
        // `[lib] name = "custom_std"` exposes `custom_std`, NOT `std`, so sysroot `::std`
        // must remain unshadowed (`Ok(false)`).
        {
            let source = "pub fn run() { ::std::format!(\"hello\"); }";
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers=[\"app\",\"std\"]\nresolver=\"2\"\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd={path=\"../std\"}\n",
                ),
                ("app/src/lib.rs", source),
                (
                    "std/Cargo.toml",
                    "[package]\nname=\"std\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\nname=\"custom_std\"\n",
                ),
                (
                    "std/src/lib.rs",
                    "#[macro_export]\nmacro_rules! format { ($($t:tt)*) => { String::new() }; }\n",
                ),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let shadowed = rust_standard_macro_root_is_shadowed_in_scopes(
                &analyzer,
                &walks,
                &file,
                "std",
                &RustMacroSourceScope {
                    byte: source.find("::std::format!").unwrap(),
                    leading_absolute: true,
                    fragments: &[],
                    source,
                },
            );
            if shadowed != Ok(false) {
                failures.push(format!(
                    "root-shadow-path-dep-std-custom-lib-name: expected Ok(false), got {shadowed:?}"
                ));
            }
        }
        // A file shared across two Cargo targets where only one target declares a `std`
        // dependency (e.g. `a` has no `std` dep, `b` has `[dependencies] std = "0.1"`)
        // must report `Err(Unavailable)` rather than picking the first unit's answer.
        {
            let shared_source = "pub fn run() { std::format!(\"hello\"); }";
            let (temp, _) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nmembers=[\"a\",\"b\"]\nresolver=\"2\"\n",
                ),
                (
                    "a/Cargo.toml",
                    "[package]\nname=\"a\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                (
                    "a/src/lib.rs",
                    "#[path = \"../../shared.rs\"]\npub mod shared;\n",
                ),
                (
                    "b/Cargo.toml",
                    "[package]\nname=\"b\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nstd=\"0.1\"\n",
                ),
                (
                    "b/src/lib.rs",
                    "#[path = \"../../shared.rs\"]\npub mod shared;\n",
                ),
                ("shared.rs", shared_source),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "shared.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let shadowed = rust_standard_macro_root_is_shadowed_in_scopes(
                &analyzer,
                &walks,
                &file,
                "std",
                &RustMacroSourceScope {
                    byte: shared_source.find("std::format!").unwrap(),
                    leading_absolute: false,
                    fragments: &[],
                    source: shared_source,
                },
            );
            if shadowed != Err(RustCargoRouteError::Unavailable) {
                failures.push(format!(
                    "root-shadow-multi-unit-disagreement: expected Err(Unavailable), got {shadowed:?}"
                ));
            }
        }

        assert!(
            failures.is_empty(),
            "#14956 provenance regressions:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn raw_identifier_log_root_resolves_like_the_plain_root() {
        use super::super::test_support::{analyzed_file, certified_project};

        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        for (label, source, start) in [
            (
                "plain",
                "pub fn run() { log::info!(\"m\"); }",
                "pub fn run() { log::info!(\"m\"); }"
                    .find("log::info")
                    .unwrap(),
            ),
            (
                "raw",
                "pub fn run() { r#log::info!(\"m\"); }",
                "pub fn run() { r#log::info!(\"m\"); }"
                    .find("r#log::info")
                    .unwrap(),
            ),
        ] {
            let (_fixture, analyzer) =
                certified_project(&[("Cargo.toml", manifest), ("src/lib.rs", source)]);
            let file = analyzed_file(&analyzer, "src/lib.rs");
            let answer = qualified_logging_dispatch_answer(&analyzer, &file, source, start);
            assert_eq!(
                answer.status,
                Some(DefinitionLookupStatus::Resolved),
                "{label}: {answer:?}"
            );
            assert_eq!(
                external_dispatch_owner(&answer),
                Some("log.__private_api"),
                "{label}: {answer:?}"
            );
        }
    }

    #[test]
    fn inner_log_macro_in_an_outer_operand_does_not_reuse_the_outer_proof() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos;

        const SOURCE: &str = r#"
#[macro_export]
macro_rules! info { () => { 0u8 } }
fn run() {
    log::info!(
        {
            mod log { pub use crate::info; }
            log::info!()
        }
    );
}
"#;
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (temp, _) = project(&[("Cargo.toml", manifest), ("src/lib.rs", SOURCE)]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let physical = parser.parse(SOURCE, None).unwrap();
        let backing = brokk_bifrost_analysis::analyzer::usages::rust_source::exact_rust_source(
            std::sync::Arc::from(SOURCE),
            physical,
            None,
        )
        .unwrap();
        let outer_byte = SOURCE.find("log::info!").unwrap();
        let inner_byte = SOURCE.rfind("log::info!").unwrap();
        assert_ne!(outer_byte, inner_byte);
        let outer_tree = backing.prepared.tree();
        let mut outer = outer_tree
            .root_node()
            .named_descendant_for_byte_range(outer_byte, outer_byte + 1)
            .expect("outer node");
        while outer.kind() != "macro_invocation" || outer.start_byte() != outer_byte {
            outer = outer.parent().expect("outer invocation");
        }
        let outer_range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: outer.start_byte(),
            end_byte: outer.end_byte(),
            start_line: outer.start_position().row + 1,
            end_line: outer.end_position().row + 1,
        };
        let mut outer_memos = SpecialDispatchMemos::default();
        let outer_answer = dispatch(
            CallDispatchLanguageRequest {
                analyzer: &analyzer,
                token: scope.token(),
                file: &file,
                source: SOURCE,
                source_witness: None,
                tree: outer_tree,
                macro_inventory: Some(backing.macro_inventory(outer_tree)),
                macro_source: Some(&backing),
                macro_proof_request: None,
                call_span: &outer_range,
                member_selection: None,
                cancellation: None,
                work: Default::default(),
                special_dispatch_memos: &mut outer_memos,
            },
            None,
        )
        .expect("outer dispatch");
        assert_eq!(
            outer_answer.status,
            Some(DefinitionLookupStatus::Resolved),
            "the outer site must resolve to the extern log crate: {outer_answer:?}"
        );

        let (inner_tree, inner) = backing
            .embedded
            .as_ref()
            .expect("operand fragments")
            .trees()
            .iter()
            .find_map(|fragment| {
                let mut node = fragment
                    .tree
                    .root_node()
                    .named_descendant_for_byte_range(inner_byte, inner_byte + 1)?;
                loop {
                    if node.kind() == "macro_invocation" && node.start_byte() == inner_byte {
                        return Some((&fragment.tree, node));
                    }
                    node = node.parent()?;
                }
            })
            .expect("inner invocation in the outer operand");
        let inner_range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: inner.start_byte(),
            end_byte: inner.end_byte(),
            start_line: inner.start_position().row + 1,
            end_line: inner.end_position().row + 1,
        };
        let mut inner_memos = SpecialDispatchMemos::default();
        let inner_answer = dispatch(
            CallDispatchLanguageRequest {
                analyzer: &analyzer,
                token: scope.token(),
                file: &file,
                source: SOURCE,
                source_witness: None,
                tree: inner_tree,
                macro_inventory: Some(backing.macro_inventory(inner_tree)),
                macro_source: Some(&backing),
                macro_proof_request: None,
                call_span: &inner_range,
                member_selection: None,
                cancellation: None,
                work: Default::default(),
                special_dispatch_memos: &mut inner_memos,
            },
            None,
        )
        .expect("inner dispatch");
        assert_eq!(
            inner_answer.status,
            Some(DefinitionLookupStatus::Incomplete),
            "the inner site must not borrow the outer invocation's proof: {inner_answer:?}"
        );
        assert!(
            inner_answer
                .boundaries
                .iter()
                .all(|boundary| matches!(boundary, CallDispatchBoundaryKind::Unresolved(_))),
            "{inner_answer:?}"
        );
    }
    #[test]
    fn qualified_logging_sites_in_one_session_admit_the_overlay_once() {
        use super::super::test_support::{analyzed_file, certified_project};
        use brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos;
        use brokk_bifrost_core::analyzer::model::ProjectFile;

        const SOURCE: &str = "pub fn a() { log::info!(\"a\"); }\npub fn b() { log::info!(\"b\"); }\npub fn c() { log::info!(\"c\"); }\n";
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, mut analyzer) = certified_project(&[
            ("Cargo.toml", manifest),
            ("src/lib.rs", SOURCE),
            ("src/overlay.rs", "pub fn overlay() {}"),
        ]);
        // Leave an admitted overlay in the workspace so a per-site selection
        // would have to re-admit it; the session must admit it only once.
        let overlay = ProjectFile::new(analyzer.project().root().to_path_buf(), "src/overlay.rs");
        std::fs::write(
            overlay.abs_path(),
            "pub fn overlay() {}\npub fn more() {}\n",
        )
        .unwrap();
        analyzer = analyzer.update_with_listing(&std::collections::BTreeSet::from([overlay]), None);
        super::super::test_support::prepare_rust_for_test(&analyzer);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let mut memos = SpecialDispatchMemos::default();
        super::super::qualified_macro_root::reset_qualified_root_admissions();
        for literal in [
            "log::info!(\"a\")",
            "log::info!(\"b\")",
            "log::info!(\"c\")",
        ] {
            let start = SOURCE.find(literal).unwrap();
            let answer = qualified_logging_dispatch_answer_in(
                &analyzer, &file, SOURCE, start, &mut memos, None, None,
            );
            assert_eq!(
                answer.status,
                Some(DefinitionLookupStatus::Resolved),
                "{literal}: {answer:?}"
            );
        }
        assert_eq!(
            super::super::qualified_macro_root::qualified_root_admissions(),
            1,
            "one dispatch session must admit the overlay files once"
        );
    }

    #[test]
    fn repeated_qualified_sites_bound_whole_source_comparisons() {
        use super::super::test_support::{certified_project, exact_analyzed_file};
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallDispatchSourceWitness, SpecialDispatchMemos,
        };

        const CHILD: &str =
            "pub fn run() { log::info!(\"a\"); log::info!(\"b\"); log::info!(\"c\"); }";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) = certified_project(&[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", "mod child;"),
            ("src/child.rs", CHILD),
        ]);
        let file = exact_analyzed_file(&analyzer, "src/child.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let syntax = analyzer
            .prepared_syntax(scope.token(), &file)
            .expect("prepared child source");
        let source: std::sync::Arc<str> = std::sync::Arc::from(CHILD);
        let witness = CallDispatchSourceWitness::new(
            std::sync::Arc::clone(&source),
            file.clone(),
            syntax.source_oid(),
        );
        super::super::qualified_macro_root::reset_qualified_root_whole_source_comparisons();
        let mut memos = SpecialDispatchMemos::default();
        for literal in [
            "log::info!(\"a\")",
            "log::info!(\"b\")",
            "log::info!(\"c\")",
        ] {
            let start = CHILD.find(literal).unwrap();
            let answer = qualified_logging_dispatch_answer_in(
                &analyzer,
                &file,
                source.as_ref(),
                start,
                &mut memos,
                None,
                Some(&witness),
            );
            assert_eq!(
                answer.status,
                Some(DefinitionLookupStatus::Resolved),
                "{literal}: {answer:?}"
            );
        }
        assert_eq!(
            super::super::qualified_macro_root::qualified_root_whole_source_comparisons(),
            0,
            "a carried prepared witness must not rehash the caller file or crate root"
        );
    }

    #[test]
    fn cancelled_qualified_root_propagates_the_cancelled_outcome() {
        use super::super::test_support::{analyzed_file, certified_project};
        use brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos;

        const SOURCE: &str =
            "pub fn a() { log::info!(\"a\"); }\npub fn b() { log::info!(\"b\"); }\n";
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", manifest), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let mut memos = SpecialDispatchMemos::default();
        let first = qualified_logging_dispatch_answer_in(
            &analyzer,
            &file,
            SOURCE,
            SOURCE.find("log::info!(\"a\")").unwrap(),
            &mut memos,
            None,
            None,
        );
        assert_eq!(
            first.status,
            Some(DefinitionLookupStatus::Resolved),
            "{first:?}"
        );
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let second = qualified_logging_dispatch_answer_in(
            &analyzer,
            &file,
            SOURCE,
            SOURCE.find("log::info!(\"b\")").unwrap(),
            &mut memos,
            Some(&cancellation),
            None,
        );
        assert!(second.cancelled, "{second:?}");
        assert_eq!(second.status, None, "{second:?}");
    }

    #[test]
    fn qualified_root_inner_operand_reports_the_fragment_cause() {
        use super::super::test_support::{certified_analyzer, exact_analyzed_file, project};
        use brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos;

        const SOURCE: &str = r#"
#[macro_export]
macro_rules! info { () => { 0u8 } }
fn run() {
    log::info!(
        {
            mod log { pub use crate::info; }
            log::info!()
        }
    );
}
"#;
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (temp, _) = project(&[("Cargo.toml", manifest), ("src/lib.rs", SOURCE)]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let file = exact_analyzed_file(&analyzer, "src/lib.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let physical = parser.parse(SOURCE, None).unwrap();
        let backing = brokk_bifrost_analysis::analyzer::usages::rust_source::exact_rust_source(
            std::sync::Arc::from(SOURCE),
            physical,
            None,
        )
        .unwrap();
        let inner_byte = SOURCE.rfind("log::info!").unwrap();
        let (inner_tree, inner) = backing
            .embedded
            .as_ref()
            .expect("operand fragments")
            .trees()
            .iter()
            .find_map(|fragment| {
                let mut node = fragment
                    .tree
                    .root_node()
                    .named_descendant_for_byte_range(inner_byte, inner_byte + 1)?;
                loop {
                    if node.kind() == "macro_invocation" && node.start_byte() == inner_byte {
                        return Some((&fragment.tree, node));
                    }
                    node = node.parent()?;
                }
            })
            .expect("inner invocation in the outer operand");
        let range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: inner.start_byte(),
            end_byte: inner.end_byte(),
            start_line: inner.start_position().row + 1,
            end_line: inner.end_position().row + 1,
        };
        let mut memos = SpecialDispatchMemos::default();
        let answer = dispatch(
            CallDispatchLanguageRequest {
                analyzer: &analyzer,
                token: scope.token(),
                file: &file,
                source: SOURCE,
                source_witness: None,
                tree: inner_tree,
                macro_inventory: Some(backing.macro_inventory(inner_tree)),
                macro_source: Some(&backing),
                macro_proof_request: None,
                call_span: &range,
                member_selection: None,
                cancellation: None,
                work: Default::default(),
                special_dispatch_memos: &mut memos,
            },
            None,
        )
        .expect("inner dispatch");
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Incomplete),
            "{answer:?}"
        );
        assert!(
            answer
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("fragment proof unavailable")),
            "identical bytes need the typed fragment cause: {answer:?}"
        );
    }

    #[test]
    fn qualified_root_rejects_a_caller_source_from_another_revision() {
        use super::super::test_support::{analyzed_file, certified_project};

        let prefix = "pub fn run() { ";
        let local_mod = "mod log {} ";
        let suffix = " log::info!(\"x\"); }";
        // Same total length and the same invocation offset; only the local
        // `mod log` binding differs. The dispatcher parses `caller`, while the
        // selection holds `selected`.
        let selected = format!("{prefix}{:width$}{suffix}", "", width = local_mod.len());
        let caller = format!("{prefix}{local_mod}{suffix}");
        assert_eq!(selected.len(), caller.len());
        assert_eq!(
            selected.find("log::info!").unwrap(),
            caller.find("log::info!").unwrap()
        );
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", manifest), ("src/lib.rs", &selected)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let selected_start = selected.find("log::info!").unwrap();
        let selected_source: std::sync::Arc<str> = std::sync::Arc::from(selected.as_str());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let syntax = analyzer
            .prepared_syntax(scope.token(), &file)
            .expect("prepared selected source");
        let witness =
            brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchSourceWitness::new(
                std::sync::Arc::clone(&selected_source),
                file.clone(),
                syntax.source_oid(),
            );
        let mut memos =
            brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos::default(
            );
        let first = qualified_logging_dispatch_answer_in(
            &analyzer,
            &file,
            selected_source.as_ref(),
            selected_start,
            &mut memos,
            None,
            Some(&witness),
        );
        assert_eq!(
            first.status,
            Some(DefinitionLookupStatus::Resolved),
            "{first:?}"
        );
        let start = caller.find("log::info!").unwrap();
        let answer = qualified_logging_dispatch_answer_in(
            &analyzer, &file, &caller, start, &mut memos, None, None,
        );
        assert_eq!(
            answer.status,
            Some(DefinitionLookupStatus::Incomplete),
            "{answer:?}"
        );
        assert!(
            answer
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("snapshot_stale")),
            "the caller source must not be resolved against another revision: {answer:?}"
        );
    }

    #[test]
    fn cancelled_ancestor_module_walk_propagates_cancelled() {
        use super::super::std_types::{
            prelude_chain_entered_for_test, prelude_chain_entry_remaining_for_test,
            reset_prelude_chain_entry_for_test,
        };
        use super::super::test_support::{analyzed_file, certified_project};
        use brokk_bifrost_analysis::analyzer::usages::call_relations::SpecialDispatchMemos;

        const CHILD: &str = "pub fn run() { log::info!(\"{}\", 1); }";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let fixture = || {
            certified_project(&[
                ("Cargo.toml", MANIFEST),
                ("src/lib.rs", "mod child;"),
                ("src/child.rs", CHILD),
            ])
        };
        let start = CHILD.find("log::info!").unwrap();
        // Calibrate how many cancellation checks precede the ancestor walk on
        // this fixture; then trip the token on the first check after entry.
        reset_prelude_chain_entry_for_test();
        let (_calibration_fixture, calibration) = fixture();
        let calibration_file = analyzed_file(&calibration, "src/child.rs");
        let calibration_token = CancellationToken::cancel_after_checks_for_test(1_000_000);
        let mut calibration_memos = SpecialDispatchMemos::default();
        let calibration_answer = qualified_logging_dispatch_answer_in(
            &calibration,
            &calibration_file,
            CHILD,
            start,
            &mut calibration_memos,
            Some(&calibration_token),
            None,
        );
        assert!(
            calibration_answer.status == Some(DefinitionLookupStatus::Resolved),
            "{calibration_answer:?}"
        );
        assert!(prelude_chain_entered_for_test());
        let remaining = prelude_chain_entry_remaining_for_test().expect("calibration token");
        let checks_before_walk = 1_000_000 - remaining;
        assert!(checks_before_walk > 0);

        reset_prelude_chain_entry_for_test();
        let (_fixture, analyzer) = fixture();
        let file = analyzed_file(&analyzer, "src/child.rs");
        let token = CancellationToken::cancel_after_checks_for_test(checks_before_walk + 1);
        let mut memos = SpecialDispatchMemos::default();
        let answer = qualified_logging_dispatch_answer_in(
            &analyzer,
            &file,
            CHILD,
            start,
            &mut memos,
            Some(&token),
            None,
        );
        assert!(
            prelude_chain_entered_for_test(),
            "the cancellation must arrive during the ancestor walk"
        );
        assert!(token.cancel_after_checks_tripped_for_test());
        assert!(answer.cancelled, "{answer:?}");
        assert_eq!(answer.status, None, "{answer:?}");
    }
}
