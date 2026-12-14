//! Per-impl body selection. This does not change the existing family census.

use super::*;
use crate::header_evidence::Implements;
use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustOwnerSelectionReason {
    OwnItem,
    Default,
    ContractUnavailable,
    BodyUnavailable,
    DeclarationLinks,
    GeneratedSurface,
    ConditionalSurface,
    UnresolvedSelf,
    GenericOwner,
    NoDefaultBody,
}

#[derive(Debug, Clone)]
pub struct RustOwnerSelection {
    pub file: ProjectFile,
    pub declaration: SourceDeclarationId,
    pub resolved_self: Option<CodeUnit>,
    pub selected_method: Option<CodeUnit>,
    pub reason: RustOwnerSelectionReason,
}

/// Verified owner rows and the authority of their enumeration.
pub struct RustMemberOwnerSelection {
    pub trait_declaration: CodeUnit,
    pub owners: Vec<RustOwnerSelection>,
    pub complete: bool,
    pub owners_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

/// Resolve the exact trait contract, then read every known impl's own source
/// table. The trait plan is the same recorded-read route as member families;
/// unlike that census this reader never stops at an open inventory.
///
/// `headers` is the request's context, shared by the owning-trait read and
/// every residual impl header; the caller reads `headers.operational_gap()`
/// afterwards to render the request's reason.
pub fn rust_member_owner_selections<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    token: QueryToken<'_>,
    member: &CodeUnit,
    trait_spellings: &TraitSpellings<'_>,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<Option<RustMemberOwnerSelection>, RustCargoRouteError> {
    let keep_going = headers.keep_going();
    check_census(keep_going)?;
    // An unproved owner header is not a proven absence: the provider reports
    // the contract unavailable (open), exactly as it does for any member whose
    // trait cannot be established.
    let owner_answer = owning_trait_of_member_while(rust, headers, member)?;
    let RustImplMemberTrait::Workspace(trait_unit) = owner_answer.value else {
        check_census(keep_going)?;
        return Ok(None);
    };
    let trait_facts =
        rust.canonical_rust_hierarchy_source_facts(trait_unit.source(), keep_going)?;
    let trait_index =
        RustHierarchyFileIndex::new(rust, trait_unit.source(), &trait_facts, keep_going)?;
    let trait_sources: Vec<_> = trait_facts
        .items
        .traits
        .iter()
        .filter(|source| {
            trait_index
                .declarations
                .get(&source.declaration)
                .is_some_and(|units| units.as_slice() == std::slice::from_ref(&trait_unit))
        })
        .collect();
    let [trait_source] = trait_sources.as_slice() else {
        return Ok(None);
    };
    let impl_arity = authored_impl_method_arity(rust, member, keep_going)?;
    let contract = match read_trait_method_table(&trait_index, trait_source) {
        TraitMethodTable::Read {
            methods,
            complete: true,
            ..
        } => {
            // Use the family census's exact-trait name/arity rule for an
            // authored impl item; a trait item must match its own identity.
            let mut exact = methods.into_iter().filter(|method| {
                method.unit == *member
                    || impl_arity.is_some_and(|arity| {
                        method.name == member.identifier() && method.arity == Some(arity)
                    })
            });
            let first = exact.next();
            if exact.next().is_some() { None } else { first }
        }
        _ => None,
    };
    let member = contract.as_ref().map_or(member, |contract| &contract.unit);
    let properties = rust.declaration_source_properties(trait_unit.source(), keep_going)?;
    let trait_syntax = rust.prepared_syntax(token, trait_unit.source());
    let contract_admission = complete_item_table(
        &trait_index,
        trait_source.body,
        &trait_source.body_children,
        keep_going,
    )
    .and_then(|()| {
        if contract.is_none() {
            return Err(RustOwnerSelectionReason::ContractUnavailable);
        }
        let syntax = trait_syntax
            .as_ref()
            .ok_or(RustOwnerSelectionReason::BodyUnavailable)?;
        let node = syntax
            .declaration_node(member)
            .ok_or(RustOwnerSelectionReason::BodyUnavailable)?;
        source_item_admission(node, syntax.source(), keep_going)?;
        for unit in [member, &trait_unit] {
            let Some([property]) = properties
                .get(&unit.physical_declaration_key())
                .map(Vec::as_slice)
            else {
                return Err(RustOwnerSelectionReason::DeclarationLinks);
            };
            if property.generated_surface {
                return Err(RustOwnerSelectionReason::GeneratedSurface);
            }
            if property.cfg_condition != RustCfgCondition::Always {
                return Err(RustOwnerSelectionReason::ConditionalSurface);
            }
        }
        Ok(())
    });
    let default = contract_admission.and_then(|()| {
        let Some(contract) = contract.as_ref() else {
            return Err(RustOwnerSelectionReason::ContractUnavailable);
        };
        let child = trait_source
            .body_children
            .iter()
            .find(|child| {
                child
                    .declaration
                    .and_then(|id| trait_index.declarations.get(&id))
                    .is_some_and(|units| units.as_slice() == std::slice::from_ref(&contract.unit))
            })
            .ok_or(RustOwnerSelectionReason::DeclarationLinks)?;
        if child.syntax_kind == "function_item" {
            Ok(())
        } else {
            Err(RustOwnerSelectionReason::NoDefaultBody)
        }
    });

    let plan_answer = TraitImplPlan::read_partial(rust, &trait_unit, trait_spellings, keep_going)?;
    let (plan, plan_complete) = plan_answer.value;
    let mut files: Vec<_> = plan.files().collect();
    files.sort();
    files.dedup();
    let mut owners = Vec::new();
    let mut owner_heap_bytes = 0usize;
    let mut census = brokk_bifrost_core::analyzer::model::CodeUnitAllocationCensus::default();
    let mut complete = plan_complete
        && matches!(plan_answer.completion, RustProofCompletion::Complete)
        && matches!(owner_answer.completion, RustProofCompletion::Complete);
    let trait_file_is_multi_mounted = plan
        .mounts
        .borrow_mut()
        .is_multi_mounted(rust, trait_unit.source());
    for file in files {
        check_census(keep_going)?;
        let read_file = (|| -> Result<(), RustCargoRouteError> {
            let facts = rust.canonical_rust_hierarchy_source_facts(&file, keep_going)?;
            let index = RustHierarchyFileIndex::new(rust, &file, &facts, keep_going)?;
            let syntax = rust.prepared_syntax(token, &file);
            // Impls the rows do not bind are read natively in one batch. A
            // header that is not proved to be another trait can only belong to
            // this trait's owners if it is written as one of the trait's
            // spellings; any other unproved header is no gap here.
            // A row cannot be trusted for a multi-mounted file's impl (one
            // placement's unit) or a cfg-conditional impl (no single world).
            let rows = plan.bound.get(&file);
            let bound_ids: Vec<_> = facts
                .items
                .impls
                .iter()
                .filter(|source| {
                    rows.is_some_and(|rows| rows.contains_key(&source.declaration.get()))
                })
                .map(|source| source.declaration)
                .collect();
            // Every declaration file a row trusts has one placement: the
            // impl's file and the trait's file.
            let untrusted: HashSet<SourceDeclarationId> = if trait_file_is_multi_mounted
                || plan.mounts.borrow_mut().is_multi_mounted(rust, &file)
            {
                bound_ids.iter().copied().collect()
            } else {
                headers.cfg_conditional(&file, &facts, &bound_ids)?
            };
            let bound_impls: HashSet<u32> = bound_ids
                .iter()
                .filter(|id| !untrusted.contains(id))
                .map(|id| id.get())
                .collect();
            let mut wanted = Vec::new();
            for source in &facts.items.impls {
                check_census(keep_going)?;
                if source.trait_type.is_some()
                    && !bound_impls.contains(&source.declaration.get())
                    && source_type_identifier(index.types[&source.trait_type.expect("checked")])
                        .is_none_or(|name| plan.spellings.contains(name))
                    && index.contexts.is_primary(&facts, source.context)?
                {
                    wanted.push(source.declaration);
                }
            }
            let headers_of = read_impl_headers(headers, &file, &facts, &wanted)?;
            for source in &facts.items.impls {
                check_census(keep_going)?;
                let read_owner = (|| -> Result<(), RustCargoRouteError> {
                    let Some(trait_type) = source
                        .trait_type
                        .and_then(|id| index.types.get(&id))
                        .copied()
                    else {
                        return Ok(());
                    };
                    let binder =
                        index
                            .contexts
                            .visible_import_binder(&facts, source.context, keep_going)?;
                    let bound = bound_impls.contains(&source.declaration.get());
                    if !bound {
                        match headers_of
                            .get(&source.declaration)
                            .map(|header| header.implements(&trait_unit))
                        {
                            Some(Implements::Proved) => {}
                            // Proved another trait, or an external one.
                            Some(Implements::Excluded) => return Ok(()),
                            // Unproved, or never read (an embedded impl has no
                            // syntax node to read).
                            Some(Implements::Gap(_)) | None => {
                                if source_type_identifier(trait_type)
                                    .is_none_or(|name| plan.spellings.contains(name))
                                {
                                    complete = false;
                                }
                                return Ok(());
                            }
                        }
                    }
                    // Resolve only a non-generic nominal Self. No substitution,
                    // unification or blanket applicability is attempted here.
                    let target = source
                        .target_type
                        .and_then(|id| index.types.get(&id))
                        .copied();
                    let generic = index.generics.contains_key(&source.declaration)
                        || matches!(&trait_type.shape, RustTypeSourceShape::Path { segments, .. }
                    if segments.iter().any(|segment| segment.generic_arguments.is_some()))
                        || target.is_some_and(|target| match &target.shape {
                            RustTypeSourceShape::Path { segments, .. } => {
                                segments.iter().any(|s| s.generic_arguments.is_some())
                            }
                            _ => false,
                        });
                    let mut resolved_self = if generic {
                        None
                    } else if let Some(target) = target {
                        if target.wrappers.is_empty() {
                            match resolve_rust_hierarchy_source_ref(
                                rust,
                                token,
                                &file,
                                &index.contexts,
                                &facts,
                                source.context,
                                &binder,
                                target,
                                |candidate| {
                                    Ok(is_rust_struct_declaration(rust, candidate)?
                                        || is_rust_enum_declaration(rust, candidate)?
                                        || crate::graph_support::is_rust_union_declaration(
                                            rust, candidate,
                                        )?
                                        || is_rust_type_alias_declaration(rust, candidate)?)
                                },
                            )? {
                                // Hierarchy's nominal alias projection erases reference
                                // wrappers. It is not an exact Self identity (#13148).
                                Some(unit) if is_rust_type_alias_declaration(rust, &unit)? => None,
                                Some(unit) => Some(unit),
                                None => None,
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    // A bare nominal path may still name a generic declaration whose
                    // required substitution is absent from this source header.
                    let mut generic_self = false;
                    if let Some(unit) = &resolved_self {
                        let self_facts = match rust
                            .canonical_rust_hierarchy_source_facts(unit.source(), keep_going)
                        {
                            Ok(facts) => Some(facts),
                            Err(RustCargoRouteError::Unavailable) => {
                                complete = false;
                                None
                            }
                            Err(error) => return Err(error),
                        };
                        if let Some(self_facts) = self_facts {
                            generic_self =
                                self_facts.declaration_units.iter().any(|(id, candidate)| {
                                    candidate == unit.physical_unit()
                                        && self_facts
                                            .items
                                            .generics
                                            .iter()
                                            .any(|row| row.declaration == *id)
                                });
                        } else {
                            resolved_self = None;
                        }
                        if generic_self {
                            resolved_self = None;
                        }
                    }
                    let selection = (|| {
                        if generic || generic_self {
                            return Err(RustOwnerSelectionReason::GenericOwner);
                        }
                        if resolved_self.is_none() {
                            return Err(RustOwnerSelectionReason::UnresolvedSelf);
                        }
                        if source.negation.is_some() {
                            return Err(RustOwnerSelectionReason::ContractUnavailable);
                        }
                        if !index
                            .contexts
                            .is_primary(&facts, source.context)
                            .map_err(|_| RustOwnerSelectionReason::GeneratedSurface)?
                        {
                            return Err(RustOwnerSelectionReason::GeneratedSurface);
                        }
                        let syntax = syntax
                            .as_ref()
                            .ok_or(RustOwnerSelectionReason::BodyUnavailable)?;
                        let &(start, end) = facts
                            .impl_spans
                            .get(&source.declaration)
                            .ok_or(RustOwnerSelectionReason::BodyUnavailable)?;
                        let node = syntax
                            .tree()
                            .root_node()
                            .descendant_for_byte_range(start, end)
                            .filter(|node| {
                                node.kind() == "impl_item"
                                    && node.start_byte() == start
                                    && node.end_byte() == end
                            })
                            .ok_or(RustOwnerSelectionReason::BodyUnavailable)?;
                        source_item_admission(node, syntax.source(), keep_going)?;
                        complete_item_table(
                            &index,
                            source.body,
                            &source.body_children,
                            keep_going,
                        )?;
                        contract_admission?;
                        let contract = contract
                            .as_ref()
                            .ok_or(RustOwnerSelectionReason::ContractUnavailable)?;
                        let candidates: Vec<_> = source
                            .body_children
                            .iter()
                            // Types and methods have separate Rust namespaces. The
                            // complete table above still admits every child, but only
                            // callable items can override this method's contract.
                            .filter(|child| {
                                matches!(
                                    child.syntax_kind.as_str(),
                                    "function_item" | "function_signature_item"
                                )
                            })
                            .filter_map(|child| {
                                let declaration = child.declaration?;
                                let [unit] = index.declarations.get(&declaration)?.as_slice()
                                else {
                                    return None;
                                };
                                (unit.identifier() == contract.name).then_some((
                                    child,
                                    unit,
                                    declaration,
                                ))
                            })
                            .collect();
                        match candidates.as_slice() {
                            [] => {
                                default?;
                                Ok((member.clone(), RustOwnerSelectionReason::Default))
                            }
                            [(child, unit, declaration)]
                                if child.syntax_kind == "function_item" =>
                            {
                                let callable = index
                                    .callables
                                    .get(declaration)
                                    .ok_or(RustOwnerSelectionReason::BodyUnavailable)?;
                                let arity = callable
                                    .parameter_children
                                    .iter()
                                    .filter(|parameter| parameter.syntax_kind != "attribute_item")
                                    .count();
                                if callable.parameters.is_none() || Some(arity) != contract.arity {
                                    return Err(RustOwnerSelectionReason::ContractUnavailable);
                                }
                                Ok(((*unit).clone(), RustOwnerSelectionReason::OwnItem))
                            }
                            _ => Err(RustOwnerSelectionReason::DeclarationLinks),
                        }
                    })();
                    let (selected_method, reason) = match selection {
                        Ok((method, reason)) => (Some(method), reason),
                        Err(reason) => (None, reason),
                    };
                    let owner = RustOwnerSelection {
                        file: file.clone(),
                        declaration: source.declaration,
                        resolved_self,
                        selected_method,
                        reason,
                    };
                    owner_heap_bytes = owner_heap_bytes
                        .saturating_add(owner.file.retained_bytes())
                        .saturating_add(
                            owner
                                .resolved_self
                                .as_ref()
                                .map_or(0, |unit| census.allocated_heap_bytes(unit)),
                        )
                        .saturating_add(
                            owner
                                .selected_method
                                .as_ref()
                                .map_or(0, |unit| census.allocated_heap_bytes(unit)),
                        );
                    owners.push(owner);
                    Ok(())
                })();
                match read_owner {
                    Ok(()) => {}
                    Err(RustCargoRouteError::Unavailable) => complete = false,
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        })();
        match read_file {
            Ok(()) => {}
            Err(RustCargoRouteError::Unavailable) => complete = false,
            Err(error) => return Err(error),
        }
    }
    check_census(keep_going)?;
    let bytes = owners
        .capacity()
        .saturating_mul(std::mem::size_of::<RustOwnerSelection>())
        .saturating_add(owner_heap_bytes);
    let owner_charge =
        brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(budget, bytes);
    owners.sort_by(|a, b| (&a.file, a.declaration).cmp(&(&b.file, b.declaration)));
    Ok(Some(RustMemberOwnerSelection {
        trait_declaration: trait_unit,
        owners,
        complete,
        owners_charge: owner_charge,
    }))
}

/// Read the same source-owned method discriminator the family census records
/// in PendingImplMember. Only one authored impl item can supply this key.
fn authored_impl_method_arity(
    rust: &dyn RustFactSource,
    member: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<Option<usize>, RustCargoRouteError> {
    let facts = rust.canonical_rust_hierarchy_source_facts(member.source(), keep_going)?;
    let declarations = member_declarations(&facts, member);
    let mut declaration_ids = declarations.iter();
    let (Some(declaration), None) = (declaration_ids.next(), declaration_ids.next()) else {
        return Ok(None);
    };
    let mut owners = facts
        .items
        .impls
        .iter()
        .filter(|owner| declares_any(&owner.body_children, &declarations));
    let (Some(owner), None) = (owners.next(), owners.next()) else {
        return Ok(None);
    };
    let index = RustHierarchyFileIndex::new(rust, member.source(), &facts, keep_going)?;
    let Some([unit]) = index.declarations.get(declaration).map(Vec::as_slice) else {
        return Ok(None);
    };
    if unit != member || !member.is_function() || index.source_count_by_unit[member] != 1 {
        return Ok(None);
    }
    if owner.trait_type.is_none()
        || owner.negation.is_some()
        || !index.contexts.is_primary(&facts, owner.context)?
    {
        return Ok(None);
    }
    let child = owner
        .body_children
        .iter()
        .find(|child| child.declaration == Some(*declaration))
        .expect("the impl owner was selected by its exact member declaration");
    if child.syntax_kind != "function_item" || index.syntax.get(&child.occurrence) != Some(&false) {
        return Ok(None);
    }
    let Some(callable) = index.callables.get(declaration) else {
        return Ok(None);
    };
    Ok(callable.parameters.map(|_| {
        callable
            .parameter_children
            .iter()
            .filter(|parameter| parameter.syntax_kind != "attribute_item")
            .count()
    }))
}

/// An enclosing attribute macro may add items to an otherwise readable impl
/// or trait. Inspect only the item's ancestry, so an unrelated sibling's
/// generated surface does not erase this owner's readable evidence.
fn source_item_admission(
    node: tree_sitter::Node<'_>,
    source: &str,
    keep_going: &dyn Fn() -> bool,
) -> Result<(), RustOwnerSelectionReason> {
    if node.has_error() {
        return Err(RustOwnerSelectionReason::BodyUnavailable);
    }
    if crate::lexical_scope::rust_effective_cfg_condition(node, source) != RustCfgCondition::Always
    {
        return Err(RustOwnerSelectionReason::ConditionalSurface);
    }
    let mut current = Some(crate::syntax::unwrap_attributes(node));
    while let Some(item) = current {
        if !keep_going() {
            return Err(RustOwnerSelectionReason::BodyUnavailable);
        }
        if crate::resolution::rust_item_has_generated_surface_boundary(item, source) {
            return Err(RustOwnerSelectionReason::GeneratedSurface);
        }
        current = crate::syntax::parent_outside_attributes(item);
    }
    Ok(())
}

/// A negative witness is valid only after every direct child was admitted.
/// Opaque wrappers and macro invocations remain visible in the source facts.
fn complete_item_table(
    index: &RustHierarchyFileIndex<'_>,
    body: Option<SourceOccurrenceId>,
    children: &[RustItemBodyChildSourceFact],
    keep_going: &dyn Fn() -> bool,
) -> Result<(), RustOwnerSelectionReason> {
    let body = body.ok_or(RustOwnerSelectionReason::BodyUnavailable)?;
    if index.syntax.get(&body) != Some(&false) {
        return Err(RustOwnerSelectionReason::BodyUnavailable);
    }
    for child in children {
        if !keep_going() {
            return Err(RustOwnerSelectionReason::BodyUnavailable);
        }
        if index.syntax.get(&child.occurrence) != Some(&false) {
            return Err(RustOwnerSelectionReason::BodyUnavailable);
        }
        match child.syntax_kind.as_str() {
            "line_comment" | "block_comment" => continue,
            "macro_invocation" => return Err(RustOwnerSelectionReason::GeneratedSurface),
            "function_item"
            | "function_signature_item"
            | "type_item"
            | "associated_type"
            | "const_item" => {}
            _ => return Err(RustOwnerSelectionReason::ConditionalSurface),
        }
        let declaration = child
            .declaration
            .ok_or(RustOwnerSelectionReason::DeclarationLinks)?;
        let Some([unit]) = index.declarations.get(&declaration).map(Vec::as_slice) else {
            return Err(RustOwnerSelectionReason::DeclarationLinks);
        };
        if index.source_count_by_unit[unit] != 1 {
            return Err(RustOwnerSelectionReason::DeclarationLinks);
        }
    }
    Ok(())
}
