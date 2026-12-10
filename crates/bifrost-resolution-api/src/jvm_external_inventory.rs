//! Pure projection of semantic model JVM declarations into inventory values.
use crate::model_catalog::jvm_external_provider_id;
use brokk_bifrost_core::{analyzer::structural::resolution::DeclaredVisibility, hash::HashMap};
use brokk_bifrost_semantic_model::analyzer::semantic_model::{
    GenericTraitBound, HierarchyFact, ImplementedTraitFact, MemberFact, Parameter, Signature,
    TypeRef, Visibility,
};
use brokk_bifrost_store_api::{
    error::{Result, StoreError},
    jvm_external_publication::JvmExternalProjection,
    model_catalog::CatalogValue as Value,
};
/// A projected declaration parameter. Missing bounds cannot prove unboundedness.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JvmExternalTypeParameter {
    pub name: String,
    pub bounds: JvmExternalTypeParameterBounds,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "state",
    content = "types",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum JvmExternalTypeParameterBounds {
    Unknown,
    Known(Vec<TypeRef>),
}

/// SQL NULL preserves the distinction between an old projection and no formals.
pub fn decode_jvm_external_type_parameters(
    encoded: Option<&str>,
) -> Result<Option<Vec<JvmExternalTypeParameter>>> {
    encoded
        .map(serde_json::from_str)
        .transpose()
        .map_err(|error| StoreError::new(format!("external type parameters: {error}")))
}

pub fn unknown_type_parameters(names: &[String]) -> Result<String> {
    json_value(
        &names
            .iter()
            .map(|name| JvmExternalTypeParameter {
                name: name.clone(),
                bounds: JvmExternalTypeParameterBounds::Unknown,
            })
            .collect::<Vec<_>>(),
    )
}

/// Collect only a fully indexed pack's public declaration names. Each row
/// carries its shard ID, including a sentinel row for an empty indexed shard.
/// Missing shards must not let an activation publish an order-dependent row.
pub fn complete_jvm_pack_declaration_names(
    manifest: &brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledPackManifest,
    rows: impl IntoIterator<Item = (String, Option<String>, Option<String>)>,
) -> std::result::Result<Option<HashMap<String, String>>, &'static str> {
    use brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind;
    let expected: brokk_bifrost_core::hash::HashSet<_> = manifest
        .shards
        .iter()
        .filter(|shard| shard.payload_kind == PayloadKind::DeclarationFacts)
        .map(|shard| shard.shard_id.as_str())
        .collect();
    let mut observed = brokk_bifrost_core::hash::HashSet::default();
    let mut names = HashMap::default();
    for (shard, id, name) in rows {
        if !expected.contains(shard.as_str()) {
            continue;
        }
        observed.insert(shard);
        match (id, name) {
            (Some(id), Some(name)) => {
                if names.insert(id, name).is_some() {
                    return Err("duplicate pack declaration id");
                }
            }
            (None, None) => {}
            _ => return Err("invalid pack declaration name row"),
        }
    }
    if observed.len() != expected.len() {
        return Ok(None);
    }
    Ok(Some(names))
}

/// Convert one declaration shard to the exact inventory table column order.
///
/// `catalog_names` resolves `Declared` parent ids outside this shard to
/// visible declarations of the same pack, keyed by record id.
pub fn jvm_external_projection<'a>(
    semantic_sha256: String,
    source_identity: String,
    types: impl IntoIterator<
        Item = &'a brokk_bifrost_semantic_model::analyzer::semantic_model::TypeFact,
    >,
    members: impl IntoIterator<Item = &'a MemberFact>,
    complete: bool,
    catalog_names: &HashMap<String, String>,
) -> Result<JvmExternalProjection> {
    let provider_id = jvm_external_provider_id(&semantic_sha256);
    let all_types = types.into_iter().collect::<Vec<_>>();
    let all_hidden_ids: brokk_bifrost_core::hash::HashSet<_> = all_types
        .iter()
        .filter(|owner| owner.jvm_hierarchy_only.is_some())
        .map(|owner| owner.id.as_str())
        .collect();
    let hidden_names: brokk_bifrost_core::hash::HashSet<_> = all_types
        .iter()
        .filter(|owner| owner.jvm_hierarchy_only.is_some())
        .map(|owner| owner.name.as_str())
        .collect();
    let types = all_types
        .iter()
        .copied()
        .filter(|owner| owner.jvm_hierarchy_only.is_none())
        .collect::<Vec<_>>();
    let members = members.into_iter().collect::<Vec<_>>();
    let mut names_by_id = types
        .iter()
        .filter(|owner| !all_hidden_ids.contains(owner.id.as_str()))
        .map(|owner| (owner.id.as_str(), owner.name.as_str()))
        .collect::<HashMap<_, _>>();
    // Shard-local records win; a hidden declaration is never catalog-visible.
    for (id, name) in catalog_names {
        if !all_hidden_ids.contains(id.as_str()) {
            names_by_id.entry(id.as_str()).or_insert(name.as_str());
        }
    }
    let mut owners_by_name = HashMap::<&str, usize>::default();
    for owner in &types {
        *owners_by_name.entry(&owner.name).or_default() += 1;
    }
    let mut members_by_owner = HashMap::<&str, Vec<&MemberFact>>::default();
    for member in members {
        members_by_owner
            .entry(&member.owner)
            .or_default()
            .push(member);
    }
    let mut projection = JvmExternalProjection {
        semantic_sha256,
        provider_id: provider_id.clone(),
        source_identity,
        owners: Vec::new(),
        members: Vec::new(),
        supertypes: Vec::new(),
    };
    let mut projected_names = brokk_bifrost_core::hash::HashSet::default();
    for owner in types {
        // A duplicate fact must not contribute rows to the first fact's owner.
        if !projected_names.insert(owner.name.as_str()) {
            continue;
        }
        let owner_members = members_by_owner.get(owner.id.as_str());
        let additional_members = owner
            .jvm_inventory
            .iter()
            .flat_map(|inventory| &inventory.additional_members);
        let hierarchy = owner
            .jvm_inventory
            .as_ref()
            .map_or(owner.hierarchy.as_slice(), |inventory| {
                inventory.supertypes.as_slice()
            });
        let hierarchy_hidden = |parent: &HierarchyFact| {
            let mut private = false;
            brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(
                std::iter::once(&parent.target),
                |part| match part {
                    TypeRef::Named { name, .. } => private |= hidden_names.contains(name.as_str()),
                    TypeRef::Declared { id, .. } => private |= all_hidden_ids.contains(id.as_str()),
                    _ => {}
                },
            );
            private
        };
        let hierarchy_projected = |parent: &HierarchyFact| {
            !hierarchy_hidden(parent)
                && (matches!(&parent.target, TypeRef::Named { name, .. } if !name.is_empty())
                    || matches!(&parent.target, TypeRef::Declared { id, .. } if names_by_id.contains_key(id.as_str())))
        };
        let owner_base_complete = (complete || owner.jvm_inventory.is_some())
            && owners_by_name[owner.name.as_str()] == 1
            && owner.guard.is_none()
            && owner_members
                .is_none_or(|members| members.iter().all(|member| member.guard.is_none()))
            && additional_members
                .clone()
                .all(|member| member.guard.is_none());
        // Owner-local declared completeness is independent of the hierarchy:
        // the owner declares its own constructors and members, and none of
        // them are inherited from a hidden or unprojectable supertype. Only
        // hierarchy-dependent coverage opens when an edge is not projected.
        let owner_declared_complete = owner_base_complete;
        let owner_hierarchy_complete = owner_base_complete
            && hierarchy.iter().all(hierarchy_projected)
            && !owner.hierarchy.iter().any(hierarchy_hidden);
        let nested_complete = owner.jvm_inventory.as_ref().is_none_or(|inventory| {
            inventory
                .nested_types
                .iter()
                .all(|nested| !hidden_names.contains(nested.owner_fqn.as_str()))
        });
        let text = |value: &str| Value::Text(value.to_owned());
        let boolean = |value: bool| Value::Integer(i64::from(value));
        projection.owners.push(vec![
            text(&provider_id),
            text(&owner.name),
            boolean(
                owner_declared_complete
                    && owner
                        .jvm_inventory
                        .as_ref()
                        .is_some_and(|inventory| inventory.callables_complete),
            ),
            boolean(
                owner_declared_complete
                    && owner
                        .jvm_inventory
                        .as_ref()
                        .is_some_and(|inventory| inventory.values_complete),
            ),
            boolean(
                owner_declared_complete
                    && nested_complete
                    && owner
                        .jvm_inventory
                        .as_ref()
                        .is_some_and(|inventory| inventory.types_complete),
            ),
            boolean(
                owner_hierarchy_complete
                    && owner
                        .jvm_inventory
                        .as_ref()
                        .is_some_and(|inventory| inventory.supertypes_complete),
            ),
            text(&unknown_type_parameters(&owner.type_parameters)?),
        ]);
        let mut ordinal = 0i64;
        for member in owner_members
            .into_iter()
            .flatten()
            .copied()
            .chain(additional_members)
            .filter(|member| member.guard.is_none())
        {
            // The lowerer of these rows resolves nominal signature spellings.
            // A producer records proven types as `Declared` ids; rewrite them
            // through the same shard and catalog names the parent edges use.
            let signature_owned = member
                .signature
                .as_ref()
                .map(|signature| resolve_declared_signature_terms(signature, &names_by_id));
            let signature = signature_owned.as_ref();
            projection.members.push(vec![
                text(&provider_id),
                text(&owner.name),
                Value::Integer(ordinal),
                text(&member.name),
                text(&enum_label(&member.member_kind)?),
                text(jvm_declared_visibility(member.visibility).label()),
                boolean(member.is_static),
                boolean(signature.is_some()),
                boolean(member.callable_family_complete),
                member
                    .non_overridable
                    .as_ref()
                    .map(enum_label)
                    .transpose()?
                    .map_or(Value::Null, Value::Text),
                text(&json_value(
                    &signature
                        .map(|signature| &signature.parameters)
                        .unwrap_or(&Vec::new()),
                )?),
                signature
                    .and_then(|signature| signature.returns.as_ref())
                    .map(json_value)
                    .transpose()?
                    .map_or(Value::Null, Value::Text),
                boolean(member.is_abstract),
                signature
                    .map(|signature| {
                        json_value(
                            &signature
                                .type_parameters
                                .iter()
                                .map(|name| JvmExternalTypeParameter {
                                    name: name.clone(),
                                    bounds: match &signature.bounds {
                                        None => JvmExternalTypeParameterBounds::Unknown,
                                        Some(bounds) => JvmExternalTypeParameterBounds::Known(bounds.iter()
                                            .filter(|bound| matches!(&bound.subject, TypeRef::TypeParameter { name: subject } if subject == name))
                                            .map(|bound| bound.bound.trait_type.clone()).collect()),
                                    },
                                })
                                .collect::<Vec<_>>(),
                        )
                    })
                    .transpose()?
                    .map_or(Value::Null, Value::Text),
            ]);
            ordinal += 1;
        }
        for nested in owner
            .jvm_inventory
            .iter()
            .flat_map(|inventory| &inventory.nested_types)
            .filter(|nested| !hidden_names.contains(nested.owner_fqn.as_str()))
        {
            projection.members.push(vec![
                text(&provider_id),
                text(&owner.name),
                Value::Integer(ordinal),
                text(&nested.name),
                text("nested_type"),
                text(jvm_declared_visibility(nested.visibility).label()),
                boolean(nested.is_static),
                boolean(false),
                boolean(false),
                Value::Null,
                text("[]"),
                text(&json_value(&TypeRef::named(&nested.owner_fqn))?),
                Value::Null,
                text("[]"),
            ]);
            ordinal += 1;
        }
        for (ordinal, parent) in hierarchy.iter().enumerate() {
            if !hierarchy_projected(parent) {
                continue;
            }
            let fqn = match &parent.target {
                TypeRef::Named { name, .. } if !name.is_empty() => Some(name.as_str()),
                TypeRef::Declared { id, .. } => names_by_id.get(id.as_str()).copied(),
                _ => None,
            };
            if let Some(fqn) = fqn {
                projection.supertypes.push(vec![
                    text(&provider_id),
                    text(&owner.name),
                    text(fqn),
                    Value::Integer(ordinal as i64),
                    text(&json_value(match &parent.target {
                        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                            arguments
                        }
                        _ => unreachable!("projected parent has a nominal target"),
                    })?),
                ]);
            }
        }
    }
    Ok(projection)
}

fn jvm_declared_visibility(visibility: Visibility) -> DeclaredVisibility {
    match visibility {
        Visibility::Public => DeclaredVisibility::Public,
        Visibility::Protected => DeclaredVisibility::Protected,
        Visibility::Package => DeclaredVisibility::PackagePrivate,
        Visibility::Private => DeclaredVisibility::Private,
        Visibility::Internal => DeclaredVisibility::Internal,
        Visibility::ProtectedInternal => {
            unreachable!("JVM inventories have no protected-internal members")
        }
    }
}

/// Rewrite `Declared` signature terms to their nominal spelling when the
/// shard or the catalog names the id. The signature lowerer resolves `Named`
/// terms only; a `Declared` id no visible declaration answers stays
/// `Declared`, so the lowerer marks it incomplete instead of inventing one.
fn resolve_declared_signature_term(term: &TypeRef, names: &HashMap<&str, &str>) -> TypeRef {
    let resolved_arguments = |arguments: &[TypeRef]| {
        arguments
            .iter()
            .map(|argument| resolve_declared_signature_term(argument, names))
            .collect()
    };
    let resolved_element =
        |element: &TypeRef| Box::new(resolve_declared_signature_term(element, names));
    match term {
        TypeRef::Declared {
            id,
            arguments,
            nullable,
        } => {
            let arguments = resolved_arguments(arguments);
            match names.get(id.as_str()) {
                Some(name) => TypeRef::Named {
                    name: (*name).to_owned(),
                    arguments,
                    nullable: *nullable,
                },
                None => TypeRef::Declared {
                    id: id.clone(),
                    arguments,
                    nullable: *nullable,
                },
            }
        }
        TypeRef::Projection {
            owner,
            trait_type,
            name,
            arguments,
        } => TypeRef::Projection {
            owner: resolved_element(owner),
            trait_type: trait_type.as_deref().map(resolved_element),
            name: name.clone(),
            arguments: resolved_arguments(arguments),
        },
        TypeRef::Named {
            name,
            arguments,
            nullable,
        } => TypeRef::Named {
            name: name.clone(),
            arguments: resolved_arguments(arguments),
            nullable: *nullable,
        },
        TypeRef::Array { element } => TypeRef::Array {
            element: resolved_element(element),
        },
        TypeRef::ByRef {
            element,
            reference_kind,
        } => TypeRef::ByRef {
            element: resolved_element(element),
            reference_kind: *reference_kind,
        },
        TypeRef::Pointer { element } => TypeRef::Pointer {
            element: resolved_element(element),
        },
        TypeRef::Slice { element } => TypeRef::Slice {
            element: resolved_element(element),
        },
        TypeRef::FixedArray { element, length } => TypeRef::FixedArray {
            element: resolved_element(element),
            length: length.clone(),
        },
        TypeRef::Map { key, value } => TypeRef::Map {
            key: resolved_element(key),
            value: resolved_element(value),
        },
        TypeRef::Channel { element, direction } => TypeRef::Channel {
            element: resolved_element(element),
            direction: *direction,
        },
        TypeRef::Wildcard { variance, bound } => TypeRef::Wildcard {
            variance: *variance,
            bound: bound.as_deref().map(resolved_element),
        },
        TypeRef::Tuple { elements } => TypeRef::Tuple {
            elements: resolved_arguments(elements),
        },
        TypeRef::Function { parameters, result } => TypeRef::Function {
            parameters: parameters
                .iter()
                .map(|parameter| Parameter {
                    r#type: resolve_declared_signature_term(&parameter.r#type, names),
                    ..parameter.clone()
                })
                .collect(),
            result: result.as_deref().map(resolved_element),
        },
        TypeRef::TypeParameter { .. } | TypeRef::Unknown => term.clone(),
    }
}

fn resolve_declared_trait_bound(
    bound: &GenericTraitBound,
    names: &HashMap<&str, &str>,
) -> GenericTraitBound {
    GenericTraitBound {
        subject: resolve_declared_signature_term(&bound.subject, names),
        bound: ImplementedTraitFact {
            bounds: bound
                .bound
                .bounds
                .iter()
                .map(|nested| resolve_declared_trait_bound(nested, names))
                .collect(),
            trait_type: resolve_declared_signature_term(&bound.bound.trait_type, names),
            ..bound.bound.clone()
        },
        maybe: bound.maybe,
    }
}

fn resolve_declared_signature_terms(
    signature: &Signature,
    names: &HashMap<&str, &str>,
) -> Signature {
    Signature {
        bounds: signature.bounds.as_ref().map(|bounds| {
            bounds
                .iter()
                .map(|bound| resolve_declared_trait_bound(bound, names))
                .collect()
        }),
        type_parameters: signature.type_parameters.clone(),
        parameters: signature
            .parameters
            .iter()
            .map(|parameter| Parameter {
                r#type: resolve_declared_signature_term(&parameter.r#type, names),
                ..parameter.clone()
            })
            .collect(),
        returns: signature
            .returns
            .as_ref()
            .map(|term| resolve_declared_signature_term(term, names)),
    }
}

pub fn json_value<T: serde::Serialize + ?Sized>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|error| StoreError::new(error.to_string()))
}

pub fn enum_label<T: serde::Serialize>(value: &T) -> Result<String> {
    let value = serde_json::to_value(value).map_err(|error| StoreError::new(error.to_string()))?;
    Ok(value
        .as_str()
        .expect("inventory enum vocabulary is a string")
        .to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::{DeclarationGuard, TypeFact};
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::{Value as Json, json};

    fn facts() -> (TypeFact, TypeFact, MemberFact) {
        let source: Json = serde_json::from_slice(include_bytes!(
            "../../bifrost-analysis/testdata/semantic-model-packs/declarations-v1.json"
        ))
        .unwrap();
        let payload = &source["shards"][0]["payload"];
        let mut visible = payload["types"][0].clone();
        visible["jvm_inventory"] = json!({
            "callables_complete": true, "values_complete": true,
            "types_complete": true, "supertypes_complete": true,
            "supertypes": [{"hierarchy_kind":"extends", "target":{"kind":"declared", "id":"type.hidden"}}],
            "nested_types": [], "additional_members": []
        });
        let mut hidden = payload["types"][0].clone();
        hidden["id"] = json!("type.hidden");
        hidden["name"] = json!("com.acme.Hidden");
        hidden["jvm_hierarchy_only"] =
            json!({"module":null,"package":"com.acme","enclosing":[],"declaration":"type.hidden"});
        (
            serde_json::from_value(visible).unwrap(),
            serde_json::from_value(hidden).unwrap(),
            serde_json::from_value(payload["members"][0].clone()).unwrap(),
        )
    }

    fn coverage(types: &[TypeFact], member: &MemberFact) -> (Vec<Value>, usize) {
        let projection = jvm_external_projection(
            "digest".into(),
            "source".into(),
            types.iter(),
            [member],
            true,
            &HashMap::default(),
        )
        .unwrap();
        let row = projection
            .owners
            .iter()
            .find(|row| row[1] == Value::Text("com.acme.Widget".into()))
            .unwrap();
        (
            row[2..6].to_vec(),
            projection
                .supertypes
                .iter()
                .filter(|row| row[1] == Value::Text("com.acme.Widget".into()))
                .count(),
        )
    }

    #[test]
    #[hardwon(
        "#17104: a hidden ancestor zeroed owner-local declared coverage, so Scala and Kotlin lost declared constructor and member resolution"
    )]
    fn hidden_parent_opens_hierarchy_coverage_but_keeps_declared_coverage() {
        let (visible, hidden, member) = facts();
        assert!(visible.jvm_inventory.as_ref().unwrap().callables_complete);
        let mut public = visible.clone();
        let mut private =
            brokk_bifrost_semantic_model::analyzer::semantic_model::model::HiddenOwnerSet::default(
            );
        private.ids.insert(hidden.id.clone());
        private.fqns.insert(hidden.name.clone());
        assert!(
            brokk_bifrost_semantic_model::analyzer::semantic_model::model::redact_hidden_type_fact(
                &mut public,
                &private
            )
        );
        // A hidden superinterface contributes no declared members to the
        // owner: owner-local declared inventories stay complete, and only the
        // hierarchy-dependent surface opens.
        let projected_inventory = public.jvm_inventory.as_ref().unwrap();
        assert!(projected_inventory.callables_complete);
        assert!(projected_inventory.values_complete);
        assert!(projected_inventory.types_complete);
        assert!(!projected_inventory.supertypes_complete);
        assert_eq!(
            coverage(&[visible.clone(), hidden.clone()], &member),
            coverage(&[public, hidden.clone()], &member)
        );
        assert_eq!(
            coverage(&[visible.clone(), hidden.clone()], &member),
            (
                vec![
                    Value::Integer(1),
                    Value::Integer(1),
                    Value::Integer(1),
                    Value::Integer(0)
                ],
                0
            )
        );
        let mut guarded_owner = visible.clone();
        guarded_owner.guard = Some(DeclarationGuard::default());
        let mut guarded_member = member.clone();
        guarded_member.guard = Some(DeclarationGuard::default());
        let mut guarded_hidden = hidden.clone();
        guarded_hidden.guard = Some(DeclarationGuard::default());
        let mut unresolved = visible.clone();
        unresolved.jvm_inventory.as_mut().unwrap().supertypes[0].target = TypeRef::Declared {
            id: "type.missing".into(),
            arguments: vec![],
            nullable: false,
        };
        let mut empty_name = visible.clone();
        empty_name.jvm_inventory.as_mut().unwrap().supertypes[0].target = TypeRef::named("");
        let mut incomplete = visible.clone();
        incomplete
            .jvm_inventory
            .as_mut()
            .unwrap()
            .callables_complete = false;
        let mut collision = visible.clone();
        collision.id = hidden.id.clone();
        collision.name = "com.acme.Collision".into();
        let declared_open = vec![
            Value::Integer(0),
            Value::Integer(0),
            Value::Integer(0),
            Value::Integer(0),
        ];
        let hierarchy_open = vec![
            Value::Integer(1),
            Value::Integer(1),
            Value::Integer(1),
            Value::Integer(0),
        ];
        for (types, member, expected) in [
            (
                vec![guarded_owner, hidden.clone()],
                member.clone(),
                &declared_open,
            ),
            (
                vec![visible.clone(), hidden.clone()],
                guarded_member,
                &declared_open,
            ),
            (
                vec![visible.clone(), guarded_hidden],
                member.clone(),
                &hierarchy_open,
            ),
            (
                vec![unresolved, hidden.clone()],
                member.clone(),
                &hierarchy_open,
            ),
            (
                vec![empty_name, hidden.clone()],
                member.clone(),
                &hierarchy_open,
            ),
            (
                vec![visible.clone(), hidden.clone(), hidden.clone()],
                member.clone(),
                &hierarchy_open,
            ),
            (vec![visible, hidden, collision], member, &hierarchy_open),
        ] {
            let (flags, edges) = coverage(&types, &member);
            assert_eq!(flags, *expected);
            assert_eq!(edges, 0);
        }
        assert_eq!(
            coverage(&[incomplete, facts().1], &facts().2).0[0],
            Value::Integer(0)
        );
    }

    #[test]
    #[hardwon(
        "#17104: a Declared parent id outside the shard dropped the public parent edge and zeroed complete cross-module owners such as SearchControls"
    )]
    fn cross_shard_declared_parent_resolves_through_the_catalog_names() {
        let (visible, _hidden, member) = facts();
        // A cross-shard Declared id that the pack declares in another shard
        // keeps its public edge and the owner's hierarchy coverage.
        let mut cross_shard = visible.clone();
        cross_shard.jvm_inventory.as_mut().unwrap().supertypes[0].target = TypeRef::Declared {
            id: "type.base".into(),
            arguments: vec![],
            nullable: false,
        };
        let catalog: HashMap<String, String> =
            [("type.base".to_owned(), "com.acme.Base".to_owned())]
                .into_iter()
                .collect();
        let projection = jvm_external_projection(
            "digest".into(),
            "source".into(),
            [&cross_shard],
            [&member],
            true,
            &catalog,
        )
        .unwrap();
        let owner = projection
            .owners
            .iter()
            .find(|row| row[1] == Value::Text("com.acme.Widget".into()))
            .unwrap();
        assert_eq!(
            owner[2..6],
            [
                Value::Integer(1),
                Value::Integer(1),
                Value::Integer(1),
                Value::Integer(1)
            ]
        );
        assert_eq!(projection.supertypes.len(), 1);
        assert_eq!(
            projection.supertypes[0][2],
            Value::Text("com.acme.Base".into())
        );
        // A shard-local declaration of the same id wins over the catalog.
        let mut local = cross_shard.clone();
        local.id = "type.base".into();
        local.name = "com.acme.Local".into();
        local.jvm_inventory.as_mut().unwrap().supertypes = vec![];
        let projection = jvm_external_projection(
            "digest".into(),
            "source".into(),
            [&cross_shard, &local],
            [&member],
            true,
            &catalog,
        )
        .unwrap();
        let edge = projection
            .supertypes
            .iter()
            .find(|row| row[1] == Value::Text("com.acme.Widget".into()))
            .unwrap();
        assert_eq!(edge[2], Value::Text("com.acme.Local".into()));
        // A genuinely unresolvable id fails closed: hierarchy coverage opens,
        // owner-local declared coverage stays, and no edge is emitted.
        let projection = jvm_external_projection(
            "digest".into(),
            "source".into(),
            [&cross_shard],
            [&member],
            true,
            &HashMap::default(),
        )
        .unwrap();
        let owner = projection
            .owners
            .iter()
            .find(|row| row[1] == Value::Text("com.acme.Widget".into()))
            .unwrap();
        assert_eq!(
            owner[2..6],
            [
                Value::Integer(1),
                Value::Integer(1),
                Value::Integer(1),
                Value::Integer(0)
            ]
        );
        assert!(projection.supertypes.is_empty());
    }

    #[test]
    fn private_edge_in_authored_hierarchy_opens_only_hierarchy_coverage() {
        let (mut visible, hidden, member) = facts();
        visible.jvm_inventory.as_mut().unwrap().supertypes.clear();
        visible.hierarchy[0].target = TypeRef::named("com.acme.Hidden");
        let (flags, _) = coverage(&[visible.clone(), hidden], &member);
        assert_eq!(flags[0], Value::Integer(1));
        assert_eq!(flags[3], Value::Integer(0));
        visible.hierarchy.clear();
        let (flags, _) = coverage(&[visible], &member);
        assert_eq!(flags[0], Value::Integer(1));
        assert_eq!(flags[3], Value::Integer(1));
    }
    #[test]
    fn hidden_nested_type_is_not_projected_but_visible_sibling_is() {
        let (mut visible, mut hidden, member) = facts();
        hidden.name = "com.acme.Widget.Hidden".into();
        let inventory = visible.jvm_inventory.as_mut().unwrap();
        inventory.supertypes.clear();
        inventory.nested_types = serde_json::from_value(json!([
            {"name":"Hidden", "owner_fqn":"com.acme.Widget.Hidden", "visibility":"public", "is_static":true},
            {"name":"Public", "owner_fqn":"com.acme.Widget.Public", "visibility":"public", "is_static":true}
        ])).unwrap();
        let projection = jvm_external_projection(
            "digest".into(),
            "source".into(),
            [&visible, &hidden],
            [&member],
            true,
            &HashMap::default(),
        )
        .unwrap();
        let owner = projection
            .owners
            .iter()
            .find(|row| row[1] == Value::Text("com.acme.Widget".into()))
            .unwrap();
        assert_eq!(owner[4], Value::Integer(0));
        assert!(
            !projection
                .members
                .iter()
                .any(|row| row[3] == Value::Text("Hidden".into()))
        );
        let nested = projection
            .members
            .iter()
            .find(|row| row[3] == Value::Text("Public".into()))
            .unwrap();
        assert_eq!(nested[4], Value::Text("nested_type".into()));
        let Value::Text(target) = &nested[11] else {
            panic!("nested target must be JSON")
        };
        let target: TypeRef = serde_json::from_str(target).unwrap();
        assert!(matches!(target, TypeRef::Named { name, .. } if name == "com.acme.Widget.Public"));
        // Another provider may legitimately expose the same qualified name.
        let other = jvm_external_projection(
            "other-digest".into(),
            "other-source".into(),
            [&visible],
            [&member],
            true,
            &HashMap::default(),
        )
        .unwrap();
        assert!(
            other
                .members
                .iter()
                .any(|row| row[3] == Value::Text("Hidden".into()))
        );
        assert_eq!(other.owners[0][4], Value::Integer(1));
    }
    #[test]
    fn named_hidden_hierarchy_is_omitted_but_named_signatures_remain() {
        let (mut visible, hidden, mut member) = facts();
        let inventory = visible.jvm_inventory.as_mut().unwrap();
        inventory.supertypes = serde_json::from_value(json!([
            {"hierarchy_kind":"extends", "target":{"kind":"named", "name":"com.acme.Hidden"}},
            {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"com.acme.Base", "arguments":[{"kind":"named", "name":"com.acme.Hidden"}]}},
            {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"com.acme.Public"}}
        ])).unwrap();
        member.signature.as_mut().unwrap().returns = Some(TypeRef::named("com.acme.Hidden"));
        let projection = jvm_external_projection(
            "digest".into(),
            "source".into(),
            [&visible, &hidden],
            [&member],
            true,
            &HashMap::default(),
        )
        .unwrap();
        let owner = projection
            .owners
            .iter()
            .find(|row| row[1] == Value::Text("com.acme.Widget".into()))
            .unwrap();
        assert_eq!(
            owner[2..6],
            [
                Value::Integer(1),
                Value::Integer(1),
                Value::Integer(1),
                Value::Integer(0)
            ]
        );
        assert_eq!(projection.supertypes.len(), 1);
        assert_eq!(
            projection.supertypes[0][2],
            Value::Text("com.acme.Public".into())
        );
        let row = projection
            .members
            .iter()
            .find(|row| row[3] == Value::Text(member.name.clone()))
            .unwrap();
        let Value::Text(result) = &row[11] else {
            panic!("return type must be JSON")
        };
        assert!(
            matches!(serde_json::from_str::<TypeRef>(result).unwrap(), TypeRef::Named { name, .. } if name == "com.acme.Hidden")
        );
    }
}
