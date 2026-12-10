use crate::analyzer::semantic_model::MemberKind;

use crate::analyzer::semantic_model::TypeRef;

use crate::analyzer::semantic_model::TypeRefReferenceKind;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;

const TYPE_ID_DOMAIN: &[u8] = b"bifrost.external-declaration.type.v1";
const MEMBER_ID_DOMAIN: &[u8] = b"bifrost.external-declaration.member.v2";

/// Canonical semantic identity for a type supplied by an external artifact.
///
/// Callers must pass the ecosystem's normalized fully qualified identity. The
/// artifact path and source/binary origin are deliberately not part of the key.
#[derive(Debug, Clone, Copy)]
pub struct TypeIdentity<'a> {
    pub ecosystem: &'a str,
    pub name: &'a str,
}

/// Canonical semantic identity for a member supplied by an external artifact.
///
/// Parameter names are excluded because binary names are optional metadata.
/// Return types are retained because CLI metadata and C# conversion operators
/// can distinguish members that otherwise have the same overload shape.
/// Staticness distinguishes source-level companion members, and explicit arity
/// keeps best-effort identities distinct when a parameter type is unavailable.
#[derive(Debug, Clone, Copy)]
pub struct MemberIdentity<'a> {
    pub owner_id: &'a str,
    pub kind: MemberKind,
    pub is_static: bool,
    pub parameter_arity: usize,
    pub name: &'a str,
    pub generic_arity: usize,
    pub parameter_types: &'a [TypeRef],
    pub parameter_variadics: &'a [bool],
    pub return_type: Option<&'a TypeRef>,
    /// The declared receiver of a source-level extension method whose
    /// receiver is not one of its ordinary parameters, such as a Scala 3
    /// `extension (prefix: IArray[T]) def ++:(arr: IArray[U])`. Two such
    /// extensions in one owner can share every ordinary parameter and differ
    /// only here. It is hashed under its own field only when present, so the
    /// identity of every other member is unchanged.
    pub extension_receiver: Option<&'a TypeRef>,
    /// The member's own declared type-parameter names, in declaration order.
    ///
    /// Names are never hashed: binary names are optional metadata. They only
    /// resolve the `TypeRef::TypeParameter` occurrences inside
    /// `type_parameter_bounds` to a binder position, so a bound that mentions
    /// the member's own binder is encoded by position and cannot be confused
    /// with a same-spelled enclosing binder. A producer that has no bounds
    /// passes an empty slice.
    pub method_type_parameters: &'a [String],
    /// The member's declared type-parameter bounds, positionally aligned with
    /// `method_type_parameters`: `bounds[i]` are the conjuncts of the i-th
    /// parameter, in declared order.
    ///
    /// Two overloads can share generic arity, parameter types and return type
    /// and differ only here, as `<T extends CharSequence> T f(T)` and
    /// `<T extends Number> T f(T)` do in a class file, where both signatures
    /// write `TT;` (#19009). The whole field is hashed only when some
    /// parameter has at least one conjunct, so an unbounded generic member and
    /// every producer that passes `&[]` keep the identity they had before.
    pub type_parameter_bounds: &'a [Vec<TypeRef>],
}

pub fn type_declaration_id(identity: TypeIdentity<'_>) -> String {
    let mut hasher = CanonicalHasher::new(TYPE_ID_DOMAIN);
    hasher.field("ecosystem", identity.ecosystem.as_bytes());
    hasher.field("name", identity.name.as_bytes());
    format!("type.{}", lower_hex_string(&hasher.finish()))
}

pub fn member_declaration_id(identity: MemberIdentity<'_>) -> String {
    let mut hasher = CanonicalHasher::new(MEMBER_ID_DOMAIN);
    hasher.field("owner", identity.owner_id.as_bytes());
    let kind = serde_json::to_vec(&identity.kind).expect("member kind is JSON serializable");
    hasher.field("kind", &kind);
    hasher.field("is_static", &[u8::from(identity.is_static)]);
    hasher.field(
        "parameter_arity",
        &u64::try_from(identity.parameter_arity)
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.field("name", identity.name.as_bytes());
    hasher.field(
        "generic_arity",
        &u64::try_from(identity.generic_arity)
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.sequence("parameter_types", identity.parameter_types, |hasher, ty| {
        let encoded = serde_json::to_vec(ty).expect("type references are JSON serializable");
        hasher.value(&encoded);
    });
    if identity
        .parameter_variadics
        .iter()
        .any(|variadic| *variadic)
    {
        hasher.sequence(
            "parameter_variadics",
            identity.parameter_variadics,
            |hasher, variadic| hasher.value(&[u8::from(*variadic)]),
        );
    }
    let return_type = serde_json::to_vec(&identity.return_type)
        .expect("optional return type is JSON serializable");
    hasher.field("return_type", &return_type);
    if let Some(receiver) = identity.extension_receiver {
        let encoded =
            serde_json::to_vec(receiver).expect("extension receivers are JSON serializable");
        hasher.field("extension_receiver", &encoded);
    }
    if identity
        .type_parameter_bounds
        .iter()
        .any(|conjuncts| !conjuncts.is_empty())
    {
        hasher.sequence(
            "type_parameter_bounds",
            identity.type_parameter_bounds,
            |hasher, conjuncts| {
                hasher.sequence("conjuncts", conjuncts.as_slice(), |hasher, conjunct| {
                    hash_bound_type(hasher, conjunct, identity.method_type_parameters);
                });
            },
        );
    }
    format!("member.{}", lower_hex_string(&hasher.finish()))
}

/// Hash one declared bound conjunct.
///
/// Every node is framed with its own tag before its payload, so no spelling of
/// a name can imitate a different node or a different binder position. A
/// `TypeParameter` is resolved against the member's own binders first, matching
/// the scope rule a compiler applies: a method binder shadows an enclosing
/// binder of the same name. The resolved case carries the binder index and the
/// unresolved case carries the raw name under a distinct tag, so `<T extends
/// Comparable<T>>` on a method never encodes the same as a bound that names an
/// enclosing `T`, and no synthetic `#0`-style name is ever constructed (`#` is
/// legal in an unqualified JVM name, JVMS 4.2.2).
fn hash_bound_type(
    hasher: &mut CanonicalHasher,
    r#type: &TypeRef,
    method_type_parameters: &[String],
) {
    match r#type {
        TypeRef::TypeParameter { name } => {
            match method_type_parameters
                .iter()
                .position(|parameter| parameter == name)
            {
                Some(index) => {
                    hasher.value(b"method_type_parameter");
                    hasher.value(&u64::try_from(index).unwrap_or(u64::MAX).to_be_bytes());
                }
                None => {
                    hasher.value(b"outer_type_parameter");
                    hasher.value(name.as_bytes());
                }
            }
        }
        TypeRef::Unknown => hasher.value(b"unknown"),
        TypeRef::Named {
            name,
            arguments,
            nullable,
        } => {
            hasher.value(b"named");
            hasher.value(name.as_bytes());
            hasher.value(&[u8::from(*nullable)]);
            hash_bound_arguments(hasher, arguments, method_type_parameters);
        }
        TypeRef::Declared {
            id,
            arguments,
            nullable,
        } => {
            hasher.value(b"declared");
            hasher.value(id.as_bytes());
            hasher.value(&[u8::from(*nullable)]);
            hash_bound_arguments(hasher, arguments, method_type_parameters);
        }
        TypeRef::Projection {
            owner,
            trait_type,
            name,
            arguments,
        } => {
            hasher.value(b"projection");
            hash_bound_type(hasher, owner, method_type_parameters);
            match trait_type {
                Some(trait_type) => {
                    hasher.value(&[1]);
                    hash_bound_type(hasher, trait_type, method_type_parameters);
                }
                None => hasher.value(&[0]),
            }
            hasher.value(name.as_bytes());
            hash_bound_arguments(hasher, arguments, method_type_parameters);
        }
        TypeRef::Array { element } => {
            hasher.value(b"array");
            hash_bound_type(hasher, element, method_type_parameters);
        }
        TypeRef::ByRef {
            element,
            reference_kind,
        } => {
            hasher.value(b"by_ref");
            hasher.value(&[u8::from(matches!(
                reference_kind,
                TypeRefReferenceKind::Lvalue
            ))]);
            hash_bound_type(hasher, element, method_type_parameters);
        }
        TypeRef::Pointer { element } => {
            hasher.value(b"pointer");
            hash_bound_type(hasher, element, method_type_parameters);
        }
        TypeRef::Slice { element } => {
            hasher.value(b"slice");
            hash_bound_type(hasher, element, method_type_parameters);
        }
        TypeRef::FixedArray { element, length } => {
            hasher.value(b"fixed_array");
            hasher.value(length.as_bytes());
            hash_bound_type(hasher, element, method_type_parameters);
        }
        TypeRef::Map { key, value } => {
            hasher.value(b"map");
            hash_bound_type(hasher, key, method_type_parameters);
            hash_bound_type(hasher, value, method_type_parameters);
        }
        TypeRef::Channel { element, direction } => {
            hasher.value(b"channel");
            let direction = serde_json::to_vec(direction).expect("channel direction is JSON");
            hasher.value(&direction);
            hash_bound_type(hasher, element, method_type_parameters);
        }
        TypeRef::Wildcard { variance, bound } => {
            hasher.value(b"wildcard");
            let variance = serde_json::to_vec(variance).expect("wildcard variance is JSON");
            hasher.value(&variance);
            match bound {
                Some(bound) => {
                    hasher.value(&[1]);
                    hash_bound_type(hasher, bound, method_type_parameters);
                }
                None => hasher.value(&[0]),
            }
        }
        TypeRef::Tuple { elements } => {
            hasher.value(b"tuple");
            hash_bound_arguments(hasher, elements, method_type_parameters);
        }
        TypeRef::Function { parameters, result } => {
            hasher.value(b"function");
            hasher.sequence("parameters", parameters.as_slice(), |hasher, parameter| {
                let name = serde_json::to_vec(&parameter.name).expect("parameter name is JSON");
                hasher.value(&name);
                hasher.value(&[u8::from(parameter.optional)]);
                hasher.value(&[u8::from(parameter.variadic)]);
                let passing_mode =
                    serde_json::to_vec(&parameter.passing_mode).expect("passing mode is JSON");
                hasher.value(&passing_mode);
                let role = serde_json::to_vec(&parameter.role).expect("parameter role is JSON");
                hasher.value(&role);
                hash_bound_type(hasher, &parameter.r#type, method_type_parameters);
            });
            match result {
                Some(result) => {
                    hasher.value(&[1]);
                    hash_bound_type(hasher, result, method_type_parameters);
                }
                None => hasher.value(&[0]),
            }
        }
    }
}

fn hash_bound_arguments(
    hasher: &mut CanonicalHasher,
    arguments: &[TypeRef],
    method_type_parameters: &[String],
) {
    hasher.sequence("arguments", arguments, |hasher, argument| {
        hash_bound_type(hasher, argument, method_type_parameters);
    });
}

#[cfg(test)]
mod tests {

    use crate::analyzer::semantic_model::identity::*;

    use crate::analyzer::semantic_model::TypeRefReferenceKind;

    #[test]
    fn member_identity_tracks_overload_shape() {
        fn identity<'a>(owner_id: &'a str, parameter_types: &'a [TypeRef]) -> MemberIdentity<'a> {
            MemberIdentity {
                owner_id,
                kind: MemberKind::Method,
                is_static: false,
                parameter_arity: parameter_types.len(),
                name: "Send",
                generic_arity: 0,
                parameter_types,
                parameter_variadics: &[],
                extension_receiver: None,
                return_type: None,
                method_type_parameters: &[],
                type_parameter_bounds: &[],
            }
        }

        let owner_id = type_declaration_id(TypeIdentity {
            ecosystem: "nuget",
            name: "Example.Client`1",
        });
        let one = [
            TypeRef::named("System.String"),
            TypeRef::named("System.Int32"),
        ];
        let reversed = [
            TypeRef::named("System.Int32"),
            TypeRef::named("System.String"),
        ];
        assert_eq!(
            member_declaration_id(identity(&owner_id, &one)),
            member_declaration_id(identity(&owner_id, &one))
        );
        assert_ne!(
            member_declaration_id(identity(&owner_id, &one)),
            member_declaration_id(identity(&owner_id, &reversed))
        );
    }

    #[test]
    fn member_identity_distinguishes_lvalue_and_rvalue_references() {
        let owner_id = "type.cpp.example.Widget";
        let named_type = TypeRef::named("example.Widget");
        let lvalue = [TypeRef::ByRef {
            element: Box::new(named_type.clone()),
            reference_kind: TypeRefReferenceKind::Lvalue,
        }];
        let rvalue = [TypeRef::ByRef {
            element: Box::new(named_type),
            reference_kind: TypeRefReferenceKind::Rvalue,
        }];
        fn member_identity<'a>(
            owner_id: &'a str,
            parameter_types: &'a [TypeRef],
        ) -> MemberIdentity<'a> {
            MemberIdentity {
                owner_id,
                kind: MemberKind::Constructor,
                is_static: false,
                parameter_arity: parameter_types.len(),
                name: "Widget",
                generic_arity: 0,
                parameter_types,
                parameter_variadics: &[],
                extension_receiver: None,
                return_type: None,
                method_type_parameters: &[],
                type_parameter_bounds: &[],
            }
        }

        let lvalue_id = member_declaration_id(member_identity(owner_id, &lvalue));
        let rvalue_id = member_declaration_id(member_identity(owner_id, &rvalue));
        assert_eq!(
            lvalue_id,
            member_declaration_id(member_identity(owner_id, &lvalue))
        );
        assert_eq!(
            rvalue_id,
            member_declaration_id(member_identity(owner_id, &rvalue))
        );
        assert_ne!(lvalue_id, rvalue_id);
        assert_ne!(
            serde_json::to_value(&lvalue[0]).expect("lvalue JSON"),
            serde_json::to_value(&rvalue[0]).expect("rvalue JSON")
        );
    }

    /// The identity a member had before #19009 is the identity it keeps when no
    /// declared type parameter has a bound. The whole `type_parameter_bounds`
    /// field is hashed only when some parameter has a conjunct, so an unbounded
    /// generic member and every producer that passes `&[]` keep the digest the
    /// pre-#19009 inputs produced. The pinned digests below were read off the
    /// pre-#19009 tree (see the report's before-fix receipt).
    #[test]
    fn empty_and_unbounded_bounds_keep_the_pre_19009_identity() {
        fn identity<'a>(
            owner_id: &'a str,
            parameter_types: &'a [TypeRef],
            method_type_parameters: &'a [String],
            type_parameter_bounds: &'a [Vec<TypeRef>],
        ) -> MemberIdentity<'a> {
            MemberIdentity {
                owner_id,
                kind: MemberKind::Method,
                is_static: false,
                parameter_arity: parameter_types.len(),
                name: "notEmpty",
                generic_arity: method_type_parameters.len(),
                parameter_types,
                parameter_variadics: &[],
                extension_receiver: None,
                return_type: None,
                method_type_parameters,
                type_parameter_bounds,
            }
        }

        // A non-JVM member: no binders at all.
        let nuget_owner = type_declaration_id(TypeIdentity {
            ecosystem: "nuget",
            name: "Example.Client`1",
        });
        let nuget_parameters = [TypeRef::named("System.String")];
        let nuget = member_declaration_id(identity(&nuget_owner, &nuget_parameters, &[], &[]));
        assert_eq!(
            nuget,
            "member.3cf2f7e6ad0ec3fc934dbb265f738bb72c19600716d4ddb952cf8de9c0d73e7b"
        );

        // A JVM member whose single binder is unbounded: the dense positional
        // vector exists and is all-empty, which must hash as if absent.
        let jvm_owner = type_declaration_id(TypeIdentity {
            ecosystem: "jvm",
            name: "fixture.Args",
        });
        let binders = vec!["T".to_owned()];
        let parameters = [TypeRef::TypeParameter {
            name: "T".to_owned(),
        }];
        let absent = member_declaration_id(identity(&jvm_owner, &parameters, &binders, &[]));
        let all_empty = member_declaration_id(identity(
            &jvm_owner,
            &parameters,
            &binders,
            &[Vec::new(), Vec::new()],
        ));
        assert_eq!(absent, all_empty);
        assert_eq!(
            absent,
            "member.1c101126826e085b7115070c013eb23101d64df8ec1092215a6b142b6cc2638d"
        );
    }

    /// Two overloads that differ only in a declared bound must not share an
    /// identity, and neither must a bound that names its own binder collide with
    /// one that names an enclosing binder of the same spelling.
    #[test]
    fn declared_bounds_separate_overloads_and_resolve_binders_by_scope() {
        fn identity<'a>(
            parameter: &'a TypeRef,
            method_type_parameters: &'a [String],
            type_parameter_bounds: &'a [Vec<TypeRef>],
        ) -> MemberIdentity<'a> {
            MemberIdentity {
                owner_id: "type.jvm.fixture.Args",
                kind: MemberKind::Method,
                is_static: true,
                parameter_arity: 1,
                name: "f",
                generic_arity: method_type_parameters.len(),
                parameter_types: std::slice::from_ref(parameter),
                parameter_variadics: &[],
                extension_receiver: None,
                return_type: Some(parameter),
                method_type_parameters,
                type_parameter_bounds,
            }
        }

        let parameter = TypeRef::TypeParameter {
            name: "T".to_owned(),
        };
        let binders = vec!["T".to_owned()];
        let char_sequence = vec![vec![TypeRef::named("java.lang.CharSequence")]];
        let number = vec![vec![TypeRef::named("java.lang.Number")]];
        assert_ne!(
            member_declaration_id(identity(&parameter, &binders, &char_sequence)),
            member_declaration_id(identity(&parameter, &binders, &number))
        );

        // Declared intersection order is part of the identity.
        let object = TypeRef::named("java.lang.Object");
        let contract = TypeRef::named("fixture.Contract");
        let object_first = vec![vec![object.clone(), contract.clone()]];
        let contract_first = vec![vec![contract.clone(), object.clone()]];
        let contract_only = vec![vec![contract.clone()]];
        let object_then_contract =
            member_declaration_id(identity(&parameter, &binders, &object_first));
        assert_ne!(
            object_then_contract,
            member_declaration_id(identity(&parameter, &binders, &contract_first))
        );
        assert_ne!(
            object_then_contract,
            member_declaration_id(identity(&parameter, &binders, &contract_only))
        );

        // A bound naming the member's own binder is encoded by position; the
        // same spelling outside the member's scope is a different binder. A
        // member with no binder of that name must not hash like one that has it.
        let self_bound = vec![vec![TypeRef::Named {
            name: "java.lang.Comparable".to_owned(),
            arguments: vec![TypeRef::TypeParameter {
                name: "T".to_owned(),
            }],
            nullable: false,
        }]];
        let outer_bound = vec![vec![TypeRef::Named {
            name: "java.lang.Comparable".to_owned(),
            arguments: vec![TypeRef::TypeParameter {
                name: "T".to_owned(),
            }],
            nullable: false,
        }]];
        assert_ne!(
            member_declaration_id(identity(&parameter, &binders, &self_bound)),
            member_declaration_id(identity(&parameter, &[], &outer_bound))
        );

        // Renaming the member's binder cannot change the identity: names are
        // metadata, and the bound is encoded by position.
        let renamed = vec!["U".to_owned()];
        let renamed_bound = vec![vec![TypeRef::Named {
            name: "java.lang.Comparable".to_owned(),
            arguments: vec![TypeRef::TypeParameter {
                name: "U".to_owned(),
            }],
            nullable: false,
        }]];
        assert_eq!(
            member_declaration_id(identity(&parameter, &binders, &self_bound)),
            member_declaration_id(identity(&parameter, &renamed, &renamed_bound))
        );
    }
}
