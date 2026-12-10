use super::inverted::{
    CachedCallableAlternatives, ProjectTypes, is_package_level_type, same_overload_family,
};
use crate::scala::graph::syntax::ScalaCallableRole;
use crate::scala::graph_support::ScalaSource;
use crate::scala::wildcard_imports::scala_import_path;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile, default_parent_fq_name};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Type,
    Constructor,
    Method,
    Field,
}

pub struct TargetSpec {
    pub target: CodeUnit,
    pub kind: TargetKind,
    pub owner: Option<CodeUnit>,
    pub owner_name: Option<String>,
    pub family_owners: Vec<CodeUnit>,
    pub receiver_owners: Vec<CodeUnit>,
    pub member_name: String,
    pub target_fq_name: String,
    pub owner_fq_name: Option<String>,
    pub arity: Option<usize>,
    pub callable_alternatives: CachedCallableAlternatives,
    /// Alternatives of the whole same-file overload family (#1327). Candidate
    /// counting for "unique callable" leniency must span the family, while
    /// matching stays on the target's own `callable_alternatives`.
    pub family_callable_alternatives: CachedCallableAlternatives,
    pub is_extension_method: bool,
    pub accepts_field_implementation: bool,
    pub is_object_type: bool,
    pub accepts_apply_role: bool,
    pub accepts_companion_apply_syntax: bool,
}

impl TargetSpec {
    pub fn from_target(
        scala: &dyn ScalaSource,
        token: QueryToken<'_>,
        types: &ProjectTypes,
        target: &CodeUnit,
    ) -> Option<Self> {
        if target.is_class() || scala.is_type_alias(target) {
            let owner_name = scala_display_name(target);
            let is_type_alias = scala.is_type_alias(target);
            let is_object_type = !is_type_alias && target.short_name().ends_with('$');
            let accepts_apply_role =
                !is_type_alias && types.class_accepts_apply_role(scala, target);
            return Some(Self {
                target: target.clone(),
                kind: TargetKind::Type,
                owner: Some(target.clone()),
                family_owners: vec![target.clone()],
                receiver_owners: vec![target.clone()],
                member_name: owner_name.clone(),
                target_fq_name: scala_normalized_fq_name(&target.fq_name()),
                owner_fq_name: Some(scala_normalized_fq_name(&target.fq_name())),
                owner_name: Some(owner_name),
                arity: None,
                callable_alternatives: Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::uncharged(Vec::new()),
                ),
                family_callable_alternatives: Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::uncharged(Vec::new()),
                ),
                is_extension_method: false,
                accepts_field_implementation: false,
                is_object_type,
                accepts_apply_role,
                accepts_companion_apply_syntax: false,
            });
        }

        let owner = owner_of(types, target);
        let owner_name = owner.as_ref().map(scala_display_name);
        let arity = method_signature_arity(scala, target);
        let callable_alternatives = if !target.is_field() && target.is_function() {
            types.effective_callable_alternatives_for(scala, token, target)
        } else {
            Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                Vec::new(),
            ))
        };
        let family_callable_alternatives = if !target.is_field() && target.is_function() {
            let mut alternatives = (**callable_alternatives).clone();
            for sibling in types.definitions_by_fqn(&target.fq_name()) {
                if sibling.is_function()
                    && sibling != *target
                    && same_overload_family(&sibling, target)
                {
                    alternatives.extend(
                        types
                            .effective_callable_alternatives_for(scala, token, &sibling)
                            .iter()
                            .cloned(),
                    );
                }
            }
            Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                alternatives,
            ))
        } else {
            Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                Vec::new(),
            ))
        };
        let has_constructor_role = callable_alternatives.iter().any(|alternative| {
            matches!(
                alternative.role,
                ScalaCallableRole::PrimaryConstructor | ScalaCallableRole::SecondaryConstructor
            )
        });
        let has_ordinary_role = callable_alternatives
            .iter()
            .any(|alternative| alternative.role == ScalaCallableRole::Ordinary);
        let kind = if target.is_field() {
            TargetKind::Field
        } else if target.is_synthetic()
            || owner_name.as_deref() == Some(target.identifier())
            || has_constructor_role && !has_ordinary_role
        {
            TargetKind::Constructor
        } else {
            TargetKind::Method
        };
        let is_extension_method = callable_alternatives
            .iter()
            .any(|alternative| alternative.extension_receiver_type.is_some());
        let accepts_field_implementation = kind == TargetKind::Method
            && types.is_abstract_scala_method(scala, target)
            && callable_alternatives.iter().any(|alternative| {
                alternative.role == ScalaCallableRole::Ordinary && alternative.shape.is_empty()
            });
        let member_name = if kind == TargetKind::Constructor {
            owner_name.clone()?
        } else {
            target.identifier().to_string()
        };
        let member_owners =
            inherited_member_owners(scala, types, &owner, kind, &member_name, arity);
        let accepts_companion_apply_syntax = kind == TargetKind::Method
            && member_name == "apply"
            && companion_apply_owner_is_unambiguous(scala, types, target, owner.as_ref());
        Some(Self {
            target: target.clone(),
            target_fq_name: scala_normalized_fq_name(&target.fq_name()),
            owner_fq_name: owner.as_ref().map(CodeUnit::fq_name),
            owner,
            family_owners: member_owners.family_owners,
            receiver_owners: member_owners.receiver_owners,
            owner_name,
            kind,
            member_name,
            arity,
            callable_alternatives,
            family_callable_alternatives,
            is_extension_method,
            accepts_field_implementation,
            is_object_type: false,
            accepts_apply_role: false,
            accepts_companion_apply_syntax,
        })
    }
}

fn companion_apply_owner_is_unambiguous(
    scala: &dyn ScalaSource,
    types: &ProjectTypes,
    target: &CodeUnit,
    owner: Option<&CodeUnit>,
) -> bool {
    let Some(_owner) = owner else {
        return false;
    };
    if let Some(structural_owner) = scala.structural_parent_of(target) {
        if types.type_accepts_object_roles(scala, &structural_owner) {
            return true;
        }
        return inherited_companion_apply_fallback_is_unambiguous(
            scala,
            types,
            target,
            &structural_owner,
        );
    }
    let normalized_target = scala_normalized_fq_name(&target.fq_name());
    !types
        .definitions_by_normalized_fqn(&normalized_target)
        .iter()
        .filter(|candidate| candidate.is_function() && !same_overload_family(candidate, target))
        .filter_map(|candidate| scala.structural_parent_of(candidate))
        .any(|candidate_owner| types.type_accepts_object_roles(scala, &candidate_owner))
}

fn inherited_companion_apply_fallback_is_unambiguous(
    scala: &dyn ScalaSource,
    types: &ProjectTypes,
    target: &CodeUnit,
    owner: &CodeUnit,
) -> bool {
    let normalized_target = scala_normalized_fq_name(&target.fq_name());
    if types
        .definitions_by_normalized_fqn(&normalized_target)
        .iter()
        .any(|candidate| candidate.is_function() && !same_overload_family(candidate, target))
    {
        return false;
    }

    let Some(companion) = types.unique_inherited_object_companion(scala, owner) else {
        return false;
    };
    std::iter::once(companion.clone())
        .chain(types.exact_ancestors(&companion))
        .all(|candidate_owner| {
            !types
                .exact_member_declarations(scala, &candidate_owner, "apply")
                .into_iter()
                .any(|candidate| {
                    candidate.is_function()
                        && scala.structural_parent_of(&candidate).as_ref() == Some(&candidate_owner)
                })
        })
}

struct InheritedMemberOwners {
    family_owners: Vec<CodeUnit>,
    receiver_owners: Vec<CodeUnit>,
}

#[derive(Clone, PartialEq, Eq)]
enum InheritedMemberState {
    Related(HashSet<CodeUnit>),
    Blocked,
    None,
}

enum DirectMemberState {
    RelatedOverride,
    BlockingDeclaration,
    None,
}

fn inherited_member_owners(
    scala: &dyn ScalaSource,
    types: &ProjectTypes,
    owner: &Option<CodeUnit>,
    kind: TargetKind,
    member_name: &str,
    arity: Option<usize>,
) -> InheritedMemberOwners {
    let Some(owner) = owner else {
        return InheritedMemberOwners {
            family_owners: Vec::new(),
            receiver_owners: Vec::new(),
        };
    };
    let mut family_owners = vec![owner.clone()];
    let mut receiver_owners = vec![owner.clone()];
    if !matches!(kind, TargetKind::Method | TargetKind::Field) {
        return InheritedMemberOwners {
            family_owners,
            receiver_owners,
        };
    }
    let mut seen = HashSet::from_iter([owner.clone()]);
    let mut related_declaration_owners = seen.clone();
    let mut inherited_state_by_owner = HashMap::from_iter([(
        owner.clone(),
        InheritedMemberState::Related(HashSet::from_iter([owner.clone()])),
    )]);
    for descendant in types.exact_descendants(owner) {
        if !seen.insert(descendant.clone()) {
            continue;
        }
        match direct_member_state(scala, types, &descendant, kind, member_name, arity) {
            DirectMemberState::RelatedOverride => {
                related_declaration_owners.insert(descendant.clone());
                inherited_state_by_owner.insert(
                    descendant.clone(),
                    InheritedMemberState::Related(HashSet::from_iter([descendant.clone()])),
                );
                family_owners.push(descendant.clone());
                receiver_owners.push(descendant);
            }
            DirectMemberState::BlockingDeclaration => {
                inherited_state_by_owner.insert(descendant.clone(), InheritedMemberState::Blocked);
            }
            DirectMemberState::None => {
                let state = inherited_member_state_from_ancestors(
                    scala,
                    types,
                    &descendant,
                    kind,
                    member_name,
                    arity,
                    &related_declaration_owners,
                    &inherited_state_by_owner,
                );
                let is_related = matches!(state, InheritedMemberState::Related(_));
                inherited_state_by_owner.insert(descendant.clone(), state);
                if is_related {
                    receiver_owners.push(descendant);
                }
            }
        }
    }
    InheritedMemberOwners {
        family_owners,
        receiver_owners,
    }
}

#[allow(clippy::too_many_arguments)]
fn inherited_member_state_from_ancestors(
    scala: &dyn ScalaSource,
    types: &ProjectTypes,
    descendant: &CodeUnit,
    kind: TargetKind,
    member_name: &str,
    arity: Option<usize>,
    related_declaration_owners: &HashSet<CodeUnit>,
    inherited_state_by_owner: &HashMap<CodeUnit, InheritedMemberState>,
) -> InheritedMemberState {
    let mut related_matches = HashSet::default();
    let mut has_blocking_match = false;
    for ancestor in types.exact_direct_ancestors(descendant) {
        if owner_declares_matching_member(scala, types, &ancestor, kind, member_name, arity) {
            if related_declaration_owners.contains(&ancestor) {
                related_matches.insert(ancestor);
            } else {
                has_blocking_match = true;
            }
            continue;
        }

        match inherited_state_by_owner.get(&ancestor) {
            Some(InheritedMemberState::Related(declarations)) => {
                related_matches.extend(declarations.iter().cloned());
            }
            Some(InheritedMemberState::Blocked) => has_blocking_match = true,
            Some(InheritedMemberState::None) | None => {}
        }
    }
    if has_blocking_match || related_matches.len() > 1 {
        return InheritedMemberState::Blocked;
    }
    if related_matches.len() == 1 {
        InheritedMemberState::Related(related_matches)
    } else {
        InheritedMemberState::None
    }
}

fn direct_member_state(
    scala: &dyn ScalaSource,
    types: &ProjectTypes,
    owner: &CodeUnit,
    kind: TargetKind,
    member_name: &str,
    arity: Option<usize>,
) -> DirectMemberState {
    if types
        .exact_member_declarations(scala, owner, &format!("{member_name}$"))
        .into_iter()
        .any(|unit| {
            unit.is_class()
                && unit.short_name().ends_with('$')
                && scala.structural_parent_of(&unit).as_ref() == Some(owner)
        })
    {
        return DirectMemberState::BlockingDeclaration;
    }
    if kind == TargetKind::Method
        && types
            .exact_member_declarations(scala, owner, member_name)
            .into_iter()
            .any(|unit| {
                unit.is_function()
                    && scala.parent_of(&unit).as_ref() == Some(owner)
                    && method_arity_matches(scala, &unit, arity)
            })
    {
        return DirectMemberState::RelatedOverride;
    }
    if owner_declares_matching_member(scala, types, owner, kind, member_name, arity) {
        DirectMemberState::BlockingDeclaration
    } else {
        DirectMemberState::None
    }
}

fn owner_declares_matching_member(
    scala: &dyn ScalaSource,
    types: &ProjectTypes,
    owner: &CodeUnit,
    kind: TargetKind,
    member_name: &str,
    arity: Option<usize>,
) -> bool {
    types
        .exact_member_declarations(scala, owner, member_name)
        .into_iter()
        .any(|unit| {
            scala.parent_of(&unit).as_ref() == Some(owner)
                && member_matches_target_kind(scala, &unit, kind, arity)
        })
}

pub fn member_matches_target_kind(
    scala: &dyn ScalaSource,
    unit: &CodeUnit,
    kind: TargetKind,
    arity: Option<usize>,
) -> bool {
    match kind {
        TargetKind::Method => {
            (unit.is_function() && method_arity_matches(scala, unit, arity))
                || (unit.is_field() && arity.is_none_or(|arity| arity == 0))
        }
        TargetKind::Field => {
            unit.is_field() || (unit.is_function() && method_arity_matches(scala, unit, Some(0)))
        }
        TargetKind::Type | TargetKind::Constructor => false,
    }
}

pub fn scala_builtin_type_name(type_text: &str) -> Option<&'static str> {
    let simple = scala_simple_type_name(type_text)?;
    match simple {
        "String" => Some("String"),
        "Int" => Some("Int"),
        "Long" => Some("Long"),
        "Double" => Some("Double"),
        "Float" => Some("Float"),
        "Boolean" => Some("Boolean"),
        "Char" => Some("Char"),
        "Byte" => Some("Byte"),
        "Short" => Some("Short"),
        "Unit" => Some("Unit"),
        _ => None,
    }
}

/// Whether both builtin type names sit in Scala's numeric-widening family, in
/// which case a literal of one may still select a parameter of the other
/// during overload resolution and no exact-identity conclusion is safe.
pub fn scala_numeric_builtins(left: &str, right: &str) -> bool {
    const NUMERIC: [&str; 7] = ["Byte", "Short", "Char", "Int", "Long", "Float", "Double"];
    NUMERIC.contains(&left) && NUMERIC.contains(&right)
}

pub use crate::scala::graph::syntax::scala_literal_type_name;

pub fn scala_extension_receiver_matches_resolved(
    extension_receiver_type: Option<&str>,
    receiver_owner: Option<&str>,
    mut resolve_type: impl FnMut(&str) -> Option<String>,
) -> bool {
    let Some(extension_receiver_type) = extension_receiver_type else {
        return true;
    };
    let Some(receiver_owner) = receiver_owner else {
        return false;
    };
    let resolved = resolve_type(extension_receiver_type)
        .or_else(|| scala_builtin_type_name(extension_receiver_type).map(str::to_string))
        .unwrap_or_else(|| extension_receiver_type.to_string());
    scala_normalized_fq_name(&resolved) == scala_normalized_fq_name(receiver_owner)
}

pub fn resolved_extension_receiver_type(
    scala: &dyn ScalaSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    metadata: &brokk_bifrost_core::analyzer::model::SignatureMetadata,
) -> Option<String> {
    let path = metadata
        .extension_receiver_type_identity()
        .and_then(|identity| identity.nominal_name())
        .map(|name| name.path().to_vec())
        .or_else(|| {
            scala
                .canonical_source_facts(unit.source())
                .and_then(|bundle| {
                    bundle
                        .for_unit(unit)
                        .filter_map(|fact| fact.callable.as_ref())
                        .find_map(|callable| callable.extension_receiver_type_path.clone())
                })
        });
    let Some(path) = path else {
        // Keep unsupported receiver syntax as an unresolved comparison label;
        // it is never parsed into a declaration identity.
        return metadata.extension_receiver_type().map(str::to_string);
    };
    Some(
        scala_resolve_declared_type_path(scala, token, unit.source(), unit.package_name(), &path)
            .unwrap_or_else(|| path.join(".")),
    )
}

fn scala_resolve_declared_type_path(
    scala: &dyn ScalaSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    package_name: &str,
    path: &[String],
) -> Option<String> {
    let simple = path.last()?.as_str();
    if path.len() == 1
        && let Some(builtin) = scala_builtin_type_name(simple)
    {
        return Some(builtin.to_string());
    }
    let base = path.join(".");

    for import in scala.import_info_of(token, file) {
        let Some(path) = scala_import_path(&import) else {
            continue;
        };
        if import.is_wildcard {
            for package in import_candidate_fq_names(&path, package_name) {
                if let Some(fqn) = scala_declared_type_in_package(scala, &package, simple) {
                    return Some(fqn);
                }
            }
            continue;
        }

        // `ImportInfo::local_name` is the shared `alias ?? identifier ??
        // tail-of-structured-path` desugar; scala's `identifier` is already
        // alias-resolved at construction, so this agrees with the old
        // `identifier ?? terminal-of(path)` fallback exactly.
        if import.local_name() != Some(simple) {
            continue;
        }
        for candidate in import_candidate_fq_names(&path, package_name) {
            if let Some(fqn) = scala_declared_type_fqn(scala, &candidate) {
                return Some(fqn);
            }
        }
    }

    if let Some(fqn) = scala_declared_type_in_package(scala, package_name, simple) {
        return Some(fqn);
    }
    if path.len() > 1 {
        for candidate in import_candidate_fq_names(&base, package_name) {
            if let Some(fqn) = scala_declared_type_fqn(scala, &candidate) {
                return Some(fqn);
            }
        }
    }
    scala_declared_type_fqn(scala, &base)
}

fn scala_declared_type_in_package(
    scala: &dyn ScalaSource,
    package_name: &str,
    simple: &str,
) -> Option<String> {
    preferred_scala_type(
        scala
            .types_in_package(package_name, simple)
            .iter()
            .filter(|unit| is_package_level_type(unit)),
    )
    .map(|unit| unit.fq_name())
}

fn scala_declared_type_fqn(scala: &dyn ScalaSource, fqn: &str) -> Option<String> {
    let normalized = scala_normalized_fq_name(fqn);
    preferred_scala_type(
        scala
            .definitions_by_normalized_fqn(&normalized)
            .iter()
            .filter(|unit| unit.is_class()),
    )
    .map(|unit| unit.fq_name())
}

pub fn preferred_scala_type<'a>(
    units: impl IntoIterator<Item = &'a CodeUnit>,
) -> Option<&'a CodeUnit> {
    let mut first = None;
    for unit in units {
        if first.is_none() {
            first = Some(unit);
        }
        if !unit.short_name().ends_with('$') {
            return Some(unit);
        }
    }
    first
}

fn scala_simple_type_name(type_text: &str) -> Option<&str> {
    let base =
        crate::scala::scala_type_text_head(type_text.trim(), &['[', '(', '{', ' ', '<']).trim();
    if base.is_empty() {
        return None;
    }
    Some(
        brokk_bifrost_core::analyzer::symbol_path::symbol_path_segments(Language::Scala, base)
            .pop()
            .unwrap_or(base),
    )
}

pub fn method_arity_matches(
    scala: &dyn ScalaSource,
    unit: &CodeUnit,
    target_arity: Option<usize>,
) -> bool {
    let Some(target_arity) = target_arity else {
        return true;
    };
    method_signature_arity(scala, unit).is_none_or(|arity| arity == target_arity)
}

pub fn method_signature_arity(scala: &dyn ScalaSource, unit: &CodeUnit) -> Option<usize> {
    scala
        .signature_metadata(unit)
        .into_iter()
        .find_map(|metadata| {
            metadata
                .callable_arity()
                .map(|arity| arity.total())
                .or_else(|| metadata.extension_receiver_type().is_some().then_some(0))
        })
}

fn owner_of(types: &ProjectTypes, target: &CodeUnit) -> Option<CodeUnit> {
    if let Some(owner) = types.projected_structural_parent(target) {
        return owner.is_class().then_some(owner);
    }

    // The package-qualified owner is a pure segment pop on `target`'s own
    // structured `fq()` (shared with `CodeUnitIndex::parent_of`), not a re-guess of
    // where the legacy short_name string's last `.` falls plus a manual
    // package re-qualification (this branch's old body did exactly that
    // reconstruction by hand).
    if let Some(owner_fq) = default_parent_fq_name(target)
        && let Some(owner) = types
            .definitions_by_fqn(&owner_fq)
            .into_iter()
            .find(|unit| unit.is_class())
    {
        return Some(owner);
    }

    None
}

pub fn import_candidate_fq_names(path: &str, package_name: &str) -> HashSet<String> {
    let mut candidates = HashSet::from_iter([path.to_string()]);
    if !package_name.is_empty() && !path.starts_with(&format!("{package_name}.")) {
        candidates.insert(format!("{package_name}.{path}"));
    }
    candidates
}

pub fn import_candidate_owner_fq_names(path: &str, package_name: &str) -> HashSet<String> {
    let mut owners = HashSet::default();
    for candidate in import_candidate_fq_names(path, package_name) {
        owners.insert(candidate.clone());
        if !candidate.ends_with('$') {
            owners.insert(format!("{candidate}$"));
        }
    }
    owners
}

pub fn package_name_of(scala: &dyn ScalaSource, file: &ProjectFile) -> Option<String> {
    scala
        .declarations(file)
        .into_iter()
        .find(|unit| !unit.is_file_scope())
        .map(|unit| unit.package_name().to_string())
}

pub fn scala_normalized_fq_name(fq_name: &str) -> String {
    crate::scala::scala_normalize_full_name(fq_name)
}

pub fn scala_display_name(unit: &CodeUnit) -> String {
    crate::scala::scala_short_name_terminal_segment(unit.short_name())
        .trim_end_matches('$')
        .to_string()
}

#[cfg(test)]
mod backtick_type_name_tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#7026: a backtick type name was cut at its space")]
    fn scala_backtick_type_last_segments() {
        for (input, expected) in [
            ("`A B`", "`A B`"),
            ("pkg.`A B`", "`A B`"),
            ("pkg.`A.B`", "`A.B`"),
            ("`A B`[Int]", "`A B`"),
            ("`A B` with `C D`", "`A B`"),
            ("`A B", "`A B"),
            ("Foo", "Foo"),
            ("pkg.Foo[Bar]", "Foo"),
            ("Foo[Bar] with Baz", "Foo"),
            ("`α β`", "`α β`"),
        ] {
            assert_eq!(
                super::scala_simple_type_name(input),
                Some(expected),
                "{input}"
            );
        }
    }
}
