//! Kotlin type-name resolution (#1237).
//!
//! Turns a name as *spelled* in Kotlin source (`Base`, `Outer.Inner`,
//! `lib.Base`, an aliased `Parent`) into the fully-qualified name it denotes,
//! then into a workspace declaration or an entry in the shared JVM dependency
//! index.
//!
//! # How Kotlin resolves a name
//!
//! For a dotted name, Kotlin resolves the *first* segment as a name in scope
//! and descends from there; only if that fails is the whole name treated as
//! absolute. This is the one place Kotlin differs sharply from Scala, which
//! also searches enclosing packages — `lib.Base` written inside package `app`
//! never means `app.lib.Base` in Kotlin.
//!
//! A single segment is looked for, in order:
//!
//! 1. the enclosing declarations of the reference site (a class can name its
//!    own nested types without qualification), and the nested types those
//!    declarations inherit;
//! 2. an explicit import, under its alias when it has one;
//! 3. the file's own package;
//! 4. star imports — and if two star imports bind the same simple name to
//!    different owners the reference is *ambiguous*, which Kotlin rejects, so
//!    resolution reports the ambiguity instead of picking a winner;
//! 5. Kotlin's default imports (`kotlin.*`, `java.lang.*`, …).
//!
//! Every tier is a lookup against a caller-supplied "does this fully-qualified
//! name exist" predicate, so the same ladder serves workspace-source
//! resolution, hierarchy resolution, and jar-backed dependency resolution
//! without three copies of the precedence rules.

use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language, ProjectFile};

use crate::kotlin::graph_support::KotlinSource;
use crate::kotlin::imports::{KOTLIN_DEFAULT_IMPORT_PACKAGES, kotlin_import_path};
use crate::proof::{
    JvmActiveSemanticModel, JvmModelDisposition, JvmNameProof, prove_against_active_model,
};
use crate::realm::JvmSourceRealm;

/// How many levels of inherited scope a nested-type lookup will walk.
///
/// Inherited nested types are rare and deep chains rarer still; a small cap
/// keeps a cyclic or pathological hierarchy from turning one name lookup into
/// an unbounded traversal.
const MAX_INHERITED_SCOPE_DEPTH: usize = 4;

/// What a spelled Kotlin type name denotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KotlinTypeName {
    /// Exactly one fully-qualified name is in scope for this spelling.
    Resolved(String),
    /// Several star imports bind the spelling to different owners. Kotlin
    /// rejects such a reference, so this is a real answer, not a failure to
    /// look hard enough.
    Ambiguous,
    /// Nothing in scope spells this name.
    Unresolved,
}

impl KotlinTypeName {
    pub fn resolved(self) -> Option<String> {
        match self {
            Self::Resolved(fqn) => Some(fqn),
            Self::Ambiguous | Self::Unresolved => None,
        }
    }
}

/// Everything about a reference site that affects which names it can see.
pub struct KotlinNameScope<'a> {
    /// The package the referencing file declares.
    pub package_name: &'a str,
    /// The file's imports, in source order.
    pub imports: &'a [ImportInfo],
    /// Fully-qualified names of declarations enclosing the reference site plus
    /// any they inherit from, innermost first.
    pub scope_owners: Vec<String>,
}

/// Resolve `name` against `scope`, asking `exists` whether a candidate
/// fully-qualified name is real.
pub fn resolve_kotlin_type_name(
    name: &str,
    scope: &KotlinNameScope<'_>,
    mut exists: impl FnMut(&str) -> bool,
) -> KotlinTypeName {
    resolve_kotlin_type_name_fallible(name, scope, |candidate| {
        Ok::<_, std::convert::Infallible>(exists(candidate))
    })
    .unwrap_or_else(|never| match never {})
}

fn resolve_kotlin_type_name_fallible<E>(
    name: &str,
    scope: &KotlinNameScope<'_>,
    mut exists: impl FnMut(&str) -> Result<bool, E>,
) -> Result<KotlinTypeName, E> {
    let name = name.trim();
    if name.is_empty() {
        return Ok(KotlinTypeName::Unresolved);
    }

    let (head, rest) = match name.split_once('.') {
        Some((head, rest)) => (head, Some(rest)),
        None => (name, None),
    };

    match resolve_kotlin_head_segment(head, scope, &mut exists)? {
        KotlinTypeName::Ambiguous => return Ok(KotlinTypeName::Ambiguous),
        KotlinTypeName::Resolved(head_fqn) => {
            let candidate = match rest {
                Some(rest) => format!("{head_fqn}.{rest}"),
                None => head_fqn,
            };
            if exists(&candidate)? {
                return Ok(KotlinTypeName::Resolved(candidate));
            }
        }
        KotlinTypeName::Unresolved => {}
    }

    // Nothing in scope claimed the leading segment, so the name can only be
    // absolute.
    if exists(name)? {
        return Ok(KotlinTypeName::Resolved(name.to_string()));
    }
    Ok(KotlinTypeName::Unresolved)
}

/// Resolve one unqualified segment through Kotlin's visibility tiers.
fn resolve_kotlin_head_segment<E>(
    head: &str,
    scope: &KotlinNameScope<'_>,
    exists: &mut impl FnMut(&str) -> Result<bool, E>,
) -> Result<KotlinTypeName, E> {
    for owner in &scope.scope_owners {
        let candidate = format!("{owner}.{head}");
        if exists(&candidate)? {
            return Ok(KotlinTypeName::Resolved(candidate));
        }
    }

    for import in scope.imports {
        if import.is_wildcard {
            continue;
        }
        if import.local_name() != Some(head) {
            continue;
        }
        let Some(path) = kotlin_import_path(import) else {
            continue;
        };
        // An explicit import binds the name whether or not the workspace can
        // see the target, so this tier is terminal: falling through to the
        // package tier would resolve a name the import has already claimed.
        return Ok(if exists(&path)? {
            KotlinTypeName::Resolved(path)
        } else {
            KotlinTypeName::Unresolved
        });
    }

    let same_package = qualify(scope.package_name, head);
    if exists(&same_package)? {
        return Ok(KotlinTypeName::Resolved(same_package));
    }

    let mut star_match: Option<String> = None;
    for import in scope.imports {
        if !import.is_wildcard {
            continue;
        }
        let Some(path) = kotlin_import_path(import) else {
            continue;
        };
        let candidate = qualify(&path, head);
        if !exists(&candidate)? {
            continue;
        }
        match star_match.as_deref() {
            Some(existing) if existing != candidate => return Ok(KotlinTypeName::Ambiguous),
            _ => star_match = Some(candidate),
        }
    }
    if let Some(candidate) = star_match {
        return Ok(KotlinTypeName::Resolved(candidate));
    }

    for package in KOTLIN_DEFAULT_IMPORT_PACKAGES {
        let candidate = qualify(package.rendered, head);
        if exists(&candidate)? {
            return Ok(KotlinTypeName::Resolved(candidate));
        }
    }

    Ok(KotlinTypeName::Unresolved)
}

fn qualify(package_name: &str, name: &str) -> String {
    brokk_bifrost_core::analyzer::common::qualify_dotted_name(package_name, name)
}

/// A resolved Kotlin type: either a declaration in the workspace or a type
/// known only through the shared JVM dependency realm.
///
/// The external arm carries no payload. The only thing Kotlin's ladder does
/// with it is discard it -- [`resolve_kotlin_type_name_in_file`] answers `None`
/// for a name that is not a workspace declaration, and
/// [`kotlin_type_name_is_known_in_file`] answers `true` for either arm -- and
/// the type it would carry, `JvmExternalType`, is parked in
/// `brokk-bifrost-analysis` with `analyzer/jvm/`. See
/// [`crate::kotlin::graph_support`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KotlinTypeResolution {
    Source(CodeUnit),
    External,
}

/// The workspace declaration a spelled type name denotes, if any.
///
/// Returns `None` for a name that only exists in a dependency jar: external
/// types are not workspace declarations and must never be fabricated as
/// `CodeUnit`s. Use [`kotlin_type_name_is_known_in_file`] to ask the weaker
/// question "does this name exist at all".
pub fn resolve_kotlin_type_name_in_file(
    source: &dyn KotlinSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
) -> Result<Option<CodeUnit>, crate::ExternalDataStop> {
    Ok(
        match resolve_kotlin_type_name_with_external(source, token, file, raw_name)? {
            Some(KotlinTypeResolution::Source(unit)) => Some(unit),
            _ => None,
        },
    )
}

/// Whether a spelled type name resolves to anything the analyzer knows: a
/// workspace declaration or a type from the shared JVM dependency realm.
pub fn kotlin_type_name_is_known_in_file(
    source: &dyn KotlinSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
) -> Result<bool, crate::ExternalDataStop> {
    Ok(resolve_kotlin_type_name_with_external(source, token, file, raw_name)?.is_some())
}

pub fn resolve_kotlin_type_name_with_external(
    source: &dyn KotlinSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
) -> Result<Option<KotlinTypeResolution>, crate::ExternalDataStop> {
    resolve_kotlin_type_name_with_external_in_realm(source, token, file, raw_name, None)
}

pub fn resolve_kotlin_type_name_with_external_in_realm(
    source: &dyn KotlinSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
    realm: Option<&JvmSourceRealm<'_>>,
) -> Result<Option<KotlinTypeResolution>, crate::ExternalDataStop> {
    let package_name = source.package_name_of(file).unwrap_or_default();
    let imports = source.import_info_of(token, file);
    let scope = KotlinNameScope {
        package_name: &package_name,
        imports: &imports,
        // A name spelled at file level sees no enclosing declaration.
        scope_owners: Vec::new(),
    };
    resolve_kotlin_type_name_in_scope(source, token, raw_name, &scope, realm)
}

/// What every retained surface proves about `raw_name` looked up against a
/// caller-supplied `scope`: the scope's imports, the file's own package, star
/// imports, default imports, the wider JVM source realm (when `realm` is
/// supplied), the retained external dependency index, and the active dependency
/// model.
///
/// This is the tri-state-preserving sibling of
/// [`resolve_kotlin_type_name_in_scope`]: that function folds `Ambiguous` into
/// `None` because a caller just wants "the" resolved unit, but a diagnostic
/// collector must not conflate the two. [`KotlinTypeName::Ambiguous`] is a real
/// answer -- Kotlin itself rejects the reference -- not evidence that a
/// declaration is missing, so it becomes [`JvmNameProof::Ambiguous`] and never
/// an error.
///
/// Every tier here reads retained state. In particular the external tier peeks:
/// see [`crate::proof`] on why a diagnostic may not build the jar index.
pub fn kotlin_type_name_proof(
    source: &dyn KotlinSource,
    token: QueryToken<'_>,
    scope: &KotlinNameScope<'_>,
    raw_name: &str,
    realm: Option<&JvmSourceRealm<'_>>,
    model: &dyn JvmActiveSemanticModel,
) -> JvmNameProof {
    match resolve_kotlin_type_name(raw_name, scope, |candidate| {
        kotlin_realm_type_exists(source, token, candidate, realm)
    }) {
        KotlinTypeName::Resolved(_) => return JvmNameProof::Workspace,
        // The head-segment walk stops at the second competing star import, so
        // two is what it observed, not a count of every route that could
        // compete. Both routes it saw were workspace declarations.
        KotlinTypeName::Ambiguous => {
            return JvmNameProof::Ambiguous {
                boundaries: vec![BoundaryStatus::WorkspaceLocal; 2],
            };
        }
        KotlinTypeName::Unresolved => {}
    }

    let access_package = scope.package_name;
    let retained = source.retained_external_index();
    if retained.is_readable() {
        match resolve_kotlin_type_name(raw_name, scope, |candidate| {
            source.retained_external_qualified_name_exists(candidate, access_package)
        }) {
            KotlinTypeName::Resolved(_) => return JvmNameProof::ExternalIndexed,
            KotlinTypeName::Ambiguous => {
                return JvmNameProof::Ambiguous {
                    boundaries: vec![BoundaryStatus::ExternalIndexed; 2],
                };
            }
            KotlinTypeName::Unresolved => {}
        }
    }

    prove_against_active_model(retained, model, || {
        // Kotlin's own tiers decide which spelling the model is asked about, so
        // an unrelated dependency type that merely shares the simple name
        // cannot silence a real error.
        let mut matched = JvmModelDisposition::Absent;
        let mut extraction_gap = None;
        let decided = resolve_kotlin_type_name(raw_name, scope, |candidate| {
            match model.qualified_name_disposition(candidate) {
                JvmModelDisposition::Absent => {
                    extraction_gap = model.extraction_gap(candidate);
                    extraction_gap.is_some()
                }
                found => {
                    matched = found;
                    true
                }
            }
        });
        if let Some(gap) = extraction_gap {
            return Err(gap);
        }
        Ok(match decided {
            KotlinTypeName::Resolved(_) => matched,
            // Two star imports both name a modelled type: the spelling exists
            // and denotes neither one in particular.
            KotlinTypeName::Ambiguous => JvmModelDisposition::Conflicting { declarations: 2 },
            KotlinTypeName::Unresolved => JvmModelDisposition::Absent,
        })
    })
}

fn resolve_kotlin_type_name_in_scope(
    source: &dyn KotlinSource,
    token: QueryToken<'_>,
    raw_name: &str,
    scope: &KotlinNameScope<'_>,
    realm: Option<&JvmSourceRealm<'_>>,
) -> Result<Option<KotlinTypeResolution>, crate::ExternalDataStop> {
    let source_first = resolve_kotlin_type_name(raw_name, scope, |candidate| {
        kotlin_realm_type_exists(source, token, candidate, realm)
    });
    if let KotlinTypeName::Resolved(fqn) = source_first
        && let Some(unit) = kotlin_realm_type_by_fqn(source, token, &fqn, realm)
    {
        return Ok(Some(KotlinTypeResolution::Source(unit)));
    }

    if source.external_index_is_empty()? {
        return Ok(None);
    }
    let access_package = scope.package_name;
    let resolution = resolve_kotlin_type_name_fallible(raw_name, scope, |candidate| {
        source.external_qualified_name_exists(candidate, access_package)
    })?;
    let Some(fqn) = resolution.resolved() else {
        return Ok(None);
    };
    Ok(source
        .external_qualified_name_exists(&fqn, access_package)?
        .then_some(KotlinTypeResolution::External))
}

pub fn kotlin_source_type_by_fqn<S: KotlinSource + ?Sized>(
    source: &S,
    token: QueryToken<'_>,
    fqn: &str,
) -> Option<CodeUnit> {
    let mut result = None;
    source.with_usage_definitions(token, &mut |definitions| {
        result = definitions
            .fqn(fqn)
            .into_iter()
            .find(|unit| unit.is_class() && unit.fq_name() == fqn && !unit.is_synthetic());
    });
    result
}

/// A type named `fqn` anywhere in the JVM realm: Kotlin's own declarations
/// first, then the Java and Scala members when a realm view is supplied.
///
/// Kotlin's own index is consulted first so a same-language declaration always
/// wins a tie, and so a realm-less caller pays nothing.
pub fn kotlin_realm_type_by_fqn<S: KotlinSource + ?Sized>(
    source: &S,
    token: QueryToken<'_>,
    fqn: &str,
    realm: Option<&JvmSourceRealm<'_>>,
) -> Option<CodeUnit> {
    if let Some(unit) = kotlin_source_type_by_fqn(source, token, fqn) {
        return Some(unit);
    }
    realm?
        .peer_types_by_fqn(fqn, Language::Kotlin)
        .into_iter()
        .next()
}

pub fn kotlin_realm_type_exists<S: KotlinSource + ?Sized>(
    source: &S,
    token: QueryToken<'_>,
    fqn: &str,
    realm: Option<&JvmSourceRealm<'_>>,
) -> bool {
    kotlin_realm_type_by_fqn(source, token, fqn, realm).is_some()
}

/// The scope owners visible inside `owner`: the declaration itself, each of its
/// lexical owners, and the nested-type scopes each of those inherits, across
/// the whole JVM realm when a realm view is supplied.
pub fn kotlin_scope_owners_for<S: KotlinSource + ?Sized>(
    source: &S,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    realm: Option<&JvmSourceRealm<'_>>,
) -> Vec<String> {
    kotlin_scope_owners_for_with(source, token, owner, realm, &mut |fqn| {
        kotlin_realm_type_by_fqn(source, token, fqn, realm)
    })
}

/// [`kotlin_scope_owners_for`] over a caller-owned exact type index.
///
/// Whole-workspace hierarchy inversion has already enumerated every Kotlin
/// class declaration before it resolves a single supertype. Reusing those
/// generation-consistent rows keeps inherited-scope discovery from issuing a
/// point definition query for every class it visits.
pub(crate) fn kotlin_scope_owners_for_with<S: KotlinSource + ?Sized>(
    source: &S,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    realm: Option<&JvmSourceRealm<'_>>,
    type_by_fqn: &mut dyn FnMut(&str) -> Option<CodeUnit>,
) -> Vec<String> {
    let mut owners = kotlin_lexical_owner_chain(Some(owner.clone()), |unit| {
        CodeUnitIndex::parent_of(source, unit)
    })
    .into_iter()
    .map(|unit| unit.fq_name())
    .collect::<Vec<_>>();

    // Inherited nested types: a class can name a type its superclass declares.
    // Resolving a Kotlin supertype here uses the lexical scope only, and a
    // peer's supertypes come from the owning analyzer's memo, so this cannot
    // re-enter itself; the depth cap bounds a chain that a malformed or cyclic
    // hierarchy could otherwise make unbounded.
    let lexical = owners.clone();
    let mut frontier = lexical.clone();
    for _ in 0..MAX_INHERITED_SCOPE_DEPTH {
        let mut next = Vec::new();
        for fqn in &frontier {
            for ancestor in
                kotlin_lexical_direct_ancestor_fqns(source, token, fqn, realm, type_by_fqn)
            {
                if !owners.contains(&ancestor) {
                    owners.push(ancestor.clone());
                    next.push(ancestor);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    owners
}

/// Collect a Kotlin declaration's lexical owner chain, innermost first.
pub fn kotlin_lexical_owner_chain(
    mut current: Option<CodeUnit>,
    mut parent_of: impl FnMut(&CodeUnit) -> Option<CodeUnit>,
) -> Vec<CodeUnit> {
    let mut owners = Vec::new();
    while let Some(unit) = current {
        current = parent_of(&unit);
        owners.push(unit);
    }
    owners
}

/// Direct supertype fully-qualified names of `fqn`.
///
/// A Kotlin declaration's supertypes are resolved with lexical scope only, so
/// inherited-scope discovery cannot recurse into itself. A declaration another
/// realm member owns is that member's to resolve (#2918): this analyzer holds
/// neither the peer file's imports nor its spelled supertypes -- both reads
/// refuse a foreign file -- so resolving the peer's `extends` clause here
/// would apply Kotlin's ladder to an empty import list. The realm asks the
/// owning analyzer for its own answer instead.
pub fn kotlin_lexical_direct_ancestor_fqns<S: KotlinSource + ?Sized>(
    source: &S,
    token: QueryToken<'_>,
    fqn: &str,
    realm: Option<&JvmSourceRealm<'_>>,
    type_by_fqn: &mut dyn FnMut(&str) -> Option<CodeUnit>,
) -> Vec<String> {
    let Some(owner) = type_by_fqn(fqn) else {
        return Vec::new();
    };
    if owner.source().language() != Language::Kotlin {
        // `type_by_fqn` yields Kotlin's own declarations or peers the realm
        // returned, so a non-Kotlin owner always has a realm and an owning
        // member behind it.
        let realm = realm.expect("a non-Kotlin type can only have come from the JVM realm");
        return realm
            .peer_direct_ancestor_fqns(&owner, Language::Kotlin)
            .expect("a type the JVM realm returned is owned by one of its members");
    }
    let lexical_owners = kotlin_lexical_owner_chain(Some(owner.clone()), |unit| {
        CodeUnitIndex::parent_of(source, unit)
    })
    .into_iter()
    .map(|unit| unit.fq_name())
    .collect::<Vec<_>>();
    let imports = source.import_info_of(token, owner.source());
    let scope = KotlinNameScope {
        package_name: owner.package_name(),
        imports: &imports,
        scope_owners: lexical_owners,
    };
    source
        .raw_supertypes_of(&owner)
        .iter()
        .filter_map(|spelled| {
            resolve_kotlin_type_name(spelled, &scope, |candidate| {
                type_by_fqn(candidate).is_some()
            })
            .resolved()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_type_ladder_stops_after_first_refusal() {
        let scope = KotlinNameScope {
            package_name: "example",
            imports: &[],
            scope_owners: Vec::new(),
        };
        let mut probes = Vec::new();
        let result = resolve_kotlin_type_name_fallible("Missing", &scope, |candidate| {
            probes.push(candidate.to_owned());
            if probes.len() == 1 {
                Ok(false)
            } else {
                Err(crate::ExternalDataStop::NotPrepared)
            }
        });
        assert!(matches!(result, Err(crate::ExternalDataStop::NotPrepared)));
        assert_eq!(
            probes.len(),
            2,
            "later default imports must not be probed: {probes:?}"
        );
    }
}
