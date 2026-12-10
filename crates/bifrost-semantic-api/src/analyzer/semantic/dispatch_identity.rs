use crate::analyzer::semantic::ids::{SourceAnchor, SourcePosition, SourceSpan, WorkspaceMountId};
use brokk_bifrost_core::path_utils::path_suffix_key;
use std::borrow::Cow;
use std::path::Path;

/// First native semantic-model schema with explicit Ruby member domains.
pub const RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION: u32 = 49;

/// Split a resolved or authored qualified callee symbol into `(owner FQN,
/// member)`. It strips an optional trailing parameter list, then splits the
/// final dotted segment as the member. It returns `None` when no owner qualifier
/// is present. The parameter types are intentionally discarded: an unmaterialized
/// callee cannot recover them, so the canonical identity never depends on them
/// (#1978). This reads a resolved or authored call-target string, not a
/// `CodeUnit` name accessor, so it does not re-infer declaration structure.
pub fn split_qualified_member(symbol: &str) -> Option<(&str, &str)> {
    split_owner_member(callable_symbol_head(symbol))
}

/// Split a schema-49 Ruby member-domain spelling. The last separator owns
/// the member; earlier `::` separators remain part of its constant owner.
pub fn split_ruby_member_domain(symbol: &str) -> Option<(&str, &str, bool)> {
    let head = callable_symbol_head(symbol);
    let domain_separator = head.rfind('#').or_else(|| head.rfind("::"))?;
    if head.rfind('.').is_some_and(|dot| dot > domain_separator) {
        return None;
    }
    let (owner, member, is_static) = if let Some((owner, member)) = head.rsplit_once('#') {
        (owner, member, false)
    } else {
        let (owner, member) = head.rsplit_once("::")?;
        (owner, member, true)
    };
    let (owner, member) = (owner.trim(), member.trim());
    (!owner.is_empty() && !member.is_empty()).then_some((owner, member, is_static))
}

/// Interpret a summary target in its pack's language and schema.
pub fn authored_procedure_target_identity_for_pack<'a>(
    language: &str,
    schema_version: u32,
    path: &str,
    symbol: &'a str,
) -> Option<(Cow<'a, str>, &'a str)> {
    if language == "ruby"
        && schema_version >= RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION
        && let Some((owner, member, _)) = split_ruby_member_domain(symbol)
    {
        return Some((Cow::Borrowed(owner), member));
    }
    authored_procedure_target_identity(path, symbol)
}

/// Split the final dotted segment of a caller-supplied qualified name value,
/// not source text. Both sides must be non-empty and are returned trimmed.
/// A member segment may itself begin with a dot, as CLR special names `.ctor`
/// and `.cctor` do. Preserve that leading dot instead of moving it to the owner.
/// Parameter lists remain part of the member spelling for exact-name lookup.
pub fn split_owner_member(head: &str) -> Option<(&str, &str)> {
    let (owner, member) = head.rsplit_once('.')?;
    let (owner, member) = if let Some(prefix) = owner.strip_suffix('.') {
        (prefix, &head[owner.len()..])
    } else {
        (owner, member)
    };
    (!owner.is_empty() && !member.is_empty()).then_some((owner.trim(), member.trim()))
}

/// A callee symbol without its optional trailing parameter list. The parameter
/// types never enter a canonical identity, so every reader of an authored or
/// resolved symbol cuts them off the same way (#1978).
fn callable_symbol_head(symbol: &str) -> &str {
    symbol.split_once('(').map_or(symbol, |(head, _tail)| head)
}

/// The owner identity of a module-level declaration: the declaring file's
/// workspace-relative path with its extension removed, rendered slash-canonical
/// (#2610).
///
/// A module-level function in JavaScript, TypeScript, PHP without a namespace,
/// or Ruby has no owner segment in its fully-qualified name and no package, so
/// nothing in the name alone can qualify it. Its module is what does: `src/run`
/// for `src/run.ts`. The rendering reads [`Path`] components rather than the
/// platform path string, so a Windows workspace and a Unix one publish the same
/// owner for the same file, and an authored `path` and a workspace declaration
/// meet on one spelling.
pub fn module_identity_owner(rel_path: &Path) -> Option<String> {
    path_suffix_key(&rel_path.with_extension(""))
}

/// The canonical `(owner, member)` identity one authored procedure target
/// names.
///
/// An authored target carries a `path` beside its `symbol`, and the symbol has
/// two forms. A qualified symbol (`Acme.run`) names its own owner and the path
/// is only provenance. A bare symbol (`run`) is a module-level declaration: the
/// module the `path` names is its owner, so it keys on
/// [`module_identity_owner`] of that path. Both forms produce the same identity
/// the declaration side builds in `modeled_procedure_key`, which is what lets a
/// reviewed summary bind a workspace declaration.
pub fn authored_procedure_target_identity<'a>(
    path: &str,
    symbol: &'a str,
) -> Option<(Cow<'a, str>, &'a str)> {
    if let Some((owner, member)) = split_qualified_member(symbol) {
        return Some((Cow::Borrowed(owner), member));
    }
    let member = callable_symbol_head(symbol).trim();
    if member.is_empty() {
        return None;
    }
    Some((Cow::Owned(module_identity_owner(Path::new(path))?), member))
}

#[doc(hidden)]
pub fn modeled_external_zero_source_anchor() -> SourceAnchor {
    let position = SourcePosition::new(0, 0, 0);
    let span = SourceSpan::new(position, position).expect("zero-width sentinel span is ordered");
    SourceAnchor::new(span, 0)
}

/// Stable sentinel mount for synthetic unmaterialized-external identities. The
/// mount and path are provenance only; both the boundary locator and the bound
/// summary artifact key use them, so the two compare equal (#1978).
#[doc(hidden)]
pub fn unmaterialized_external_mount() -> WorkspaceMountId {
    WorkspaceMountId::hash_bytes(b"bifrost.unmaterialized-external.mount.v1")
}
