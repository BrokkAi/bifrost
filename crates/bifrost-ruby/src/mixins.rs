//! Ruby's mixin facts: the parser-side extraction of `include`/`prepend`/
//! `extend` arguments out of a class or module body, and the encode/decode pair
//! that round-trips them (together with the true superclass) through the
//! analyzer's persisted `supertype_lookup_paths` column.
//!
//! The *read* of that persisted state stays in `analyzer/ruby/mixins.rs`:
//! `RubyAnalyzer::forward_owner_relation_facts` calls
//! `TreeSitterAnalyzer::fetch_file_state`, whose `Arc<FileState>` is
//! crate-private to `brokk-bifrost-analysis`. It decodes with
//! [`decode_owner_relation`] and hands the resulting [`RubyOwnerRelationFact`]s
//! back across the crate line, which is why this module owns the fact type and
//! the decoder but not the accessor.

use crate::declarations::{extract_name_path, ruby_node_text};
use crate::graph_support::RubySource;
use brokk_bifrost_core::analyzer::type_relations::{TypeRelation, TypeRelationKind};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::Node;

/// A constant path written as a superclass or a mixin argument, with the
/// lexical context Ruby's constant lookup needs (#7287).
///
/// Ruby resolves a relative head through `Module.nesting` (innermost first),
/// then the ancestors of the innermost scope, then `Object`; an absolute
/// `::Head` is always `Object::Head`. The `$`-joined path alone cannot tell
/// `class C < ::Base` from `class C < Base` inside `module Outer`, so both the
/// leading `::` and the nesting are persisted with the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RubyConstantPath {
    /// The written segments, without a leading `::`.
    pub segments: Vec<String>,
    /// Whether the path starts with `::`.
    pub absolute: bool,
    /// `Module.nesting` where the path was written: the `$`-joined name of each
    /// enclosing `class`/`module` body, innermost first. Empty at top level. A
    /// superclass is written outside its class body, so the class itself is
    /// not part of its superclass's nesting.
    pub nesting: Vec<String>,
}

impl RubyConstantPath {
    /// The path `node` writes. A computed segment (`build()::Hook`) is kept
    /// as written; no declaration has that name, so it never resolves.
    pub fn from_node(node: Node<'_>, source: &str, nesting: &[String]) -> Option<Self> {
        let path = extract_name_path(node, source);
        (!path.segments.is_empty()).then(|| Self {
            segments: path.segments,
            absolute: path.absolute,
            nesting: nesting.to_vec(),
        })
    }

    /// The `$`-joined written path: the persisted `raw_supertypes` value.
    pub fn joined(&self) -> String {
        self.segments.join("$")
    }

    /// The path as Ruby source spells it, for diagnostics.
    pub fn display(&self) -> String {
        let prefix = if self.absolute { "::" } else { "" };
        format!("{prefix}{}", self.segments.join("::"))
    }
}

/// Whether `node` is a constant path: a `constant`, or a `scope_resolution`
/// whose name is a constant and whose scope, if written, is a constant path.
pub(crate) fn is_constant_path(node: Node<'_>) -> bool {
    let mut current = node;
    loop {
        match current.kind() {
            "constant" => return true,
            "scope_resolution" => {
                if current
                    .child_by_field_name("name")
                    .is_none_or(|name| name.kind() != "constant")
                {
                    return false;
                }
                match current.child_by_field_name("scope") {
                    Some(scope) => current = scope,
                    None => return true,
                }
            }
            _ => return false,
        }
    }
}

#[derive(Clone)]
pub struct RubyForwardMixinSpec {
    pub kind: TypeRelationKind,
    pub path: RubyConstantPath,
}

pub(crate) fn mixin_specs_for_call(
    node: Node<'_>,
    source: &str,
    nesting: &[String],
) -> Vec<RubyForwardMixinSpec> {
    let Some(kind) = mixin_call_kind(node, source) else {
        return Vec::new();
    };
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = arguments.walk();
    let mut specs = arguments
        .named_children(&mut cursor)
        .filter(|argument| matches!(argument.kind(), "constant" | "scope_resolution"))
        .filter_map(|argument| {
            RubyConstantPath::from_node(argument, source, nesting)
                .map(|path| RubyForwardMixinSpec { kind, path })
        })
        .collect::<Vec<_>>();
    specs.reverse();
    specs
}

/// What a class's superclass clause writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RubySuperclass {
    /// A constant path, bound by Ruby's constant lookup.
    Path(RubyConstantPath),
    /// Any other expression (`Struct.new(:x)`, `Migration[7.0]`), as written.
    /// Its value is computed at run time, so no declaration is proven to be
    /// it and none is proven not to be.
    Expression(String),
}

impl RubySuperclass {
    /// The clause as Ruby source spells it, for diagnostics.
    pub fn display(&self) -> String {
        match self {
            Self::Path(path) => path.display(),
            Self::Expression(text) => text.clone(),
        }
    }
}

pub fn encode_superclass_relation(superclass: &RubySuperclass) -> String {
    match superclass {
        RubySuperclass::Path(path) => encode_owner_relation("superclass", path),
        RubySuperclass::Expression(text) => {
            serde_json::json!({ "kind": "superclass", "expression": text }).to_string()
        }
    }
}

pub fn encode_mixin_relation(spec: &RubyForwardMixinSpec) -> String {
    let kind = match spec.kind {
        TypeRelationKind::MixinInclude => "include",
        TypeRelationKind::MixinPrepend => "prepend",
        TypeRelationKind::MixinExtend => "extend",
        _ => unreachable!("Ruby mixin extractor only emits mixin relations"),
    };
    encode_owner_relation(kind, &spec.path)
}

/// One persisted relation of a class or module.
pub enum RubyOwnerRelationFact {
    Superclass(RubySuperclass),
    Mixin(RubyForwardMixinSpec),
}

fn encode_owner_relation(kind: &str, path: &RubyConstantPath) -> String {
    serde_json::json!({
        "kind": kind,
        "path": path.segments,
        "absolute": path.absolute,
        "nesting": path.nesting,
    })
    .to_string()
}

/// Decodes one persisted relation. `expected_target` is the parallel
/// `raw_supertypes` entry, which must be the decoded path's `$`-joined form.
/// An expression superclass has no path; its `raw_supertypes` entry keeps the
/// form it had before paths were persisted, so only its presence is checked.
pub fn decode_owner_relation(
    encoded: &str,
    expected_target: &str,
) -> Option<RubyOwnerRelationFact> {
    let value: serde_json::Value = serde_json::from_str(encoded).ok()?;
    let kind = value.get("kind")?.as_str()?;
    if let Some(expression) = value.get("expression") {
        if kind != "superclass" || expected_target.is_empty() {
            return None;
        }
        let text = expression.as_str()?.to_owned();
        return Some(RubyOwnerRelationFact::Superclass(
            RubySuperclass::Expression(text),
        ));
    }
    let strings = |key: &str| -> Option<Vec<String>> {
        value
            .get(key)?
            .as_array()?
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect()
    };
    let path = RubyConstantPath {
        segments: strings("path")?,
        absolute: value.get("absolute")?.as_bool()?,
        nesting: strings("nesting")?,
    };
    if path.segments.is_empty() || path.joined() != expected_target {
        return None;
    }
    let kind = match kind {
        "superclass" => {
            return Some(RubyOwnerRelationFact::Superclass(RubySuperclass::Path(
                path,
            )));
        }
        "include" => TypeRelationKind::MixinInclude,
        "prepend" => TypeRelationKind::MixinPrepend,
        "extend" => TypeRelationKind::MixinExtend,
        _ => return None,
    };
    Some(RubyOwnerRelationFact::Mixin(RubyForwardMixinSpec {
        kind,
        path,
    }))
}

/// The outcome of [`resolve_ruby_constant_path`].
#[derive(Debug, PartialEq, Eq)]
pub enum RubyConstantResolution {
    Resolved(CodeUnit),
    /// The best-effort same-identifier fallback found more than one class or
    /// module, in fq-name order. None of them is a definite answer.
    Ambiguous(Vec<CodeUnit>),
    Unresolved,
}

impl RubyConstantResolution {
    /// The unique resolved declaration, dropping an ambiguous outcome.
    pub fn resolved(self) -> Option<CodeUnit> {
        match self {
            Self::Resolved(unit) => Some(unit),
            Self::Ambiguous(_) | Self::Unresolved => None,
        }
    }
}

/// Resolves `path` to one class or module with Ruby's lexical constant lookup.
/// `lookup(name)` returns the declarations the caller can see whose fq name is
/// exactly `name`; `by_identifier(name)` returns those it can see whose
/// identifier is `name`.
///
/// A relative head binds in the innermost scope of `path.nesting` that
/// declares it, as a class or module (`Scope$Head`) or a constant
/// (`Scope.Head`), and then at top level; an absolute head binds only at top
/// level. Ruby stops at the first binding, so a head bound to a constant (an
/// alias that cannot be followed structurally) or a rest of the path that the
/// bound head does not declare is unresolved, without trying outer scopes.
///
/// Ruby searches the innermost scope's ancestors between the lexical scopes
/// and `Object`; that step is not modeled. As a best effort for it, a relative
/// single name that nothing binds resolves to the one visible class or module
/// with that identifier; more than one is [`RubyConstantResolution::Ambiguous`].
/// A qualified or absolute path has selected its namespace and never falls
/// back to an unrelated same-leaf type.
pub fn resolve_ruby_constant_path(
    path: &RubyConstantPath,
    lookup: impl Fn(&str) -> Vec<CodeUnit>,
    by_identifier: impl Fn(&str) -> Vec<CodeUnit>,
) -> RubyConstantResolution {
    let is_type = |unit: &CodeUnit| unit.is_class() || unit.is_module();
    let (head, rest) = path.segments.split_first().expect("nonempty constant path");
    let lexical = if path.absolute {
        &path.nesting[..0]
    } else {
        &path.nesting[..]
    };
    let scopes = lexical
        .iter()
        .map(|scope| (format!("{scope}${head}"), Some(format!("{scope}.{head}"))))
        .chain(std::iter::once((head.clone(), None)));
    for (type_name, constant_name) in scopes {
        let mut bound = lookup(&type_name);
        if let Some(constant_name) = constant_name {
            bound.extend(lookup(&constant_name));
        }
        if bound.iter().any(CodeUnit::is_field) {
            return RubyConstantResolution::Unresolved;
        }
        let Some(head_unit) = bound.into_iter().find(is_type) else {
            continue;
        };
        if rest.is_empty() {
            return RubyConstantResolution::Resolved(head_unit);
        }
        let full = format!("{}${}", head_unit.fq_name(), rest.join("$"));
        return lookup(&full).into_iter().find(is_type).map_or(
            RubyConstantResolution::Unresolved,
            RubyConstantResolution::Resolved,
        );
    }
    if !rest.is_empty() {
        // Nothing in the workspace binds the head, so Ruby binds it to a core
        // or library constant at top level (`String`, `ActiveRecord`). A
        // class the workspace declares under that namespace
        // (`class String::CustomBase`) is then the path's target.
        return lookup(&path.joined()).into_iter().find(is_type).map_or(
            RubyConstantResolution::Unresolved,
            RubyConstantResolution::Resolved,
        );
    }
    if path.absolute {
        return RubyConstantResolution::Unresolved;
    }
    let mut matches = by_identifier(head);
    matches.retain(|unit| is_type(unit) && unit.identifier() == head);
    matches.sort_by_key(CodeUnit::fq_name);
    matches.dedup_by(|left, right| left.fq_name() == right.fq_name());
    match matches.len() {
        0 => RubyConstantResolution::Unresolved,
        1 => RubyConstantResolution::Resolved(matches.remove(0)),
        _ => RubyConstantResolution::Ambiguous(matches),
    }
}

pub fn ruby_collect_mixin_relations(ruby: &dyn RubySource) -> Vec<TypeRelation> {
    let mut relations = Vec::new();
    for file in ruby.get_analyzed_files() {
        for owner in ruby
            .declarations(&file)
            .into_iter()
            .filter(|unit| unit.is_class() || unit.is_module())
        {
            for spec in ruby_forward_mixin_specs(ruby, &owner) {
                if let Some(target) = ruby_resolve_mixin_target(ruby, &file, &spec.path).resolved()
                {
                    relations.push(TypeRelation {
                        from: owner.clone(),
                        to: target,
                        kind: spec.kind,
                    });
                }
            }
        }
    }
    relations
}

/// Reads parser-derived mixin facts for exactly one owner file. Forward
/// definition lookup therefore never reparses Ruby source or constructs the
/// global mixin graph.
pub fn ruby_forward_mixin_specs(
    ruby: &dyn RubySource,
    owner: &CodeUnit,
) -> Vec<RubyForwardMixinSpec> {
    ruby.forward_owner_relation_facts(owner)
        .into_iter()
        .filter_map(|fact| match fact {
            RubyOwnerRelationFact::Mixin(spec) => Some(spec),
            RubyOwnerRelationFact::Superclass(_) => None,
        })
        .collect()
}

pub fn ruby_forward_superclass_targets(
    ruby: &dyn RubySource,
    owner: &CodeUnit,
) -> Vec<RubySuperclass> {
    ruby.forward_owner_relation_facts(owner)
        .into_iter()
        .filter_map(|fact| match fact {
            RubyOwnerRelationFact::Superclass(superclass) => Some(superclass),
            RubyOwnerRelationFact::Mixin(_) => None,
        })
        .collect()
}

/// Resolves one mixin argument among the declarations `file` can see: its own
/// and those of the files it loads.
fn ruby_resolve_mixin_target(
    ruby: &dyn RubySource,
    file: &ProjectFile,
    path: &RubyConstantPath,
) -> RubyConstantResolution {
    let visible_files = ruby_visible_mixin_files(ruby, file);
    let visible = |unit: &CodeUnit| visible_files.contains(unit.source());
    resolve_ruby_constant_path(
        path,
        |name| {
            ruby.definitions(name)
                .filter(|unit| visible(unit))
                .collect()
        },
        |identifier| {
            ruby.constants_by_identifier()
                .get(identifier)
                .into_iter()
                .flatten()
                .filter(|unit| visible(unit))
                .cloned()
                .collect()
        },
    )
}

fn ruby_visible_mixin_files(ruby: &dyn RubySource, file: &ProjectFile) -> HashSet<ProjectFile> {
    let mut files = HashSet::default();
    files.insert(file.clone());
    files.extend(
        ruby.imported_code_units_of(file)
            .iter()
            .map(|unit| unit.source().clone()),
    );
    files
}

/// Whether `node` is a receiverless `include`/`prepend`/`extend` call.
pub(crate) fn is_mixin_call(node: Node<'_>, source: &str) -> bool {
    mixin_call_kind(node, source).is_some()
}

fn mixin_call_kind(node: Node<'_>, source: &str) -> Option<TypeRelationKind> {
    if node.child_by_field_name("receiver").is_some() {
        return None;
    }
    let method = node.child_by_field_name("method")?;
    match ruby_node_text(method, source).trim() {
        "include" => Some(TypeRelationKind::MixinInclude),
        "prepend" => Some(TypeRelationKind::MixinPrepend),
        "extend" => Some(TypeRelationKind::MixinExtend),
        _ => None,
    }
}
