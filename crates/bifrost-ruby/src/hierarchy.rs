//! Ruby's type-hierarchy resolution.
//!
//! `TypeHierarchyProvider` is a core trait but its impl stays on `RubyAnalyzer`,
//! which owns the `direct_ancestors` moka cache, the `constants_by_identifier`
//! `OnceLock` and the `direct_descendant_index`. The two decisions behind those
//! cells live here.

use crate::graph_support::RubySource;
use crate::mixins::{
    RubyConstantPath, RubyConstantResolution, RubySuperclass, resolve_ruby_constant_path,
    ruby_forward_superclass_targets,
};
use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::capabilities::{HierarchyAnswer, HierarchyOpenReason};
use brokk_bifrost_core::hash::HashMap;

/// Resolves the superclass `owner` writes to a declared type, workspace-wide,
/// through Ruby's lexical lookup (see [`resolve_ruby_constant_path`]).
pub fn ruby_resolve_supertype(
    ruby: &dyn RubySource,
    owner: &CodeUnit,
    path: &RubyConstantPath,
) -> RubyConstantResolution {
    // Ruby evaluates a superclass before the class constant exists, so the
    // class never binds as its own superclass.
    let admissible = |unit: &CodeUnit| unit.fq_name() != owner.fq_name();
    // The same-identifier fallback stands in for an unmodeled ancestor step.
    // A core root name that nothing binds lexically is the core root (or
    // stays open, see `ruby_core_name_shadowable`), never an unrelated
    // `Other::Object`.
    let fallback = !is_implicit_root(path);
    resolve_ruby_constant_path(
        path,
        |name| {
            ruby.definitions(name)
                .filter(|unit| admissible(unit))
                .collect()
        },
        |identifier| {
            if !fallback {
                return Vec::new();
            }
            ruby.constants_by_identifier()
                .get(identifier)
                .into_iter()
                .flatten()
                .filter(|unit| admissible(unit))
                .cloned()
                .collect()
        },
    )
}

/// Whether a workspace declaration could bind the single-segment core name
/// `path` writes (`Object`, `String`) where lexical lookup found none. For
/// `::Object`, or a relative name at top level, only a top-level binding
/// can. Inside a namespace, the innermost scope's ancestors may supply any
/// constant of that name (`module M; include Names; class C < Object`), so
/// any workspace class, module or constant with that identifier can.
pub fn ruby_core_name_shadowable(ruby: &dyn RubySource, path: &RubyConstantPath) -> bool {
    let [name] = path.segments.as_slice() else {
        return true;
    };
    if path.absolute || path.nesting.is_empty() {
        ruby.definitions(name).next().is_some()
    } else {
        ruby.constants_by_identifier().contains_key(name)
    }
}

/// Indexes class, module and constant declarations by trailing identifier.
/// The relative-supertype fallback reads its classes and modules as an O(1)
/// lookup instead of a full `all_declarations` scan per unresolved supertype,
/// and an unresolved superclass is proven to name no indexed type only when
/// no entry here shares its identifier.
pub fn build_ruby_constants_by_identifier(ruby: &dyn RubySource) -> HashMap<String, Vec<CodeUnit>> {
    let mut index: HashMap<String, Vec<CodeUnit>> = HashMap::default();
    for code_unit in ruby.all_declarations() {
        // A constant is a field whose name starts with an uppercase letter;
        // instance, class and global variables and accessors never do.
        let is_constant = code_unit.is_field()
            && code_unit
                .identifier()
                .starts_with(|first: char| first.is_ascii_uppercase());
        if code_unit.is_class() || code_unit.is_module() || is_constant {
            index
                .entry(code_unit.identifier().to_string())
                .or_default()
                .push(code_unit.clone());
        }
    }
    index
}

pub fn ruby_supports_type_hierarchy(code_unit: &CodeUnit) -> bool {
    code_unit.is_class() || code_unit.is_module()
}

/// A class's direct ancestors as far as the workspace declares them.
#[derive(Debug)]
pub struct RubyDirectAncestors {
    owner: CodeUnit,
    pub edges: Vec<CodeUnit>,
    /// The candidates of each superclass the same-identifier fallback could
    /// not choose between.
    pub ambiguous: Vec<Vec<CodeUnit>>,
    /// Written superclasses that did not resolve to a declared type.
    pub unresolved: Vec<RubyUnresolvedSuperclass>,
}

/// A written superclass that resolved to no declared type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RubyUnresolvedSuperclass {
    /// The clause as Ruby source spells it.
    pub name: String,
    /// False only when the clause is a constant path whose last segment no
    /// indexed class, module or constant declares, so it cannot name an
    /// indexed type (`StandardError`, `ActiveRecord::Base`).
    pub may_name_indexed: bool,
}

impl RubyDirectAncestors {
    /// The request-owned answer. Each ambiguous superclass and each
    /// unresolved one keeps the answer open, so a reader can tell a complete
    /// list from one missing a name. A superclass proven to name no indexed
    /// type leaves the descendant relation over indexed types exact.
    pub fn answer(&self) -> HierarchyAnswer {
        HierarchyAnswer {
            edges: self.edges.clone(),
            ambiguous: self.ambiguous.clone(),
            open: self
                .unresolved
                .iter()
                .map(
                    |superclass| HierarchyOpenReason::ExternalUnindexedAncestor {
                        name: superclass.name.clone(),
                        declared_by: self.owner.clone(),
                        may_name_indexed: superclass.may_name_indexed,
                    },
                )
                .collect(),
        }
    }

    /// Approximate retained heap, for the analyzer's weighted memo.
    pub fn estimated_retained_bytes(&self) -> usize {
        let unit = |unit: &CodeUnit| std::mem::size_of::<CodeUnit>() + unit.fq_name().len();
        std::mem::size_of::<Self>()
            + unit(&self.owner)
            + self.edges.iter().map(unit).sum::<usize>()
            + self.ambiguous.iter().flatten().map(unit).sum::<usize>()
            + self
                .unresolved
                .iter()
                .map(|superclass| {
                    std::mem::size_of::<RubyUnresolvedSuperclass>() + superclass.name.len()
                })
                .sum::<usize>()
    }
}

/// The uncached body of `TypeHierarchyProvider::get_direct_ancestors`; the moka
/// cache around it stays on the analyzer.
pub fn ruby_direct_ancestors(ruby: &dyn RubySource, code_unit: &CodeUnit) -> RubyDirectAncestors {
    let mut ancestors = RubyDirectAncestors {
        owner: code_unit.clone(),
        edges: Vec::new(),
        ambiguous: Vec::new(),
        unresolved: Vec::new(),
    };
    let mut clauses: Vec<RubySuperclassClause> = Vec::new();
    let mut core_root_names = Vec::new();
    for superclass in ruby_forward_superclass_targets(ruby, code_unit) {
        let clause = ruby_superclass_clause(ruby, code_unit, &superclass);
        if matches!(clause, RubySuperclassClause::CoreRoot)
            && let RubySuperclass::Path(path) = &superclass
        {
            let name = path.display();
            if !core_root_names.contains(&name) {
                core_root_names.push(name);
            }
        }
        if !clauses.contains(&clause) {
            clauses.push(clause);
        }
    }
    // A class has one superclass. A class written in several blocks of one
    // file (a reopening, or `class C < A` and `class C < B` in two branches)
    // keeps one clause per block; unless they all agree, which one applies is
    // unknown, so no clause yields a definite edge.
    if let [clause] = clauses.as_slice() {
        match clause.clone() {
            RubySuperclassClause::Resolved(ancestor) => ancestors.edges.push(ancestor),
            RubySuperclassClause::Ambiguous(candidates) => ancestors.ambiguous.push(candidates),
            RubySuperclassClause::Unresolved(unresolved) => ancestors.unresolved.push(unresolved),
            RubySuperclassClause::CoreRoot => {}
        }
        return ancestors;
    }
    let mut alternatives = Vec::new();
    for clause in clauses {
        match clause {
            RubySuperclassClause::Resolved(ancestor) => alternatives.push(ancestor),
            RubySuperclassClause::Ambiguous(candidates) => alternatives.extend(candidates),
            RubySuperclassClause::Unresolved(unresolved) => ancestors.unresolved.push(unresolved),
            RubySuperclassClause::CoreRoot => {
                // #19883: this alternative may have no indexed superclass.
                assert!(!core_root_names.is_empty(), "core root has a path");
                ancestors
                    .unresolved
                    .extend(
                        core_root_names
                            .drain(..)
                            .map(|name| RubyUnresolvedSuperclass {
                                name,
                                may_name_indexed: false,
                            }),
                    );
            }
        }
    }
    alternatives.sort();
    alternatives.dedup();
    if !alternatives.is_empty() {
        ancestors.ambiguous.push(alternatives);
    }
    ancestors
}

/// What one superclass clause names.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RubySuperclassClause {
    Resolved(CodeUnit),
    Ambiguous(Vec<CodeUnit>),
    Unresolved(RubyUnresolvedSuperclass),
    /// Ruby's core `Object` or `BasicObject`: no ancestor list reports it,
    /// written or implicit.
    CoreRoot,
}

fn ruby_superclass_clause(
    ruby: &dyn RubySource,
    owner: &CodeUnit,
    superclass: &RubySuperclass,
) -> RubySuperclassClause {
    let path = match superclass {
        RubySuperclass::Path(path) => path,
        RubySuperclass::Expression(text) => {
            return RubySuperclassClause::Unresolved(RubyUnresolvedSuperclass {
                name: text.clone(),
                may_name_indexed: true,
            });
        }
    };
    match ruby_resolve_supertype(ruby, owner, path) {
        RubyConstantResolution::Resolved(ancestor) => RubySuperclassClause::Resolved(ancestor),
        RubyConstantResolution::Ambiguous(candidates) => {
            RubySuperclassClause::Ambiguous(candidates)
        }
        RubyConstantResolution::Unresolved => {
            let leaf = path.segments.last().expect("nonempty constant path");
            let may_name_indexed = ruby.constants_by_identifier().contains_key(leaf);
            // An unresolved `Object` is the core root only when nothing can
            // shadow it (`module M; Object = Base; class C < Object`).
            if is_implicit_root(path) && !ruby_core_name_shadowable(ruby, path) {
                return RubySuperclassClause::CoreRoot;
            }
            RubySuperclassClause::Unresolved(RubyUnresolvedSuperclass {
                name: path.display(),
                may_name_indexed,
            })
        }
    }
}

fn is_implicit_root(path: &RubyConstantPath) -> bool {
    matches!(path.segments.as_slice(), [name] if name == "Object" || name == "BasicObject")
}
