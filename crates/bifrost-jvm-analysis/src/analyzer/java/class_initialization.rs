//! Whether the class initialization a Java call can start runs user code
//! (#17208, #11246).
//!
//! The first `new C(...)` or static call into `C` initializes `C` (JLS 12.4.1).
//! Initialization runs `C`'s static initializers and class variable
//! initializers, after initializing its superclass and every direct or
//! indirect superinterface that declares a default method (JLS 12.4.2, step
//! 7). Initializing an interface runs its field initializers.
//!
//! The proof here holds only from structured workspace facts:
//!
//! - `C` is a source class declaration with no `extends` clause, so its
//!   superclass is `java.lang.Object` whatever names are in scope (JLS 8.1.4);
//! - `C` declares no static initializer and no class variable with an
//!   initializer;
//! - every superinterface, found through the complete workspace hierarchy and
//!   walked transitively, is a source interface that either declares no field
//!   (so its initialization runs no code) or cannot have a non-abstract,
//!   non-static method, so class initialization does not initialize it (JVMS
//!   5.5). That excludes default and private instance methods, and any instance
//!   method of an interface with superinterfaces, since javac may give such an
//!   interface a synthetic default bridge method;
//! - each walked type has exactly as many hierarchy edges as its source names
//!   supertypes, so a supertype the hierarchy dropped (for example one outside
//!   the workspace) is not mistaken for no supertype.
//!
//! Anything else fails closed: an enum or record, an unresolved or external
//! supertype, an incomplete hierarchy answer, or more supertypes than the fixed
//! walk cap.

use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language;
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile, Range};
use brokk_bifrost_core::analyzer::tree_walk::named_children;
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::Node;

/// Upper bound on the supertypes one proof inspects. A larger hierarchy keeps
/// the initialization gap rather than spending unbounded work.
const SUPERTYPE_WALK_CAP: usize = 32;

/// Whether initializing the class declared exactly at `class` in `file` runs no
/// user code. See the module documentation for the rule.
pub(crate) fn class_initialization_runs_no_user_code(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    exact_source: &Arc<str>,
    class: std::ops::Range<usize>,
) -> bool {
    if file.language() != Language::Java || !analyzer.indexed_source_matches(file, exact_source) {
        return false;
    }
    let Some(tree) = parse_tree_for_language(file, Language::Java, exact_source) else {
        return false;
    };
    let Some(declaration) = tree
        .root_node()
        .named_descendant_for_byte_range(class.start, class.end)
        .filter(|node| {
            node.kind() == "class_declaration"
                && node.start_byte() == class.start
                && node.end_byte() == class.end
        })
    else {
        return false;
    };
    if declaration.child_by_field_name("superclass").is_some()
        || !class_variables_run_no_code(declaration)
    {
        return false;
    }
    let declared = declared_supertypes(declaration.child_by_field_name("interfaces"));
    if declared == 0 {
        return true;
    }
    let Some(unit) = analyzer.enclosing_code_unit(
        file,
        &Range {
            start_byte: declaration.start_byte(),
            end_byte: declaration.end_byte(),
            start_line: declaration.start_position().row,
            end_line: declaration.end_position().row,
        },
    ) else {
        return false;
    };
    if !unit.is_class() || !declared_at(analyzer, &unit, declaration) {
        return false;
    }
    superinterface_initialization_runs_no_code(analyzer, unit, declared)
}

/// Whether `unit`'s only source range is exactly `declaration`.
fn declared_at(analyzer: &dyn IAnalyzer, unit: &CodeUnit, declaration: Node<'_>) -> bool {
    matches!(
        analyzer.ranges_of(unit).as_slice(),
        [range] if range.start_byte == declaration.start_byte()
            && range.end_byte == declaration.end_byte()
    )
}

/// No static initializer and no class variable initializer in `declaration`'s
/// body. Instance members run at construction, not initialization.
fn class_variables_run_no_code(declaration: Node<'_>) -> bool {
    let Some(body) = declaration.child_by_field_name("body") else {
        return false;
    };
    named_children(body)
        .into_iter()
        .all(|member| match member.kind() {
            "static_initializer" => false,
            "field_declaration" => {
                !brokk_bifrost_jvm::java::declarations::java_modifier_keywords(member)
                    .any(|keyword| keyword == "static")
                    || declarators_without_initializers(member)
            }
            _ => true,
        })
}

fn declarators_without_initializers(field: Node<'_>) -> bool {
    let mut cursor = field.walk();
    field
        .children_by_field_name("declarator", &mut cursor)
        .all(|declarator| declarator.child_by_field_name("value").is_none())
}

/// Number of supertypes a `super_interfaces` or `extends_interfaces` clause
/// names.
fn declared_supertypes(clause: Option<Node<'_>>) -> usize {
    clause
        .and_then(|clause| {
            named_children(clause)
                .into_iter()
                .find(|child| child.kind() == "type_list")
        })
        .map_or(0, |list| list.named_child_count())
}

/// Walk every direct and indirect superinterface of `class`, which names
/// `declared` supertypes. Each must be a source interface whose initialization,
/// if class initialization starts it at all, runs no code.
fn superinterface_initialization_runs_no_code(
    analyzer: &dyn IAnalyzer,
    class: CodeUnit,
    declared: usize,
) -> bool {
    let Some(hierarchy) = analyzer.type_hierarchy_provider() else {
        return false;
    };
    let mut pending = vec![(class, declared)];
    let mut seen = HashSet::default();
    let mut inspected = 0usize;
    while let Some((unit, declared)) = pending.pop() {
        let ancestors = hierarchy.get_direct_ancestors(&unit);
        if !ancestors.is_complete() || ancestors.edges.len() != declared {
            return false;
        }
        for ancestor in ancestors.edges {
            if !seen.insert(ancestor.fq_name()) {
                continue;
            }
            inspected += 1;
            if inspected > SUPERTYPE_WALK_CAP {
                return false;
            }
            let Some(declared) = inert_source_interface_supertypes(analyzer, &ancestor) else {
                return false;
            };
            pending.push((ancestor, declared));
        }
    }
    true
}

/// When `unit` is a source interface whose initialization by an implementing
/// class runs no code, the number of supertypes it names. A class ancestor
/// fails: only `java.lang.Object` may be the superclass, and the caller already
/// proved there is no `extends` clause.
fn inert_source_interface_supertypes(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Option<usize> {
    let file = unit.source();
    if file.language() != Language::Java {
        return None;
    }
    let source = analyzer.indexed_source(file)?;
    let ranges = analyzer.ranges_of(unit);
    let [range] = ranges.as_slice() else {
        return None;
    };
    let tree = parse_tree_for_language(file, Language::Java, &source)?;
    let declaration = tree
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)
        .filter(|node| {
            node.kind() == "interface_declaration"
                && node.start_byte() == range.start_byte
                && node.end_byte() == range.end_byte
        })?;
    let declared = declared_supertypes(
        named_children(declaration)
            .into_iter()
            .find(|child| child.kind() == "extends_interfaces"),
    );
    let members = named_children(declaration.child_by_field_name("body")?);
    let declares_field = members
        .iter()
        .any(|member| matches!(member.kind(), "constant_declaration" | "field_declaration"));
    // JVMS 5.5 initializes a superinterface that declares a non-abstract,
    // non-static method: a default or private method, or a synthetic default
    // bridge, which javac may add to an instance method when the interface
    // inherits methods.
    let may_have_concrete_instance_method = members.iter().any(|member| {
        member.kind() == "method_declaration"
            && !brokk_bifrost_jvm::java::declarations::java_modifier_keywords(*member)
                .any(|keyword| keyword == "static")
            && (declared > 0 || member.child_by_field_name("body").is_some())
    });
    (!(declares_field && may_have_concrete_instance_method)).then_some(declared)
}
