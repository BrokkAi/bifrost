use crate::aliases::PhpFileContext;
use crate::graph::PhpGraphSource;
use crate::graph::syntax::{
    declared_member_family, instanceof_type_node, is_relative_scope_keyword, static_member_parts,
    static_scope_type_fq_name,
};
use crate::graph_support::PhpSource;
use crate::graph_support::{php_is_constructor, php_is_interface};
use crate::structural::php_namespace_name_declares;
use brokk_bifrost_core::analyzer::model::Range;
pub use brokk_bifrost_core::analyzer::usages::common::node_text;
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::text_utils::find_line_index_for_offset;
use std::cell::RefCell;
use tree_sitter::Node;

pub enum TargetKind {
    Type,
    Constructor,
    Method,
    Field,
    Constant,
    Function,
}

pub struct TargetSpec {
    pub target: CodeUnit,
    pub kind: TargetKind,
    pub owner: Option<CodeUnit>,
    pub owner_fq_name: Option<String>,
    pub target_fq_name: String,
    pub member_name: String,
}

impl TargetSpec {
    pub(crate) fn matches_member_name(&self, name: Option<&str>) -> bool {
        name.is_some_and(|name| match self.kind {
            TargetKind::Method | TargetKind::Constructor | TargetKind::Function => {
                name.eq_ignore_ascii_case(&self.member_name)
            }
            _ => name == self.member_name,
        })
    }

    pub fn from_target(php: &dyn PhpSource, target: &CodeUnit) -> Option<Self> {
        if target.is_class() {
            return Some(Self {
                target: target.clone(),
                kind: TargetKind::Type,
                owner: None,
                owner_fq_name: None,
                target_fq_name: target.fq_name(),
                member_name: target.identifier().to_string(),
            });
        }

        let parent = php.parent_of(target);
        let kind = if target.is_function() {
            if parent
                .as_ref()
                .is_some_and(|owner| php_is_constructor(target, owner, target.package_name()))
            {
                TargetKind::Constructor
            } else if parent.is_some() {
                TargetKind::Method
            } else {
                TargetKind::Function
            }
        } else if target.is_field() {
            if parent.is_some() {
                TargetKind::Field
            } else {
                TargetKind::Constant
            }
        } else {
            return None;
        };
        let owner_fq_name = parent.as_ref().map(|owner| owner.fq_name());

        Some(Self {
            target: target.clone(),
            kind,
            owner: parent,
            owner_fq_name,
            target_fq_name: target.fq_name(),
            member_name: target.identifier().to_string(),
        })
    }
}

#[derive(Default)]
pub struct PhpHierarchyIndex {
    owner_fq_name: Option<String>,
    owner_is_interface: bool,
    subtype_matches: RefCell<HashMap<String, bool>>,
}

impl PhpHierarchyIndex {
    pub fn for_target_owner(php: &dyn PhpSource, spec: &TargetSpec) -> Self {
        let Some(owner) = spec.owner.as_ref() else {
            return Self::default();
        };
        let owner_fq_name = owner.fq_name();
        Self {
            owner_fq_name: Some(owner_fq_name),
            owner_is_interface: php_is_interface(php, owner),
            subtype_matches: RefCell::default(),
        }
    }

    fn is_subtype(&self, php: &dyn PhpSource, receiver_fq_name: &str, owner: &str) -> bool {
        if self.owner_fq_name.as_deref() != Some(owner) {
            return false;
        }
        // A usage scan visits the same receiver types at many call sites. Keep
        // the scoped proof lazy, but perform each persisted definition lookup
        // and ancestry walk at most once per query.
        if let Some(result) = self.subtype_matches.borrow().get(receiver_fq_name) {
            return *result;
        }
        let result = php
            .definitions(receiver_fq_name)
            .filter(CodeUnit::is_class)
            .any(|unit| class_is_subtype_of_owner(php, &unit, owner));
        self.subtype_matches
            .borrow_mut()
            .insert(receiver_fq_name.to_string(), result);
        result
    }

    pub fn overriding_methods(
        &self,
        php: &dyn PhpSource,
        spec: &TargetSpec,
        files: &HashSet<ProjectFile>,
        cancellation: Option<&CancellationToken>,
    ) -> Vec<CodeUnit> {
        if !self.owner_is_interface || !matches!(spec.kind, TargetKind::Method) {
            return Vec::new();
        }
        let Some(owner_fq_name) = spec.owner_fq_name.as_deref() else {
            return Vec::new();
        };

        files
            .iter()
            .take_while(|_| !cancellation.is_some_and(CancellationToken::is_cancelled))
            .flat_map(|file| php.declarations(file))
            .filter(|unit| unit.is_class())
            .filter(|unit| self.is_subtype(php, &unit.fq_name(), owner_fq_name))
            .flat_map(|owner| php.direct_children(&owner))
            .filter(|child| {
                child.is_function() && child.identifier().eq_ignore_ascii_case(&spec.member_name)
            })
            .collect()
    }
}

fn class_is_subtype_of_owner(
    php: &dyn PhpSource,
    class_unit: &CodeUnit,
    owner_fq_name: &str,
) -> bool {
    let mut stack = php.get_direct_ancestors(class_unit).definite().to_vec();
    let mut visited = HashSet::default();
    while let Some(candidate) = stack.pop() {
        let candidate_fq_name = candidate.fq_name();
        if candidate_fq_name.eq_ignore_ascii_case(owner_fq_name) {
            return true;
        }
        if visited.insert(candidate_fq_name) {
            stack.extend(php.get_direct_ancestors(&candidate).definite().to_vec());
        }
    }
    false
}

pub fn receiver_type_matches(
    php: &dyn PhpSource,
    receiver_fq_name: &str,
    owner: &str,
    hierarchy: &PhpHierarchyIndex,
) -> bool {
    if receiver_fq_name.eq_ignore_ascii_case(owner) {
        return true;
    }
    hierarchy.is_subtype(php, receiver_fq_name, owner)
}

/// Whether a static member access through a class-name or relative scope can
/// reach the target. `self::`, `parent::` and an explicit class reach the one
/// member that scope class effectively has, declared or inherited, so an
/// intermediate override hides the ancestor's member. `static::` names the
/// called class under late static binding: the enclosing class's member, or an
/// override in any subclass of it.
#[allow(clippy::too_many_arguments)]
pub fn static_receiver_matches(
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    start: usize,
    end: usize,
    line_starts: &[usize],
    receiver: &str,
    spec: &TargetSpec,
    ctx: &PhpFileContext,
    hierarchy: &PhpHierarchyIndex,
) -> bool {
    let enclosing_owner = is_relative_scope_keyword(receiver)
        .then(|| enclosing_owner_fq_name_at(analyzer, file, start, end, line_starts))
        .flatten();
    if receiver.eq_ignore_ascii_case("static") {
        let Some(enclosing_owner) = enclosing_owner else {
            return false;
        };
        return static_scope_member_matches(php, analyzer, &enclosing_owner, spec, hierarchy)
            || spec
                .owner
                .as_ref()
                .is_some_and(|owner| class_is_subtype_of_owner(php, owner, &enclosing_owner));
    }
    static_scope_type_fq_name(php, analyzer, receiver, ctx, enclosing_owner.as_deref())
        .is_some_and(|scope| static_scope_member_matches(php, analyzer, &scope, spec, hierarchy))
}

/// Whether the member `scope_fq_name` effectively has under the target's name
/// is the target. When that member is unknown or ambiguous, a scope that is
/// the target owner or one of its subtypes may still reach it.
pub fn static_scope_member_matches(
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    scope_fq_name: &str,
    spec: &TargetSpec,
    hierarchy: &PhpHierarchyIndex,
) -> bool {
    let Some(owner) = spec.owner_fq_name.as_deref() else {
        return false;
    };
    let wanted: fn(&CodeUnit) -> bool = match spec.kind {
        TargetKind::Method | TargetKind::Constructor => CodeUnit::is_function,
        TargetKind::Field => CodeUnit::is_field,
        TargetKind::Type | TargetKind::Constant | TargetKind::Function => return false,
    };
    match declared_member_family(php, analyzer, scope_fq_name, &spec.member_name, wanted) {
        Some(family) => family
            .iter()
            .any(|member| member.fq_name() == spec.target_fq_name),
        None => receiver_type_matches(php, scope_fq_name, owner, hierarchy),
    }
}

pub fn enclosing_owner_fq_name_at(
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    start: usize,
    end: usize,
    line_starts: &[usize],
) -> Option<String> {
    let range = Range {
        start_byte: start,
        end_byte: end,
        start_line: find_line_index_for_offset(line_starts, start),
        end_line: find_line_index_for_offset(line_starts, end),
    };
    analyzer
        .index
        .enclosing_code_unit(file, &range)
        .and_then(|enclosing| analyzer.index.parent_of(&enclosing).or(Some(enclosing)))
        .map(|enclosing_owner| enclosing_owner.fq_name())
}

pub fn qualified_candidate_text(node: Node<'_>, source: &str) -> String {
    let candidate =
        qualified_candidate_node(node, || true).expect("unbounded PHP qualified-name traversal");
    node_text(candidate, source).trim().to_string()
}

/// Select the outermost qualified PHP name while honoring the caller's work budget.
pub fn qualified_candidate_node<'tree>(
    mut node: Node<'tree>,
    mut step: impl FnMut() -> bool,
) -> Option<Node<'tree>> {
    while let Some(parent) = node.parent() {
        if !step() {
            return None;
        }
        if matches!(parent.kind(), "namespace_name" | "qualified_name") {
            node = parent;
        } else {
            break;
        }
    }
    Some(node)
}

pub fn is_object_creation_type_name(node: Node<'_>) -> bool {
    semantic_parent(node).is_some_and(|parent| parent.kind() == "object_creation_expression")
}

/// Whether a PHP `name`, `qualified_name` or `relative_scope` node (or the
/// `name` leaf of a `relative_name`) is a bare constant reference rather than a
/// name in another syntactic role.
///
/// The grammar reaches a name node in exactly two ways. A slot typed
/// `expression`, `primary_expression` or `_dereferencable_expression` yields a
/// constant reference, so those parents are open ended and the default answer
/// is `true`. Every other slot names the node directly in its rule: a
/// declaration name, a type or class position, a callee, a member name, a
/// namespace path or import, a variable name (`$route` is a `variable_name`
/// whose child is the `name` `route`), a label or an attribute name. Those
/// slots are a finite list, enumerated below from the rules in the pinned
/// grammar, and a slot shared by a declaration and an expression is split by
/// field or child position.
pub fn is_bare_constant_reference(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let is_field = |field: &str| parent.child_by_field_name(field) == Some(node);
    match parent.kind() {
        // The whole slot is a non-expression name. A braced static member
        // `C::{EXPR}()` also stays here until #20162 (see the member arms).
        "function_call_expression"
        | "scoped_call_expression"
        | "scoped_property_access_expression"
        | "class_constant_access_expression"
        | "named_type"
        | "object_creation_expression"
        | "attribute"
        | "base_clause"
        | "class_interface_clause"
        | "use_declaration"
        | "use_as_clause"
        | "use_instead_of_clause"
        | "namespace_use_clause"
        | "namespace_definition"
        | "namespace_name"
        | "qualified_name"
        | "variable_name"
        | "function_definition"
        | "method_declaration"
        | "class_declaration"
        | "interface_declaration"
        | "trait_declaration"
        | "enum_declaration"
        | "goto_statement"
        | "named_label_statement" => false,
        // `namespace\FOO` is one name; its leaf takes the envelope's role.
        "relative_name" => is_bare_constant_reference(parent),
        // `f(name: FOO)` and `case X = FOO;` hold a binder beside an expression.
        "argument" | "enum_case" => !is_field("name"),
        // `get => FOO;` holds the hook's name (a plain child) beside its body.
        "property_hook" => is_field("body"),
        "const_element" => !is_const_declaration_name(node),
        // `$x instanceof Foo` names a class; `$a ?? FOO` and the rest do not.
        "binary_expression" => instanceof_type_node(parent) != Some(node),
        // `FOO->bar` reads a constant object; the member name is not one. A
        // braced `$o->{EXPR}` name stays non-constant here because every
        // member consumer still reads it as a literal member name; classifying
        // it here alone would make the constant and member consumers disagree
        // until the shared name-role classifier of #20162 lands.
        "member_access_expression"
        | "nullsafe_member_access_expression"
        | "member_call_expression"
        | "nullsafe_member_call_expression" => is_field("object"),
        // `"$a[key]"` indexes with the string `key`; `"{$a[KEY]}"` and `$a[KEY]`
        // index with a constant.
        "subscript_expression" => {
            !(parent
                .parent()
                .is_some_and(|text| matches!(text.kind(), "encapsed_string" | "heredoc_body"))
                && parent
                    .prev_sibling()
                    .is_none_or(|opening| opening.kind() != "{"))
        }
        _ => true,
    }
}

pub fn is_function_call_name(node: Node<'_>) -> bool {
    semantic_parent(node).is_some_and(|parent| parent.kind() == "function_call_expression")
}

/// The binder of `const B = A;`: the first child of its `const_element`. The
/// value `A` is a constant reference in an expression position.
pub fn is_const_declaration_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "const_element"
            && parent
                .named_children(&mut parent.walk())
                .find(|child| !child.is_extra())
                == Some(node)
    })
}

/// Whether this terminal is a PHP namespace or constant declaration name.
///
/// Namespace declarations establish the file's scope but do not declare a
/// navigable CodeUnit for each path segment. Constant declaration names are
/// likewise binders rather than references. Keep this interpretation in the
/// PHP crate so census and graph consumers share the grammar contract.
pub fn is_declaration_name(node: Node<'_>) -> bool {
    if is_const_declaration_name(node) {
        return true;
    }

    let mut path = node;
    while path
        .parent()
        .is_some_and(|parent| matches!(parent.kind(), "namespace_name" | "qualified_name"))
    {
        path = path.parent().expect("checked PHP name parent");
    }
    php_namespace_name_declares(path)
}

/// Whether a PHP identifier recovered below an ERROR node still has a precise
/// reference role suitable for inverse-membership backing.
///
/// This is deliberately narrower than the ordinary PHP reference frontier.
/// The grammar retains the member-name field of plain and nullsafe member
/// access and call expressions and the static scope envelope even when newer
/// surrounding syntax recovers as ERROR. Arbitrary recovery leaves and dynamic
/// names remain excluded.
pub fn is_recovered_membership_reference(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if matches!(
        parent.kind(),
        "member_access_expression"
            | "member_call_expression"
            | "nullsafe_member_access_expression"
            | "nullsafe_member_call_expression"
    ) && parent.child_by_field_name("name") == Some(node)
    {
        return node.kind() == "name";
    }

    if node.kind() != "name" {
        return false;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "scoped_call_expression" {
            if static_member_parts(parent).is_some_and(|(scope, _)| {
                scope.start_byte() <= node.start_byte() && scope.end_byte() >= node.end_byte()
            }) {
                return true;
            }
            return (0..parent.child_count()).any(|index| {
                parent.child(index) == Some(current)
                    && parent
                        .child(index.saturating_add(1))
                        .is_some_and(|separator| separator.kind() == "::")
                    && current.end_byte() == node.end_byte()
            });
        }
        if !matches!(parent.kind(), "namespace_name" | "qualified_name" | "ERROR") {
            return false;
        }
        current = parent;
    }
    false
}

fn semantic_parent(node: Node<'_>) -> Option<Node<'_>> {
    let mut candidate = node;
    while let Some(parent) = candidate.parent() {
        if matches!(parent.kind(), "namespace_name" | "qualified_name") {
            candidate = parent;
        } else {
            return Some(parent);
        }
    }
    None
}

#[cfg(test)]
mod grammar_boundary_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn qualified_name_leaves_retain_the_grammar_envelope_and_role() {
        for (expression, wrapper, role) in [
            (
                "new \\Vendor\\Package\\Widget()",
                "object_creation_expression",
                "type",
            ),
            (
                "\\Vendor\\Package\\make()",
                "function_call_expression",
                "function",
            ),
            (
                "\\Vendor\\Package\\Factory::make()",
                "scoped_call_expression",
                "member",
            ),
            (
                "\\Vendor\\Package\\Box::VALUE",
                "class_constant_access_expression",
                "member",
            ),
        ] {
            let source = format!("<?php {expression};");
            let tree = crate::aliases::parse_php_tree(&source).unwrap();
            assert!(!tree.root_node().has_error());
            let mut stack = vec![tree.root_node()];
            let mut leaves = 0;
            while let Some(node) = stack.pop() {
                if node.kind() == "qualified_name" {
                    assert_eq!(node.parent().unwrap().kind(), wrapper);
                    let mut names = vec![node];
                    while let Some(leaf) = names.pop() {
                        if leaf.kind() == "name" {
                            leaves += 1;
                            assert_eq!(qualified_candidate_node(leaf, || true), Some(node));
                            assert_eq!(semantic_parent(leaf), node.parent());
                            assert_eq!(is_object_creation_type_name(leaf), role == "type");
                            assert_eq!(is_function_call_name(leaf), role == "function");
                        }
                        for i in 0..leaf.named_child_count() {
                            names.push(leaf.named_child(i).unwrap());
                        }
                    }
                    continue;
                }
                for i in 0..node.named_child_count() {
                    stack.push(node.named_child(i).unwrap());
                }
            }
            assert!(
                leaves >= 3,
                "qualified grammar path must be exercised: {source}"
            );
        }
    }

    #[test]
    fn grammar_separates_callable_and_constant_name_roles() {
        let source = "<?php go(); echo go; Box::VALUE; Box::go(); $obj->go();";
        let tree = crate::aliases::parse_php_tree(source).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut roles = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "name" {
                roles.push((
                    node_text(node, source),
                    node.parent().unwrap().kind(),
                    is_bare_constant_reference(node),
                    is_function_call_name(node),
                ));
            }
            for i in (0..node.named_child_count()).rev() {
                stack.push(node.named_child(i).unwrap());
            }
        }
        assert_eq!(
            roles,
            vec![
                ("go", "function_call_expression", false, true),
                ("go", "echo_statement", true, false),
                ("Box", "class_constant_access_expression", false, false),
                ("VALUE", "class_constant_access_expression", false, false),
                ("Box", "scoped_call_expression", false, false),
                ("go", "scoped_call_expression", false, false),
                ("obj", "variable_name", false, false),
                ("go", "member_call_expression", false, false),
            ]
        );
    }

    /// Every grammar slot that can hold a `name`, `qualified_name` or the leaf
    /// of a `relative_name`, with a unique spelling per slot. The listed
    /// spellings are the constant references; each other spelling sits in a
    /// declaration, type, callee, member, namespace, import, variable, label
    /// or attribute slot, and must not be probed as a constant. The callers
    /// visit the leaf of `namespace\RELC`, so both it and its envelope appear.
    #[test]
    #[hardwon(
        "#7830: variable names and namespace segments were probed as constants, and `const B = A` dropped A"
    )]
    fn only_expression_slots_are_bare_constant_references() {
        let source = r#"<?php
namespace NsDecl\SubDecl;
use ImpA\ImpB;
use function ImpF\impFn;
use const ImpC\IMP_CONST;
use ImpG\{GrpA, GrpB as GrpAlias};
const DECL1 = VAL1, DECL2 = Ns\VAL2;
#[AttrName(ARGCONST)]
function fnDecl(TypeOne $param = DEFAULT1, $other = self::CLSCONST): RetType {
    $route = LOCALC;
    echo $route, $this, \ROOTC, Ns\QUALC, namespace\RELC;
    calleeFn(named: NAMEDV, POSV, ...SPREADV);
    $x instanceof InstClass;
    $x instanceof (INSTEXPR);
    $o->memberProp; $o->memberCall(); FOOOBJ->objProp; FOOOBJ2?->objCall();
    ClsScope::SCCONST; ClsStatic::staticCall(); ClsProp::$staticProp;
    new NewCls(); new Ns\NewQual(); namespace\relFn();
    FOOARR[IDX]; "$a[strkey] {$a[INTERPK]}";
    goto labelName; labelName:
    try {} catch (CatchOne | Ns\CatchQual $e) {}
    $a ?? NULLCO;
}
class ClassDecl extends BaseCls implements IfaceCls {
    use TraitUse { traitMethod as protected traitAlias; }
    const KEY1 = KVAL;
    public $prop = PROPV;
    public int $hooked { get => HOOKV; set { $this->v = $value; } }
    public function __construct(private int $promoted = PROMO) {}
}
enum EnumDecl: int { case CaseName = ENUMV; }
interface IfaceDecl {}
trait TraitDecl {}
"#;
        let tree = crate::aliases::parse_php_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        let mut stack = vec![tree.root_node()];
        let mut constants = Vec::new();
        let mut candidates = 0;
        while let Some(node) = stack.pop() {
            if matches!(
                node.kind(),
                "name" | "qualified_name" | "relative_name" | "relative_scope"
            ) {
                candidates += 1;
                if is_bare_constant_reference(node) {
                    constants.push(node_text(node, source));
                }
            }
            for i in (0..node.child_count()).rev() {
                stack.push(node.child(i).unwrap());
            }
        }
        assert_eq!(
            constants,
            [
                "VAL1",
                "Ns\\VAL2",
                "ARGCONST",
                "DEFAULT1",
                "LOCALC",
                "\\ROOTC",
                "Ns\\QUALC",
                "namespace\\RELC",
                "RELC",
                "NAMEDV",
                "POSV",
                "SPREADV",
                "INSTEXPR",
                "FOOOBJ",
                "FOOOBJ2",
                "FOOARR",
                "IDX",
                "INTERPK",
                "NULLCO",
                "KVAL",
                "PROPV",
                "HOOKV",
                "PROMO",
                "ENUMV",
            ]
            .map(str::to_string)
        );
        // The walk reached the declaration-heavy parts of the source too.
        assert!(candidates > 100, "{candidates}");
    }
}
