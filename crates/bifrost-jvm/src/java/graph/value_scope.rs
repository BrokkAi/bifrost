//! Value names take precedence over type or package readings (JLS 6.5.2).
use super::{
    JavaGraphSource,
    resolver::{
        constructor_method_reference_receiver, declared_member_visibility, member_is_inherited,
        node_text,
    },
};
use crate::java::{
    declarations::{is_java_type_body, java_record_body_parameters, spread_parameter_name},
    graph_support::{JavaSource, java_qualified_this_qualifier},
    imports::static_import_path,
    structural::{
        JavaPatternBindingRegions, java_pattern_binding_name, java_pattern_binding_regions,
    },
};
use brokk_bifrost_core::{
    analyzer::{
        CodeUnit,
        memo_attribution::CaptureScopedMemo,
        model::{ImportInfo, ProjectFile},
        project_reads::ReadCapability,
        structural::resolution::DeclaredVisibility,
        usages::{inverted_edges::ClassRangeIndex, local_inference::LocalInferenceEngine},
    },
    hash::{HashMap, HashSet},
};
use std::cell::{OnceCell, RefCell};
use tree_sitter::Node;

#[derive(PartialEq, Eq, Clone)]
pub(super) enum JavaValueName {
    Bound(Binding),
    Open,
    Absent,
}
#[derive(PartialEq, Eq, Clone)]
pub(super) enum Binding {
    /// A local, parameter or seeded field whose type the engine may know.
    Engine,
    /// A value without a recoverable type.
    Untyped,
    /// A field of an enclosing type that the engine did not seed (an
    /// inherited field, or one declared after the use), declared by the named
    /// class.
    Field(CodeUnit),
}
use JavaValueName::*;

type RegionPatterns = HashMap<String, Vec<PatternScope>>;

struct PatternScope {
    end: usize,
    broken: bool,
    regions: JavaPatternBindingRegions,
}

#[derive(Default)]
pub(super) struct ValueScope {
    pub depths: Vec<usize>,
    fields: CaptureScopedMemo<RefCell<HashMap<usize, HashSet<String>>>>,
    patterns: CaptureScopedMemo<RefCell<HashMap<usize, RegionPatterns>>>,
    imports: CaptureScopedMemo<OnceCell<Vec<ImportInfo>>>,
    imported: CaptureScopedMemo<RefCell<HashMap<String, JavaValueName>>>,
    members: CaptureScopedMemo<RefCell<HashMap<(CodeUnit, String), FieldMembers>>>,
}

/// The fields named `name` that a class has as members (JLS 8.2): the
/// declaring class and declaration of each, and whether an unread part of the
/// hierarchy could add or hide more.
#[derive(Clone, Default)]
struct FieldMembers {
    fields: Vec<(CodeUnit, CodeUnit)>,
    open: bool,
}

pub(super) struct ValueSite<'a> {
    pub reads: &'a ReadCapability,
    pub graph: &'a JavaGraphSource<'a>,
    pub java: &'a dyn JavaSource,
    pub file: &'a ProjectFile,
    pub source: &'a str,
    pub ranges: &'a ClassRangeIndex,
    pub bindings: &'a LocalInferenceEngine<String>,
}

impl ValueScope {
    pub fn classify(&self, site: ValueSite<'_>, node: Node<'_>) -> JavaValueName {
        if node.kind() != "identifier" {
            return Absent;
        }
        if names_a_type_only(node) {
            return Absent;
        }
        let name = node_text(node, site.source);
        let mut depths = self.depths.iter().rev();
        let mut child = node;
        let mut lexical = Absent;
        while let Some(parent) = child.parent() {
            if is_java_type_body(parent.kind()) {
                let Some(&depth) = depths.next() else {
                    return Open;
                };
                if site.bindings.is_shadowed_below_scope(depth, name) {
                    return Bound(Binding::Engine);
                }
                if lexical != Absent {
                    return lexical;
                }
                // Require a declaration in this body. A root class seed
                // alone is never evidence of a field with the same name.
                if site.bindings.is_shadowed_at_or_below_scope(depth, name)
                    && self.fields.read(&site.reads.memo_attribution(), |fields| {
                        fields
                            .borrow_mut()
                            .entry(parent.id())
                            .or_insert_with(|| body_fields(parent, site.source))
                            .contains(name)
                    })
                {
                    return Bound(Binding::Engine);
                }
                if let Some(class) = site.ranges.enclosing_unit(parent.start_byte()) {
                    let found = self.field_members(&site, class, name);
                    let result = match (found.fields.as_slice(), found.open) {
                        // A field this class does not seed in the engine: its
                        // inherited fields, or one declared after the use.
                        ([(declaring, _)], false) => Bound(Binding::Field(declaring.clone())),
                        ([], true) => Open,
                        ([], false) => Absent,
                        _ => Bound(Binding::Untyped),
                    };
                    if result != Absent {
                        return result;
                    }
                }
            } else if lexical_binding(parent, child, name, site.source) {
                lexical = Bound(Binding::Untyped);
            } else if lexical == Absent
                && (matches!(
                    parent.kind(),
                    "method_declaration"
                        | "constructor_declaration"
                        | "compact_constructor_declaration"
                        | "lambda_expression"
                        | "static_initializer"
                        | "field_declaration"
                        | "constant_declaration"
                        | "enum_constant"
                ) || (parent.kind() == "block"
                    && parent.parent().is_some_and(|p| is_java_type_body(p.kind()))))
            {
                lexical = self.pattern_binding(&site, parent, node, name);
            }
            child = parent;
        }
        if site.bindings.is_shadowed_below_scope(0, name) {
            return Bound(Binding::Engine);
        }
        if lexical != Absent {
            return lexical;
        }
        let attribution = site.reads.memo_attribution();
        if let Some(found) = self.imported.read(&attribution, |imported| {
            imported.borrow().get(name).cloned()
        }) {
            return found;
        }
        let found = self.imported_value(&site, name);
        self.imported.read(&attribution, |imported| {
            imported.borrow_mut().insert(name.to_owned(), found.clone())
        });
        found
    }

    fn imported_value(&self, site: &ValueSite<'_>, name: &str) -> JavaValueName {
        let mut result = Absent;
        let imports = self
            .imports
            .read(&site.reads.memo_attribution(), |imports| {
                imports.get_or_init(|| site.java.import_info_of(site.graph.token, site.file))
            });
        for import in imports {
            let Some(path) = static_import_path(import) else {
                continue;
            };
            let owner = if import.is_wildcard {
                path.render_segments(".")
            } else {
                let Some((member, owner)) = path.segments.split_last() else {
                    continue;
                };
                if member != name {
                    continue;
                }
                owner.join(".")
            };
            // An owner that did not resolve to one workspace class is not read.
            let mut classes = site
                .graph
                .index
                .definitions(&owner)
                .filter(CodeUnit::is_class);
            let (Some(class), None) = (classes.next(), classes.next()) else {
                continue;
            };
            // Static imports bring in the owner's members, inherited ones
            // included, that the importing file may name (JLS 7.5.3, 7.5.4).
            let found = self.field_members(site, &class, name);
            let mut open = found.open;
            for (declaring, field) in &found.fields {
                match imported_by(site, declaring, field) {
                    // Importing a field does not resolve a type for it.
                    Importable::Yes => return Bound(Binding::Untyped),
                    Importable::No => {}
                    Importable::Unknown => open = true,
                }
            }
            if open {
                result = Open;
            }
        }
        result
    }

    /// The fields named `name` that `class` has as members. A field declared
    /// in a class hides every same-named field above it on its path, static
    /// or not, accessible or not (JLS 8.3); a path ends at the first class
    /// that declares one. Only declarations `class` inherits are kept, and a
    /// declaration reached by several paths is one field. Supertypes that did
    /// not resolve to workspace types are not read.
    fn field_members(&self, site: &ValueSite<'_>, class: &CodeUnit, name: &str) -> FieldMembers {
        let attribution = site.reads.memo_attribution();
        let key = (class.clone(), name.to_owned());
        if let Some(found) = self
            .members
            .read(&attribution, |members| members.borrow().get(&key).cloned())
        {
            return found;
        }
        let found = read_field_members(site.graph, class, name);
        self.members.read(&attribution, |members| {
            members.borrow_mut().insert(key, found.clone())
        });
        found
    }

    /// The Java pattern variables named `name` that the enclosing region
    /// declares, judged at `focus` by the JLS 6.3.1 geometry of
    /// `java_pattern_binding_visible`: one definitely in scope binds the name,
    /// one that may be in scope leaves it open.
    fn pattern_binding(
        &self,
        site: &ValueSite<'_>,
        region: Node<'_>,
        focus: Node<'_>,
        name: &str,
    ) -> JavaValueName {
        let source = site.source;
        let mut patterns = self
            .patterns
            .read(&site.reads.memo_attribution(), |patterns| {
                patterns.borrow_mut()
            });
        let by_name = patterns.entry(region.start_byte()).or_insert_with(|| {
            let mut names = HashMap::default();
            let mut stack = vec![region];
            while let Some(node) = stack.pop() {
                if is_java_type_body(node.kind())
                    || (node != region && node.kind() == "lambda_expression")
                {
                    continue;
                }
                if let Some(id) = java_pattern_binding_name(node) {
                    names
                        .entry(node_text(id, source).to_owned())
                        .or_insert_with(Vec::new)
                        .push(PatternScope {
                            end: node.end_byte(),
                            broken: node.has_error(),
                            regions: java_pattern_binding_regions(node),
                        });
                }
                stack.extend(node.named_children(&mut node.walk()));
            }
            names
        });
        let Some(scopes) = by_name.get(name) else {
            return Absent;
        };
        let mut result = Absent;
        for scope in scopes {
            if scope.broken {
                result = Open;
            } else if focus.start_byte() >= scope.end {
                match scope
                    .regions
                    .visibility_at(focus.start_byte(), focus.end_byte())
                {
                    Some(true) => return Bound(Binding::Untyped),
                    None => result = Open,
                    Some(false) => {}
                }
            }
        }
        result
    }
}

fn read_field_members(graph: &JavaGraphSource<'_>, class: &CodeUnit, name: &str) -> FieldMembers {
    let declared = |unit: &CodeUnit| {
        graph
            .structural_members(unit.fq(), name)
            .into_iter()
            .filter(CodeUnit::is_field)
            .collect::<Vec<_>>()
    };
    let direct = declared(class);
    if !direct.is_empty() {
        return FieldMembers {
            fields: direct.into_iter().map(|f| (class.clone(), f)).collect(),
            open: false,
        };
    }
    let mut found = FieldMembers::default();
    let Some(provider) = graph.hierarchy else {
        return found;
    };
    let mut seen = HashSet::from_iter([class.clone()]);
    let mut stack = vec![class.clone()];
    while let Some(unit) = stack.pop() {
        if seen.len() > 4096 {
            found.open = true;
            break;
        }
        for ancestor in provider.member_family_ancestors(&unit).resolved {
            if !seen.insert(ancestor.clone()) {
                continue;
            }
            let fields = declared(&ancestor);
            if fields.is_empty() {
                stack.push(ancestor);
                continue;
            }
            // This path ends here, whether or not `class` inherits the field.
            for field in fields {
                match member_is_inherited(graph, provider, class, &ancestor, &field) {
                    Ok(true) => found.fields.push((ancestor.clone(), field)),
                    Ok(false) => {}
                    Err(()) => found.open = true,
                }
            }
        }
    }
    found
}

enum Importable {
    Yes,
    No,
    Unknown,
}

/// Whether a static import in the importing file brings `field`, a member of
/// the import's owner declared by `declaring`, into scope: it must be static
/// and accessible from the file (JLS 6.6.1, 7.5.3, 7.5.4). Metadata that is
/// missing or that its alternatives disagree on is unknown.
fn imported_by(site: &ValueSite<'_>, declaring: &CodeUnit, field: &CodeUnit) -> Importable {
    let alternatives = site.graph.index.signature_metadata(field);
    let Some(first) = alternatives.first() else {
        return Importable::Unknown;
    };
    if alternatives
        .iter()
        .any(|alternative| alternative.field_is_static() != first.field_is_static())
    {
        return Importable::Unknown;
    }
    if !first.field_is_static() {
        return Importable::No;
    }
    match declared_member_visibility(site.graph, field) {
        Ok(DeclaredVisibility::Public) => Importable::Yes,
        Ok(DeclaredVisibility::Private) => Importable::No,
        Ok(DeclaredVisibility::Protected | DeclaredVisibility::PackagePrivate) => {
            let package = site.java.cached_package_name(site.file);
            if declaring.package_name() == package.as_deref().unwrap_or("") {
                Importable::Yes
            } else {
                Importable::No
            }
        }
        _ => Importable::Unknown,
    }
}

/// Whether `head` starts a name that can only denote a type: the qualifier of
/// `Q.this` or `Q.super` (JLS 15.8.4, 15.12.1) or the type of `T::new`
/// (JLS 15.13). A variable of the same name is not read there.
fn names_a_type_only(head: Node<'_>) -> bool {
    let mut top = head;
    while let Some(parent) = top.parent() {
        if java_qualified_this_qualifier(parent) == Some(top)
            || constructor_method_reference_receiver(parent) == Some(top)
            || (matches!(parent.kind(), "method_invocation" | "field_access")
                && parent.child_by_field_name("object") == Some(top)
                && parent
                    .named_children(&mut parent.walk())
                    .any(|child| child.kind() == "super"))
        {
            return true;
        }
        if parent.kind() == "field_access" && parent.child_by_field_name("object") == Some(top) {
            top = parent;
        } else {
            return false;
        }
    }
    false
}

fn lexical_binding(parent: Node<'_>, child: Node<'_>, name: &str, source: &str) -> bool {
    let same = |n: Node<'_>| node_text(n, source) == name;
    match parent.kind() {
        "lambda_expression" | "method_declaration" | "constructor_declaration"
            if parent.child_by_field_name("body") == Some(child) =>
        {
            parent
                .child_by_field_name("parameters")
                .is_some_and(|params| match params.kind() {
                    "identifier" => same(params),
                    "inferred_parameters" => params.named_children(&mut params.walk()).any(same),
                    _ => params.named_children(&mut params.walk()).any(|p| {
                        p.kind() == "spread_parameter" && spread_parameter_name(p).is_some_and(same)
                    }),
                })
        }
        "try_with_resources_statement" if child.kind() == "block" => parent
            .child_by_field_name("resources")
            .is_some_and(|r| resources_before(r, child.start_byte(), same)),
        "resource_specification" => resources_before(parent, child.start_byte(), same),
        _ => false,
    }
}
fn resources_before(resources: Node<'_>, end: usize, same: impl Fn(Node<'_>) -> bool) -> bool {
    resources
        .named_children(&mut resources.walk())
        .any(|r| r.end_byte() <= end && r.child_by_field_name("name").is_some_and(&same))
}

fn body_fields(body: Node<'_>, source: &str) -> HashSet<String> {
    let mut names = HashSet::default();
    for parameter in java_record_body_parameters(body) {
        if let Some(id) = parameter.child_by_field_name("name") {
            names.insert(node_text(id, source).to_owned());
        }
    }
    let body = body
        .named_children(&mut body.walk())
        .find(|child| child.kind() == "enum_body_declarations")
        .unwrap_or(body);
    for field in body
        .named_children(&mut body.walk())
        .filter(|node| node.kind() == "field_declaration")
    {
        for decl in field
            .named_children(&mut field.walk())
            .filter(|node| node.kind() == "variable_declarator")
        {
            if let Some(id) = decl.child_by_field_name("name") {
                names.insert(node_text(id, source).to_owned());
            }
        }
    }
    names
}
