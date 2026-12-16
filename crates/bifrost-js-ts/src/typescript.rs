//! TypeScript's declaration walk.
//!
//! The whole free-function band of `analyzer/typescript/mod.rs`: the top-level
//! parse driver, ambient and global-module handling, the class-like/function/
//! value visitors, type-alias member expansion, the shape-preservation analysis
//! and the signature renderers. Everything here takes plain syntax and core
//! types, so none of it ever named `TypescriptAnalyzer`.
//!
//! `brokk-bifrost-analysis` keeps the shim: the `TypescriptAnalyzer` struct with
//! its `JsTsMemoCaches` bucket and `AliasResolver`, the `CodeUnitIndex` and
//! `IAnalyzer` impls, the `TypescriptAdapter` forwarding shell whose
//! `parse_file` calls [`parse_typescript_file`], and the SPI registration.

use crate::hierarchy::extract_ts_supertypes;
use crate::imports::{
    parse_commonjs_require_import_syntaxes_from_node, parse_es_import_syntaxes_from_node,
};
use crate::model::*;
use crate::parse::flow_dialect_blocks_extraction;
use crate::primary::JsTsParsedFile;
use crate::providers::JsTsSource;
use crate::syntax::{inline_object_type, js_program_is_external_module};
use crate::ts_owners::{node_text_matches, ts_parameter_name_node, ts_unwrap_expression};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::model::{CodeUnit, SignatureMetadata};
use brokk_bifrost_core::analyzer::parsed_file::ParsedFile;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::{Node, Tree};

/// The TypeScript half of `LanguageAdapter::parse_file`: walk `tree`'s top level
/// and record every declaration, import statement and export the file spells,
/// including ambient and `declare global` bodies.
pub fn parse_typescript_file(file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
    let root = tree.root_node();
    let blocked = flow_dialect_blocks_extraction(file, root, source);
    let module = module_code_unit(file);
    let top_level_field_identity = if js_program_is_external_module(root, source) {
        file_scoped_field_identity
    } else {
        program_scoped_field_identity
    };
    let exported_roots = crate::identifiers::es_named_exported_roots(root, source);
    let lexical_bindings = crate::syntax::JsTsLexicalBindingIndex::build(root, source);
    let mut assignments =
        crate::javascript::JsAssignmentDeclarations::new(root, source, &lexical_bindings);
    crate::primary::parse_primary_with_lexical_bindings(
        source,
        tree,
        &crate::structural::TYPESCRIPT_STRUCTURAL_SPEC,
        lexical_bindings,
        assignments.commonjs().clone(),
        |parsed, event| {
            if blocked {
                return;
            }
            match event {
                crate::primary::PrimaryEvent::Enter {
                    node: child,
                    parent_kind,
                    depth,
                } => {
                    if depth == 1 {
                        match child.kind() {
                            "import_statement" => {
                                parsed.add_import_syntaxes(parse_es_import_syntaxes_from_node(
                                    child, source,
                                ));
                            }
                            "expression_statement" => {
                                if let Some(namespace) = ts_internal_module_statement(child) {
                                    visit_ts_class_like(
                                        file, source, namespace, None, parsed, false,
                                    );
                                } else {
                                    let imports = parse_commonjs_require_import_syntaxes_from_node(
                                        child, source,
                                    );
                                    if !imports.is_empty() {
                                        parsed.add_import_syntaxes(imports);
                                    }
                                }
                            }
                            "export_statement" => {
                                visit_ts_export(file, source, child, None, parsed, &exported_roots)
                            }
                            "ambient_declaration" => {
                                visit_ts_ambient_declarations(
                                    file,
                                    source,
                                    child,
                                    None,
                                    parsed,
                                    false,
                                    top_level_field_identity,
                                );
                            }
                            "internal_module" if ts_is_global_internal_module(child, source) => {
                                visit_ts_ambient_declarations(
                                    file,
                                    source,
                                    child,
                                    None,
                                    parsed,
                                    false,
                                    program_scoped_field_identity,
                                );
                            }
                            "class_declaration"
                            | "abstract_class_declaration"
                            | "interface_declaration"
                            | "enum_declaration"
                            | "internal_module" => {
                                visit_ts_class_like(file, source, child, None, parsed, false);
                            }
                            "function_declaration"
                            | "generator_function_declaration"
                            | "function_signature" => {
                                visit_ts_function(file, source, child, None, parsed, false);
                            }
                            "lexical_declaration" | "variable_declaration" => {
                                if matches!(
                                    child.kind(),
                                    "lexical_declaration" | "variable_declaration"
                                ) {
                                    let imports = parse_commonjs_require_import_syntaxes_from_node(
                                        child, source,
                                    );
                                    if !imports.is_empty() {
                                        parsed.add_import_syntaxes(imports);
                                    }
                                }
                                visit_ts_value(
                                    file,
                                    source,
                                    child,
                                    None,
                                    parsed,
                                    false,
                                    &exported_roots,
                                    top_level_field_identity,
                                );
                            }
                            "type_alias_declaration" => {
                                visit_ts_type_alias(file, source, child, None, parsed, false);
                            }
                            _ => {}
                        }
                    }
                    assignments.enter(file, source, child, parent_kind, parsed);
                }
                crate::primary::PrimaryEvent::Exit { node } => {
                    assignments.exit(node);
                    if node.id() == root.id() && parsed.has_module_imports() {
                        parsed.add_code_unit(module.clone(), root, source, None, None);
                    }
                }
            }
        },
    )
}

/// A type alias renders as its own signature line. TypeScript-only: no other
/// dialect in this family has the form.
pub fn ts_type_alias_skeleton(host: &dyn JsTsSource, code_unit: &CodeUnit) -> Option<String> {
    host.is_type_alias(code_unit)
        .then(|| host.raw_signatures(code_unit).first().cloned())
        .flatten()
}

fn visit_ts_ambient_declarations(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: Option<&CodeUnit>,
    parsed: &mut JsTsParsedFile<'_>,
    exported: bool,
    top_level_field_identity: TopLevelFieldIdentity,
) {
    let mut pending = vec![(node, exported, top_level_field_identity)];
    while let Some((node, exported, top_level_field_identity)) = pending.pop() {
        let definition = if node.kind() == "export_statement" {
            node.child_by_field_name("declaration").unwrap_or(node)
        } else {
            node
        };
        match definition.kind() {
            "ambient_declaration" | "statement_block" => {
                let mut cursor = definition.walk();
                let start = pending.len();
                pending.extend(
                    definition
                        .named_children(&mut cursor)
                        .map(|child| (child, exported, top_level_field_identity)),
                );
                pending[start..].reverse();
            }
            "internal_module" if ts_is_global_internal_module(definition, source) => {
                if let Some(body) = definition.child_by_field_name("body") {
                    let mut cursor = body.walk();
                    let start = pending.len();
                    pending.extend(body.named_children(&mut cursor).map(|child| {
                        (
                            child,
                            false,
                            program_scoped_field_identity as TopLevelFieldIdentity,
                        )
                    }));
                    pending[start..].reverse();
                }
            }
            "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "internal_module" => {
                visit_ts_class_like(file, source, definition, parent, parsed, exported);
            }
            "function_declaration" | "function_signature" => {
                visit_ts_function(file, source, definition, parent, parsed, exported);
            }
            "lexical_declaration" | "variable_declaration" => {
                visit_ts_value(
                    file,
                    source,
                    definition,
                    parent,
                    parsed,
                    exported,
                    &HashSet::default(),
                    top_level_field_identity,
                );
            }
            "type_alias_declaration" => {
                visit_ts_type_alias(file, source, definition, parent, parsed, exported);
            }
            _ => {}
        }
    }
}

pub fn ts_is_global_internal_module(node: Node<'_>, source: &str) -> bool {
    node.kind() == "internal_module"
        && node
            .child_by_field_name("name")
            .is_some_and(|name| trim_statement(node_text(name, source)) == "global")
}

fn ts_internal_module_statement(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "internal_module" {
        return Some(node);
    }
    if node.kind() != "expression_statement" || node.named_child_count() != 1 {
        return None;
    }
    node.named_child(0)
        .filter(|child| child.kind() == "internal_module")
}

fn visit_ts_export(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: Option<&CodeUnit>,
    parsed: &mut JsTsParsedFile<'_>,
    exported_roots: &HashSet<String>,
) {
    if let Some(declaration) = node.child_by_field_name("declaration") {
        match declaration.kind() {
            "ambient_declaration" => {
                visit_ts_ambient_declarations(
                    file,
                    source,
                    declaration,
                    parent,
                    parsed,
                    true,
                    file_scoped_field_identity,
                );
            }
            "internal_module" if ts_is_global_internal_module(declaration, source) => {
                visit_ts_ambient_declarations(
                    file,
                    source,
                    declaration,
                    parent,
                    parsed,
                    true,
                    program_scoped_field_identity,
                );
            }
            "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "internal_module" => {
                if matches!(
                    declaration.kind(),
                    "class_declaration" | "abstract_class_declaration"
                ) && declaration.child_by_field_name("name").is_none()
                    && export_is_default(node, source)
                    && parent.is_none()
                {
                    visit_ts_default_export_class(file, source, node, declaration, parsed);
                } else {
                    visit_ts_class_like(file, source, node, parent, parsed, true);
                }
            }
            "function_declaration" | "generator_function_declaration" | "function_signature" => {
                if declaration.kind() == "function_declaration"
                    && declaration.child_by_field_name("name").is_none()
                    && export_is_default(node, source)
                    && parent.is_none()
                {
                    visit_ts_default_export_function(file, source, node, declaration, parsed);
                } else {
                    visit_ts_function(file, source, node, parent, parsed, true);
                }
            }
            "type_alias_declaration" => {
                visit_ts_type_alias(file, source, node, parent, parsed, true);
            }
            "lexical_declaration" | "variable_declaration" => {
                visit_ts_value(
                    file,
                    source,
                    node,
                    parent,
                    parsed,
                    true,
                    exported_roots,
                    file_scoped_field_identity,
                );
            }
            _ => {}
        }
    } else if parent.is_none()
        && let Some(value) = node.child_by_field_name("value")
    {
        visit_ts_default_export_value(file, source, node, value, parsed);
    }
}

fn visit_ts_default_export_value(
    file: &ProjectFile,
    source: &str,
    export: Node<'_>,
    value: Node<'_>,
    parsed: &mut JsTsParsedFile<'_>,
) {
    visit_default_export_value(
        file,
        source,
        export,
        value,
        parsed,
        |file, source, export, function, parsed| {
            visit_ts_default_export_function(file, source, export, function, parsed);
        },
        |file, source, export, class, parsed| {
            visit_ts_default_export_class(file, source, export, class, parsed);
        },
        visit_ts_object_literal_properties,
    );
}

fn visit_ts_default_export_function(
    file: &ProjectFile,
    source: &str,
    export: Node<'_>,
    function: Node<'_>,
    parsed: &mut JsTsParsedFile<'_>,
) -> CodeUnit {
    let code_unit = add_default_export_unit(
        file,
        source,
        export,
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
        parsed,
    );
    parsed.add_signature_with_metadata(
        code_unit.clone(),
        ts_callable_signature_metadata(
            ts_default_export_function_signature(function, source),
            function,
            source,
        ),
    );
    visit_ts_return_surface_members(file, source, function, &code_unit, &code_unit, parsed);
    code_unit
}

fn visit_ts_default_export_class(
    file: &ProjectFile,
    source: &str,
    export: Node<'_>,
    class: Node<'_>,
    parsed: &mut JsTsParsedFile<'_>,
) -> CodeUnit {
    let code_unit = add_default_export_unit(
        file,
        source,
        export,
        brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
        parsed,
    );
    parsed.add_signature(
        code_unit.clone(),
        ts_default_export_class_signature(export, source),
    );
    let supertypes = extract_ts_supertypes(class, source);
    if !supertypes.is_empty() {
        parsed.set_raw_supertypes(code_unit.clone(), supertypes);
    }
    let _nested = visit_ts_class_like_body(file, source, class, &code_unit, &code_unit, parsed);
    code_unit
}

fn visit_ts_class_like(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: Option<&CodeUnit>,
    parsed: &mut JsTsParsedFile<'_>,
    exported: bool,
) -> Option<CodeUnit> {
    let mut first = None;
    let mut stack = vec![(node, parent.cloned(), exported)];
    while let Some((node, parent, exported)) = stack.pop() {
        let definition = if node.kind() == "export_statement" {
            node.child_by_field_name("declaration").unwrap_or(node)
        } else {
            node
        };
        let Some(name_node) = definition.child_by_field_name("name") else {
            continue;
        };
        let name = trim_statement(node_text(name_node, source));
        if name.is_empty() {
            continue;
        }
        let short_name = parent
            .as_ref()
            .map(|parent| format!("{}.{}", parent.short_name(), name))
            .unwrap_or(name.clone());
        let fq = match &parent {
            Some(parent) => parent
                .fq()
                .clone()
                .with_pushed(segment_interner().intern(&name, SegmentKind::Type)),
            None => FqName::new().with_pushed(segment_interner().intern(&name, SegmentKind::Type)),
        };
        let code_unit = CodeUnit::new_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
            "",
            short_name,
            fq,
        );
        if first.is_none() {
            first = Some(code_unit.clone());
        }
        let top_level = parent.clone().unwrap_or_else(|| code_unit.clone());
        let range_node = if exported { node } else { definition };
        parsed.add_code_unit(
            code_unit.clone(),
            range_node,
            source,
            parent.clone(),
            Some(top_level.clone()),
        );
        parsed.add_signature(
            code_unit.clone(),
            ts_class_signature(node, source, exported),
        );
        let supertypes = extract_ts_supertypes(definition, source);
        if !supertypes.is_empty() {
            parsed.set_raw_supertypes(code_unit.clone(), supertypes);
        }

        if definition.kind() == "enum_declaration" {
            if let Some(body) = definition.child_by_field_name("body") {
                for index in 0..body.named_child_count() {
                    let Some(child) = body.named_child(index) else {
                        continue;
                    };
                    if child.kind() == "enum_assignment"
                        || child.kind() == "property_identifier"
                        || child.kind() == "identifier"
                    {
                        visit_ts_enum_member(file, source, child, &code_unit, &top_level, parsed);
                    }
                }
            }
            continue;
        }

        let nested_class_like =
            visit_ts_class_like_body(file, source, definition, &code_unit, &top_level, parsed);
        stack.extend(
            nested_class_like
                .into_iter()
                .rev()
                .map(|child| (child, Some(code_unit.clone()), false)),
        );
    }
    first
}

fn visit_ts_class_like_body<'tree>(
    file: &ProjectFile,
    source: &str,
    class_like: Node<'tree>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) -> Vec<Node<'tree>> {
    let Some(body) = class_like.child_by_field_name("body") else {
        return Vec::new();
    };
    let mut nested_class_like = Vec::new();
    for index in 0..body.named_child_count() {
        let Some(child) = body.named_child(index) else {
            continue;
        };
        match child.kind() {
            "method_definition" | "method_signature" | "abstract_method_signature" => {
                visit_ts_method(file, source, child, parent, top_level, parsed);
            }
            "public_field_definition" | "property_signature" | "index_signature" => {
                visit_ts_field(file, source, child, parent, top_level, parsed);
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "internal_module" => {
                nested_class_like.push(child);
            }
            "expression_statement" => {
                if let Some(namespace) = ts_internal_module_statement(child) {
                    nested_class_like.push(namespace);
                }
            }
            "export_statement" => {
                visit_ts_export(
                    file,
                    source,
                    child,
                    Some(parent),
                    parsed,
                    &HashSet::default(),
                );
            }
            _ => {}
        }
    }
    nested_class_like
}

fn visit_ts_function(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: Option<&CodeUnit>,
    parsed: &mut JsTsParsedFile<'_>,
    exported: bool,
) {
    let definition = if node.kind() == "export_statement" {
        node.child_by_field_name("declaration").unwrap_or(node)
    } else {
        node
    };
    let Some(name_node) = definition.child_by_field_name("name") else {
        return;
    };
    let name = trim_statement(node_text(name_node, source));
    if name.is_empty() {
        return;
    }
    let short_name = parent
        .map(|parent| format!("{}.{}", parent.short_name(), name))
        .unwrap_or_else(|| name.clone());
    let fq = match parent {
        Some(parent) => parent
            .fq()
            .clone()
            .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
        None => FqName::new().with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
    };
    let code_unit = CodeUnit::new_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
        "",
        short_name,
        fq,
    );
    let top_level = parent.cloned().unwrap_or_else(|| code_unit.clone());
    let range_node = if exported { node } else { definition };
    parsed.add_code_unit(
        code_unit.clone(),
        range_node,
        source,
        parent.cloned(),
        Some(top_level.clone()),
    );
    let signature = ts_function_signature(node, source, exported);
    parsed.add_signature_with_metadata(
        code_unit.clone(),
        ts_callable_signature_metadata(signature, definition, source)
            // An overload signature or ambient declaration has no body and must
            // never be treated as runnable behavior (#1658, the da26602 shape).
            .with_declaration_only(definition.kind() == "function_signature"),
    );
    visit_ts_return_surface_members(file, source, definition, &code_unit, &top_level, parsed);
}

/// Index a `type` alias as the type declaration it is: a
/// [`CodeUnitType::Class`] carrying a [`SegmentKind::Type`] segment, the same
/// identity rule [`visit_ts_class_like`] applies to a class, an interface, and
/// an enum.
///
/// It used to mint a `Field` unit with a `SegmentKind::Member` segment, which
/// is byte-for-byte what [`visit_ts_value`] mints for a module-scope `const` of
/// the same name. `declaration_id` hashes segment kinds, so
/// `type Config = ...` beside `const Config = ...` produced one CodeUnit
/// instead of two and the `const` was unreachable (#2911).
///
/// The alias keeps the file-name `Path` prefix a module-scope binding carries
/// rather than the bare name a class carries, so the rendered name is unchanged
/// and only the persisted identity moves.
fn visit_ts_type_alias(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: Option<&CodeUnit>,
    parsed: &mut JsTsParsedFile<'_>,
    exported: bool,
) {
    let definition = if node.kind() == "export_statement" {
        node.child_by_field_name("declaration").unwrap_or(node)
    } else {
        node
    };
    let Some(name_node) = definition.child_by_field_name("name") else {
        return;
    };
    let name = trim_statement(node_text(name_node, source));
    let short_name = parent
        .map(|parent| format!("{}.{}", parent.short_name(), name))
        .unwrap_or_else(|| file_scoped_field_name(file, &name));
    // Mirrors `short_name` above: a nested type alias is its owner's name
    // extended by its own `Type` segment; a top-level one carries the same
    // file-name `Path` prefix a module-scope binding carries.
    let fq = match parent {
        Some(parent) => parent
            .fq()
            .clone()
            .with_pushed(segment_interner().intern(&name, SegmentKind::Type)),
        None => file_scoped_type_fq(file, &name),
    };
    let code_unit = CodeUnit::new_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
        "",
        short_name,
        fq,
    );
    let top_level = parent.cloned().unwrap_or_else(|| code_unit.clone());
    let range_node = if exported { node } else { definition };
    parsed.add_code_unit(
        code_unit.clone(),
        range_node,
        source,
        parent.cloned(),
        Some(top_level.clone()),
    );
    parsed.add_signature(code_unit.clone(), trim_statement(node_text(node, source)));
    parsed.mark_type_alias(code_unit.clone());
    visit_ts_type_alias_members(file, source, definition, &code_unit, &top_level, parsed);
}

#[allow(clippy::too_many_arguments)]
fn visit_ts_value(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: Option<&CodeUnit>,
    parsed: &mut JsTsParsedFile<'_>,
    exported: bool,
    exported_roots: &HashSet<String>,
    top_level_field_identity: TopLevelFieldIdentity,
) {
    let definition = if node.kind() == "export_statement" {
        node.child_by_field_name("declaration").unwrap_or(node)
    } else {
        node
    };

    for index in 0..definition.named_child_count() {
        let Some(child) = definition.named_child(index) else {
            continue;
        };
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        if matches!(name_node.kind(), "object_pattern" | "array_pattern") {
            let signature = ts_variable_signature(definition, child, source, exported);
            let range_node = if exported { node } else { definition };
            add_destructured_binder_units(
                file,
                source,
                name_node,
                range_node,
                parent,
                &signature,
                parsed,
                top_level_field_identity,
            );
            continue;
        }
        let name = trim_statement(node_text(name_node, source));
        if name.is_empty() {
            continue;
        }
        let value = child.child_by_field_name("value");
        let is_function = value
            .map(|value| matches!(value.kind(), "arrow_function" | "function_expression"))
            .unwrap_or(false);
        let module_surface = parent.is_none()
            && (exported || exported_roots.contains(&name))
            && value.is_some_and(|value| {
                ts_exported_surface_object_literal_value(child, value, source).is_some()
            });
        let kind = if is_function {
            brokk_bifrost_core::analyzer::model::CodeUnitType::Function
        } else {
            brokk_bifrost_core::analyzer::model::CodeUnitType::Field
        };
        let short_name = if kind == brokk_bifrost_core::analyzer::model::CodeUnitType::Field {
            if let Some(parent) = parent {
                format!("{}.{}", parent.short_name(), name)
            } else {
                top_level_field_identity(file, &name).0
            }
        } else {
            parent
                .map(|parent| format!("{}.{}", parent.short_name(), name))
                .unwrap_or_else(|| name.clone())
        };
        // Mirrors `short_name` above segment-for-segment. Script and module
        // fields use their program and file identities, respectively.
        let fq = if kind == brokk_bifrost_core::analyzer::model::CodeUnitType::Field {
            match parent {
                Some(parent) => parent
                    .fq()
                    .clone()
                    .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
                None => top_level_field_identity(file, &name).1,
            }
        } else {
            match parent {
                Some(parent) => parent
                    .fq()
                    .clone()
                    .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
                None => {
                    FqName::new().with_pushed(segment_interner().intern(&name, SegmentKind::Member))
                }
            }
        };
        let code_unit = CodeUnit::new_fq(file.clone(), kind, "", short_name, fq);
        let top_level = parent.cloned().unwrap_or_else(|| code_unit.clone());
        let range_node = if exported { node } else { definition };
        parsed.add_named_code_unit(
            code_unit.clone(),
            range_node,
            name_node,
            source,
            parent.cloned(),
            Some(top_level.clone()),
        );
        let variable_signature = if is_function {
            let signature = ts_variable_function_signature(definition, child, source, exported);
            if let Some(value) = value {
                parsed.add_signature_with_metadata(
                    code_unit.clone(),
                    ts_callable_signature_metadata(signature.clone(), value, source),
                );
                visit_ts_return_surface_members(
                    file, source, value, &code_unit, &top_level, parsed,
                );
            } else {
                parsed.add_signature(code_unit.clone(), signature.clone());
            }
            signature
        } else {
            let signature = ts_variable_signature(definition, child, source, exported);
            parsed.add_signature(code_unit.clone(), signature.clone());
            signature
        };
        let indexable_object = if !is_function {
            value.and_then(|value| {
                if module_surface {
                    ts_exported_surface_object_literal_value(child, value, source)
                } else {
                    ts_indexable_object_literal_value(child, value, source)
                }
            })
        } else {
            None
        };
        if let Some(object) = indexable_object {
            visit_ts_object_literal_properties(
                file, source, object, &code_unit, &top_level, parsed,
            );
        }
        if module_surface
            && kind == brokk_bifrost_core::analyzer::model::CodeUnitType::Field
            && parent.is_none()
        {
            let surface_fq =
                FqName::new().with_pushed(segment_interner().intern(&name, SegmentKind::Member));
            let surface_code_unit = CodeUnit::new_fq(
                file.clone(),
                brokk_bifrost_core::analyzer::model::CodeUnitType::Field,
                "",
                name,
                surface_fq,
            );
            parsed.add_code_unit(
                surface_code_unit.clone(),
                range_node,
                source,
                None,
                Some(surface_code_unit.clone()),
            );
            parsed.add_signature(surface_code_unit.clone(), variable_signature);
            if let Some(object) = indexable_object {
                visit_ts_object_literal_properties(
                    file,
                    source,
                    object,
                    &surface_code_unit,
                    &surface_code_unit,
                    parsed,
                );
            }
        }
    }
}

fn visit_ts_type_alias_members(
    file: &ProjectFile,
    source: &str,
    definition: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    let Some(value) = definition.child_by_field_name("value") else {
        return;
    };
    let container = value.child_by_field_name("body").unwrap_or(value);
    for index in 0..container.named_child_count() {
        let Some(child) = container.named_child(index) else {
            continue;
        };
        match child.kind() {
            "method_signature" | "abstract_method_signature" => {
                visit_ts_method(file, source, child, parent, top_level, parsed);
            }
            "property_signature" | "index_signature" => {
                visit_ts_field(file, source, child, parent, top_level, parsed);
            }
            _ => {}
        }
    }
}

fn ts_indexable_object_literal_value<'tree>(
    declarator: Node<'tree>,
    value: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    crate::syntax::js_ts_object_literal_value(value).or_else(|| {
        (value.kind() == "call_expression")
            .then(|| ts_shape_preserving_call_object_argument(declarator, value, source))
            .flatten()
    })
}

fn ts_exported_surface_object_literal_value<'tree>(
    declarator: Node<'tree>,
    value: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    crate::syntax::js_ts_object_literal_value(value).or_else(|| {
        (value.kind() == "call_expression")
            .then(|| ts_surface_call_object_argument(declarator, value, source))
            .flatten()
    })
}

fn ts_shape_preserving_call_object_argument<'tree>(
    anchor: Node<'tree>,
    call: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    crate::syntax::first_preserved_object_literal_call_argument(call, |index| {
        ts_call_preserves_object_argument_shape(anchor, call, source, index)
    })
}

fn ts_call_preserves_object_argument_shape(
    anchor: Node<'_>,
    call: Node<'_>,
    source: &str,
    argument_index: usize,
) -> bool {
    call_preserves_object_argument_shape(
        call,
        source,
        argument_index,
        TS_SHAPE_DIALECT.call_shape(anchor, call, source, argument_index),
    )
}

fn ts_surface_call_object_argument<'tree>(
    anchor: Node<'tree>,
    call: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    crate::syntax::first_preserved_object_literal_call_argument(call, |index| {
        ts_surface_call_preserves_object_argument_shape(anchor, call, source, index)
    })
}

fn ts_surface_call_preserves_object_argument_shape(
    anchor: Node<'_>,
    call: Node<'_>,
    source: &str,
    argument_index: usize,
) -> bool {
    surface_call_preserves_object_argument_shape(
        call,
        source,
        argument_index,
        TS_SHAPE_DIALECT.call_shape(anchor, call, source, argument_index),
    )
}

const TS_SHAPE_DIALECT: crate::shape_preservation::ShapeDialect =
    crate::shape_preservation::ShapeDialect {
        boundary_kinds: &[
            "function_declaration",
            "function_expression",
            "arrow_function",
            "method_definition",
            "class_declaration",
            "abstract_class_declaration",
            "interface_declaration",
        ],
        parameter_name: ts_parameter_name_node,
        unwrap_expression: ts_unwrap_expression,
        text_matches: node_text_matches,
    };

pub fn ts_function_node_preserves_parameter_shape(
    function: Node<'_>,
    source: &str,
    parameter_index: usize,
) -> bool {
    TS_SHAPE_DIALECT.function_shape(function, source, parameter_index)
}

fn ts_parameter_labels(function: Node<'_>, source: &str) -> Vec<String> {
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter_map(ts_parameter_name_node)
        .filter_map(|name| {
            let label = node_text(name, source).trim();
            (!label.is_empty()).then(|| label.to_string())
        })
        .collect()
}

#[cfg(test)]
mod parameter_shape_tests {
    use super::*;
    use tree_sitter::Parser;

    #[test]
    fn parenthesized_parameter_with_type_assertion_preserves_shape() {
        let source = "const copy = (param: Shape) => (param) as Shape;";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("TypeScript parser language");
        let tree = parser
            .parse(source, None)
            .expect("parse TypeScript fixture");
        let declaration = tree
            .root_node()
            .named_child(0)
            .expect("variable declaration");
        let declarator = declaration.named_child(0).expect("variable declarator");
        let function = declarator
            .child_by_field_name("value")
            .expect("arrow function value");

        assert_eq!(function.kind(), "arrow_function");
        assert!(ts_function_node_preserves_parameter_shape(
            function, source, 0
        ));
    }
}

/// The members of a function's result surface, from both places TypeScript
/// lets an author state them.
///
/// The object literals the body returns have named those members since #1924.
/// A declared return type written as an inline type literal --
/// `export function useFlow(): { id?: string; flow?: string }` -- states the
/// same fact and is the only statement of it when the body returns a call
/// instead of a literal, so a read through the call had nothing to resolve to
/// (#2159).
///
/// One identity serves both: a synthetic member off the function's own `fq`,
/// the scheme the returned-literal members already use, because `useFlow.id` is
/// a name this analyzer synthesizes rather than one the author wrote. A
/// function that both declares the type and returns the literal therefore
/// publishes ONE unit per member carrying a range from each site, with the
/// literal's range and signature first as before.
fn visit_ts_return_surface_members(
    file: &ProjectFile,
    source: &str,
    function: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    let mut objects = Vec::new();
    collect_ts_return_object_literals(function, function.id(), &mut objects);
    for object in objects {
        visit_ts_object_literal_properties(file, source, object, parent, top_level, parsed);
    }
    if let Some(object_type) = function
        .child_by_field_name("return_type")
        .and_then(inline_object_type)
    {
        visit_ts_object_type_members(file, source, object_type, parent, top_level, parsed);
    }
}

/// Publishes each named member of an anonymous `object_type` under `parent`.
///
/// An `index_signature` names no member and is skipped: `[key: string]: T`
/// declares a shape, not an identity a read can resolve to.
fn visit_ts_object_type_members(
    file: &ProjectFile,
    source: &str,
    object_type: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    for index in 0..object_type.named_child_count() {
        let Some(child) = object_type.named_child(index) else {
            continue;
        };
        let kind = match child.kind() {
            "property_signature" => brokk_bifrost_core::analyzer::model::CodeUnitType::Field,
            "method_signature" => brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
            _ => continue,
        };
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        if name_node.kind() == "computed_property_name" {
            continue;
        }
        let name = trim_statement(node_text(name_node, source))
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        if name.is_empty() {
            continue;
        }
        add_ts_object_member(file, source, child, &name, kind, parent, top_level, parsed);
    }
}

#[allow(clippy::too_many_arguments)]
fn add_ts_object_member(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    name: &str,
    kind: brokk_bifrost_core::analyzer::model::CodeUnitType,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    let fq = parent
        .fq()
        .clone()
        .with_pushed(segment_interner().intern(name, SegmentKind::Member));
    let code_unit = CodeUnit::with_signature_and_fq(
        file.clone(),
        kind,
        "",
        format!("{}.{}", parent.short_name(), name),
        None,
        true,
        fq,
    );
    parsed.add_code_unit(
        code_unit.clone(),
        node,
        source,
        Some(parent.clone()),
        Some(top_level.clone()),
    );
    parsed.add_signature(code_unit, trim_statement(node_text(node, source)));
}

fn collect_ts_return_object_literals<'tree>(
    node: Node<'tree>,
    root_id: usize,
    out: &mut Vec<Node<'tree>>,
) {
    collect_return_object_literals(
        node,
        root_id,
        out,
        |node| {
            matches!(
                node.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
                    | "class_declaration"
                    | "abstract_class_declaration"
                    | "interface_declaration"
            )
        },
        crate::syntax::js_ts_object_literal_value,
    );
}

fn visit_ts_object_literal_properties(
    file: &ProjectFile,
    source: &str,
    object: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    for index in 0..object.named_child_count() {
        let Some(child) = object.named_child(index) else {
            continue;
        };
        let Some(name) = ts_object_literal_property_name(child, source) else {
            continue;
        };
        let kind = object_literal_property_kind(child);
        add_ts_object_member(file, source, child, &name, kind, parent, top_level, parsed);
    }
}

/// A static object key that can be represented as a nonempty CodeUnit name.
/// Empty and lone-surrogate keys still have exact property identity, but must
/// not be interned as declaration names or replaced with raw escape spellings.
pub fn ts_object_literal_property_name(node: Node<'_>, source: &str) -> Option<String> {
    let value = crate::syntax::object_literal_property_key_value(node, source)?;
    let name = String::from_utf16(&value).ok()?;
    (!name.is_empty()).then_some(name)
}

pub fn ts_object_literal_property_at_key<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>, String)> {
    let property = match node.kind() {
        "pair" | "shorthand_property_identifier" | "method_definition" => node,
        _ => node.parent().filter(|parent| {
            crate::syntax::object_literal_property_key_node(*parent)
                .is_some_and(|key| key.id() == node.id())
        })?,
    };
    let object = property
        .parent()
        .filter(|parent| parent.kind() == "object")?;
    let member = ts_object_literal_property_name(property, source)?;
    Some((property, object, member))
}

/// The declared name of a class-body or interface member: its `name` child,
/// trimmed of statement noise and string quotes.
///
/// Returns `None` when the node has no `name` child or when tree-sitter error
/// recovery inserted a zero-width (missing) one whose text is empty. In
/// `abstract!: void;` the grammar consumes `abstract` as the field's modifier
/// and recovers the absent name as a missing `property_identifier`; `(): void;`
/// recovers the same way in a `method_signature`. Such a member declares no
/// name a read could resolve to, so the member visitors skip it instead of
/// minting a unit whose segment text is empty (#3020).
fn ts_member_name(node: Node<'_>, source: &str) -> Option<String> {
    let name_node = node.child_by_field_name("name")?;
    let name = trim_statement(node_text(name_node, source))
        .trim_matches('"')
        .to_string();
    (!name.is_empty()).then_some(name)
}

fn visit_ts_method(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    let Some(name) = ts_member_name(node, source) else {
        return;
    };
    let member_name = if is_static_ts_member(node) {
        format!("{name}$static")
    } else {
        name
    };
    // `member_name` already embeds the `$static` suffix (if any) as part of
    // its own text, so pushing it as a single Member segment reproduces the
    // legacy `.{member_name}` join exactly with no new segment kind.
    let fq = parent
        .fq()
        .clone()
        .with_pushed(segment_interner().intern(&member_name, SegmentKind::Member));
    let code_unit = CodeUnit::new_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
        "",
        format!("{}.{}", parent.short_name(), member_name),
        fq,
    );
    parsed.add_code_unit(
        code_unit.clone(),
        node,
        source,
        Some(parent.clone()),
        Some(top_level.clone()),
    );
    let signature = match node.kind() {
        "method_definition" => format!(
            "{} {{ ... }}",
            trim_statement(declaration_header(node, source))
        ),
        _ => trim_statement(declaration_header(node, source)),
    };
    // A bodiless `method_signature` in a class body is an overload signature
    // (or an ambient member): declaration-only, like `function_signature` at
    // file scope. The same node kind inside an `interface_body` is a contract
    // member, not a stub awaiting a same-name implementation, and an
    // `abstract_method_signature` is implemented under a subclass identity;
    // neither is marked.
    let declaration_only = is_class_method_signature(node);
    parsed.add_signature_with_metadata(
        code_unit,
        ts_callable_signature_metadata(signature, node, source)
            .with_declaration_only(declaration_only),
    );
    if member_name == "constructor" {
        visit_ts_constructor_assigned_fields(file, source, node, parent, top_level, parsed);
    }
}

pub(crate) fn is_class_method_signature(node: Node<'_>) -> bool {
    node.kind() == "method_signature"
        && node
            .parent()
            .is_some_and(|body| body.kind() == "class_body")
}

/// Index constructor-assigned instance properties (`this.x = ...`) as Field
/// units, mirroring the JavaScript analyzer: pre-class-field style codebases
/// (and any constructor that assigns properties) otherwise have instance
/// fields that scan_usages resolves but search_symbols cannot find.
fn visit_ts_constructor_assigned_fields(
    file: &ProjectFile,
    source: &str,
    constructor: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    crate::primary::visit_constructor_assigned_fields(
        file,
        source,
        constructor,
        parent,
        top_level,
        parsed,
        |kind| {
            matches!(
                kind,
                "function_declaration"
                    | "function_expression"
                    | "function"
                    | "arrow_function"
                    | "method_definition"
                    | "class_declaration"
                    | "class"
            )
        },
    );
}

fn visit_ts_field(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    let Some(name) = ts_member_name(node, source) else {
        return;
    };
    let member_name = if is_static_ts_member(node) {
        format!("{name}$static")
    } else {
        name
    };
    let code_unit = crate::primary::add_field_member_unit(
        file,
        source,
        node,
        &member_name,
        parent,
        top_level,
        parsed,
    );
    parsed.add_signature(code_unit, ts_field_signature(node, source));
}

fn visit_ts_enum_member(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut JsTsParsedFile<'_>,
) {
    let name = if node.kind() == "enum_assignment" {
        node.child_by_field_name("name")
            .map(|name| trim_statement(node_text(name, source)))
            .unwrap_or_default()
    } else {
        trim_statement(node_text(node, source))
    };
    if name.is_empty() {
        return;
    }
    let fq = parent
        .fq()
        .clone()
        .with_pushed(segment_interner().intern(&name, SegmentKind::Member));
    let code_unit = CodeUnit::new_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Field,
        "",
        format!("{}.{}", parent.short_name(), name),
        fq,
    );
    parsed.add_code_unit(
        code_unit.clone(),
        node,
        source,
        Some(parent.clone()),
        Some(top_level.clone()),
    );
    let raw = trim_statement(node_text(node, source));
    let mut following = node.next_sibling();
    while let Some(sibling) = following {
        if !sibling.is_extra() {
            break;
        }
        following = sibling.next_sibling();
    }
    let suffix = if following.is_some_and(|sibling| sibling.kind() == ",") {
        ","
    } else {
        ""
    };
    parsed.add_signature(code_unit, format!("{raw}{suffix}"));
}

fn ts_class_signature(node: Node<'_>, source: &str, exported: bool) -> String {
    let head = trim_statement(declaration_header(node, source));
    format!(
        "{} {{",
        if exported && node.kind() != "export_statement" {
            format!("export {head}")
        } else {
            head
        }
    )
}

fn ts_default_export_class_signature(export: Node<'_>, source: &str) -> String {
    let head = trim_statement(declaration_header(export, source));
    format!("{head} {{")
}

fn ts_function_signature(node: Node<'_>, source: &str, exported: bool) -> String {
    let definition = if node.kind() == "export_statement" {
        node.child_by_field_name("declaration").unwrap_or(node)
    } else {
        node
    };
    let head = trim_statement(declaration_header(node, source));
    let head = if exported && node.kind() != "export_statement" {
        format!("export {head}")
    } else {
        head
    };
    if definition.kind() == "function_signature" {
        head
    } else {
        format!("{head} {{ ... }}")
    }
}

fn ts_default_export_function_signature(function: Node<'_>, source: &str) -> String {
    let async_prefix = if is_async_callable(function) {
        "async "
    } else {
        ""
    };
    let params = function
        .child_by_field_name("parameters")
        .map(|node| trim_statement(node_text(node, source)))
        .unwrap_or_else(|| "()".to_string());
    let return_type = function
        .child_by_field_name("return_type")
        .map(|node| trim_statement(node_text(node, source)))
        .unwrap_or_default();
    let return_suffix = if return_type.is_empty() {
        String::new()
    } else {
        format!(": {}", return_type.trim_start_matches(':').trim())
    };
    match function.kind() {
        "function_declaration" | "function_expression" => {
            format!("export default {async_prefix}function{params}{return_suffix} {{ ... }}")
        }
        "generator_function" => {
            format!("export default {async_prefix}function*{params}{return_suffix} {{ ... }}")
        }
        _ => format!("export default {async_prefix}{params}{return_suffix} => {{ ... }}"),
    }
}

fn ts_variable_function_signature(
    statement: Node<'_>,
    declarator: Node<'_>,
    source: &str,
    exported: bool,
) -> String {
    let kind = statement
        .child(0)
        .map(|node| node_text(node, source).trim().to_string())
        .unwrap_or_else(|| "const".to_string());
    let name = declarator
        .child_by_field_name("name")
        .map(|node| trim_statement(node_text(node, source)))
        .unwrap_or_default();
    let value = declarator
        .child_by_field_name("value")
        .unwrap_or(declarator);
    let params = value
        .child_by_field_name("parameters")
        .map(|node| trim_statement(node_text(node, source)))
        .unwrap_or_else(|| "()".to_string());
    let return_type = value
        .child_by_field_name("return_type")
        .map(|node| trim_statement(node_text(node, source)))
        .unwrap_or_default();
    let export_prefix = if exported { "export " } else { "" };
    let return_suffix = if return_type.is_empty() {
        String::new()
    } else {
        format!(": {}", return_type.trim_start_matches(':').trim())
    };
    format!("{export_prefix}{kind} {name} = {params}{return_suffix} => {{ ... }}")
}

fn ts_variable_signature(
    statement: Node<'_>,
    declarator: Node<'_>,
    source: &str,
    exported: bool,
) -> String {
    let header = variable_header(statement, declarator, source, exported);
    match declarator.child_by_field_name("value") {
        Some(value) if is_simple_js_ts_initializer(value) => {
            let value_text = trim_statement(node_text(value, source));
            format!("{header} = {value_text}")
        }
        _ => header,
    }
}

fn ts_field_signature(node: Node<'_>, source: &str) -> String {
    if matches!(node.kind(), "property_signature" | "index_signature") {
        return trim_statement(node_text(node, source));
    }

    let raw = trim_statement(node_text(node, source));
    if let Some(value) = node.child_by_field_name("value")
        && !is_simple_js_ts_initializer(value)
    {
        return trim_statement(declaration_initializer_header(node, source));
    }
    raw
}

/// Whether this class member declares `static`, read from the member's own
/// syntax nodes.
///
/// `static` is an anonymous token of `method_definition`, `method_signature`
/// and `public_field_definition` in the TypeScript grammar, and the JavaScript
/// grammar additionally aliases the `static get` compound to one token. Reading
/// the children answers the question the header text only approximates: the
/// previous rendered-header scan could see the keyword anywhere before the
/// first `{` or `;`, including inside a decorator argument or a parameter
/// default.
pub(crate) fn is_static_ts_member(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| matches!(child.kind(), "static" | "static get"))
}

/// The `(is_static, is_constructor)` pair this callable declares (#2597).
///
/// Recording it is what makes a TypeScript declaration keyable for
/// procedure-summary binding: `receiver_contract_of` refuses to answer for a
/// callable whose adapter never inspected modifiers.
///
/// Only a class-body member can bind a class receiver. A `function_declaration`,
/// `function_signature`, `arrow_function` or `function_expression` is reached
/// through its own binding, so nothing has to be bound in receiver position and
/// it is static in the sense the receiver contract asks about.
///
/// An `abstract_method_signature` is never static -- the grammar admits no
/// `static` token on it -- and is therefore an instance member, which is what
/// [`is_static_ts_member`] already answers structurally.
/// The one place TypeScript builds callable signature metadata, so no
/// declaration path can record parameter labels and forget the modifier facts
/// that make it keyable (#2597).
///
/// Visibility stays `Unknown`, matching the Rust adapter (#2589). The
/// TypeScript grammar does publish `accessibility_modifier` as its own node,
/// but nothing on the summary-binding path reads visibility, and recording it
/// would change the RQL `visibility` property for every TypeScript callable.
/// That is its own decision, not a side effect of this one.
fn ts_callable_signature_metadata(
    signature: String,
    node: Node<'_>,
    source: &str,
) -> SignatureMetadata {
    let (is_static, is_constructor) = ts_callable_modifiers(node, source);
    SignatureMetadata::with_parameter_labels(signature, ts_parameter_labels(node, source))
        .with_callable_modifiers(is_static, is_constructor, DeclaredVisibility::Unknown)
}

fn ts_callable_modifiers(node: Node<'_>, source: &str) -> (bool, bool) {
    if !matches!(
        node.kind(),
        "method_definition" | "method_signature" | "abstract_method_signature"
    ) {
        return (true, false);
    }
    let is_static = is_static_ts_member(node);
    let is_constructor = !is_static
        && node
            .child_by_field_name("name")
            .is_some_and(|name| node_text(name, source).trim_matches('"').trim() == "constructor");
    (is_static, is_constructor)
}

#[cfg(test)]
mod callable_modifier_tests {
    use super::*;
    use crate::test_support::assert_callable_metadata_flags;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    /// The TypeScript half of #2597. `abstract` members and bodiless overload
    /// signatures are included because the grammar gives them their own node
    /// kinds, and a walk that only handled `method_definition` would leave them
    /// unkeyable.
    #[test]
    #[hardwon(
        "#2597: TypeScript callable modifier metadata was absent, preventing summary binding"
    )]
    fn callable_metadata_records_typescript_static_and_constructor_structurally() {
        let source = "export function free(value: string): string { return value; }\n\nexport abstract class Widget {\n    constructor(spec: string) { this.spec = spec; }\n    static build(spec: string): Widget { return null!; }\n    render(target: string): string { return target; }\n    abstract measure(target: string): number;\n}\n\nexport const arrow = (value: string): string => value;\n";
        let temp = tempfile::tempdir().expect("tempdir");
        let file = ProjectFile::new(
            temp.path().canonicalize().expect("canonical root"),
            "widget.ts",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("TypeScript parser language");
        let tree = parser
            .parse(source, None)
            .expect("parse TypeScript fixture");
        let parsed = parse_typescript_file(&file, source, &tree);

        assert_callable_metadata_flags(&parsed, "free", true, false);
        assert_callable_metadata_flags(&parsed, "arrow", true, false);
        // A static member's identity already carries the `$static` suffix.
        assert_callable_metadata_flags(&parsed, "build$static", true, false);
        assert_callable_metadata_flags(&parsed, "render", false, false);
        assert_callable_metadata_flags(&parsed, "measure", false, false);
        assert_callable_metadata_flags(&parsed, "constructor", false, true);
    }

    #[hardwon(
        "26cea49c2589: TypeScript namespace classes lost qualified identity in retained type-flow origins"
    )]
    #[test]
    fn namespace_exported_class_is_indexed_with_qualified_identity() {
        let source = "namespace Domain { export class Declared {} }";
        let temp = tempfile::tempdir().expect("tempdir");
        let file = ProjectFile::new(
            temp.path().canonicalize().expect("canonical root"),
            "domain.ts",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("TypeScript parser language");
        let tree = parser
            .parse(source, None)
            .expect("parse TypeScript fixture");
        let parsed = parse_typescript_file(&file, source, &tree);
        let mut classes = parsed
            .ranges
            .keys()
            .filter(|unit| unit.is_class())
            .map(|unit| unit.fq_name().to_owned())
            .collect::<Vec<_>>();
        classes.sort();

        assert_eq!(classes, ["Domain", "Domain.Declared"]);
    }
}

#[cfg(test)]
mod recovered_member_name_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    /// Issue #3020: tree-sitter error recovery gives a member whose modifier
    /// is followed by definite-assignment `!` and no name (`abstract!: void;`)
    /// a zero-width (missing) `name` child. The member visitors must skip such
    /// a member instead of interning its empty text and panicking the whole
    /// workspace index in `SegmentInterner::intern`.
    fn parse(source: &str) -> brokk_bifrost_core::analyzer::parsed_file::ParsedFile {
        let temp = tempfile::tempdir().expect("tempdir");
        let file = ProjectFile::new(
            temp.path().canonicalize().expect("canonical root"),
            "fixture.ts",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("TypeScript parser language");
        let tree = parser
            .parse(source, None)
            .expect("parse TypeScript fixture");
        parse_typescript_file(&file, source, &tree)
    }

    #[test]
    fn body_counts_cover_calls_arrows_and_signatures() {
        let source = "function compact(x: number) { return g(x); }\nfunction expanded(long: number) { return g(\n long, // comment\n); }\nconst arrow = () => ({ a: 1 });\nfunction overload(x: string): string;\n";
        let parsed = parse(source);
        let count = |name: &str| {
            let unit = parsed
                .declarations()
                .iter()
                .find(|unit| unit.identifier() == name)
                .unwrap();
            parsed
                .body_normalized_token_counts
                .get(&(unit.clone(), parsed.ranges[unit][0]))
                .copied()
        };
        assert!(count("compact").is_some());
        assert_eq!(count("compact"), count("expanded"));
        assert!(count("arrow").is_some_and(|value| value > 0));
        assert_eq!(count("overload"), None);
        let hole = parse("function f() { return [a, ,]; }");
        let no_hole = parse("function f() { return [a,]; }");
        let get = |p: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile| {
            let u = p.declarations().iter().find(|u| u.identifier() == "f")?;
            p.body_normalized_token_counts
                .get(&(u.clone(), p.ranges[u][0]))
                .copied()
        };
        assert!(get(&hole).is_some());
        assert_eq!(get(&hole), get(&no_hole));
        let parse_tsx = |source: &str| {
            let temp = tempfile::tempdir().unwrap();
            let file = ProjectFile::new(temp.path().canonicalize().unwrap(), "fixture.tsx");
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            parse_typescript_file(&file, source, &tree)
        };
        let jsx = |body: &str| {
            get(&parse_tsx(&format!(
                "function f() {{ return <div>{body}</div>; }}"
            )))
            .unwrap()
        };
        assert_eq!(jsx(""), jsx("   "));
        assert_eq!(jsx(""), jsx("  \n  "));
        assert_eq!(jsx(""), jsx("\r\n  "));
        assert_eq!(jsx(""), jsx("{/*note*/}"));
        assert!(jsx("{x}") > jsx(""));
        assert!(jsx(",") > jsx(""));
        assert!(jsx("{...props}") > jsx(""));
        let tsx_stmt =
            |statement: &str| get(&parse_tsx(&format!("function f() {{ {statement} }}"))).unwrap();
        assert_eq!(tsx_stmt("type T = A"), tsx_stmt("type T = | A"));
        assert_eq!(tsx_stmt("type T = A"), tsx_stmt("type T = & A"));
        assert_eq!(
            tsx_stmt("type T = A | B"),
            tsx_stmt("type T = | /*c*/ A | B")
        );
        assert_eq!(
            tsx_stmt("type T = A & B"),
            tsx_stmt("type T = & /*c*/ A & B")
        );
        let a = parse("function f() { return /abc/.test(`short`); }");
        let b = parse("function f() { return /longer-pattern/.test(`different contents`); }");
        assert!(get(&a).is_some());
        assert_eq!(get(&a), get(&b));
        assert_eq!(get(&parse("function f() { return `a${x`; }")), None);
        assert_eq!(get(&parse("function f() { type T = `a${X`; }")), None);
        let count_expr =
            |expr: &str| get(&parse(&format!("function f() {{ return {expr}; }}"))).unwrap();
        assert_eq!(count_expr("`short`"), count_expr("`different contents`"));
        assert_eq!(count_expr("``"), count_expr("`contents`"));
        assert!(count_expr("`${compute(a + b)}`") > count_expr("`plain`"));
        assert_eq!(count_expr("`short ${x}`"), count_expr("`longer text ${y}`"));
        assert_eq!(
            count_expr("`short ${x}`"),
            count_expr("`longer text\\n ${y}`")
        );
        assert!(count_expr("`${() => compute(a + b)}`") > count_expr("`${x}`"));
        let bare = count_expr("`${x}`");
        for expression in ["`text${x}`", "`${x}text`", "`a\\nb${x}c\\nd`"] {
            assert_eq!(bare, count_expr(expression), "{expression}");
        }
        let stmt =
            |statement: &str| get(&parse(&format!("function f() {{ {statement} }}"))).unwrap();
        assert_eq!(stmt("type T = A"), stmt("type T = | A"));
        assert_eq!(stmt("type T = A"), stmt("type T = & A"));
        assert_eq!(stmt("type T = A | B"), stmt("type T = | A | B"));
        assert_eq!(stmt("type T = A & B"), stmt("type T = & A & B"));
        assert!(stmt("type T = A | B | C") > stmt("type T = A | B"));
        assert_eq!(stmt("return a | b"), stmt("return a + b"));
        assert_eq!(stmt("type T = `x${A}y`"), stmt("type T = `${A}`"));
        assert_eq!(stmt("type T = `hello`"), stmt("type T = ``"));
        let ty = stmt("type T = { a: number; b: string }");
        assert_eq!(ty, stmt("type T = { a: number, b: string }"));
        assert_eq!(ty, stmt("type T = { a: number, b: string, }"));
        let interface = stmt("interface I { a: number; b: string }");
        assert_eq!(interface, stmt("interface I { a: number, b: string }"));
        assert_eq!(interface, stmt("interface I { a: number, b: string, }"));
        assert_eq!(
            stmt("const id = <T>(x: T) => x"),
            stmt("const id = <T,>(x: T) => x")
        );
        assert_eq!(stmt("let x: Foo<A, B>"), stmt("let x: Foo<\n A,\n B,\n>"));
    }

    #[test]
    fn body_counts_cover_admitted_callable_initializers() {
        fn assert_count(source: &str, name: &str) {
            let parsed = parse(source);
            let unit = parsed
                .declarations()
                .iter()
                .find(|unit| unit.identifier() == name && unit.is_callable())
                .unwrap_or_else(|| {
                    panic!(
                        "missing callable {name} for {source}: {:?}",
                        parsed.declarations()
                    )
                });
            let range = parsed.ranges[unit][0];
            assert!(
                parsed
                    .body_normalized_token_counts
                    .get(&(unit.clone(), range))
                    .is_some_and(|count| *count > 0),
                "missing count for {name}"
            );
        }
        assert_count("const obj = { f: (x) => x + 1 };", "f");
        let parenthesized = parse("const f = ((x) => x + 1);");
        let field = parenthesized
            .declarations()
            .iter()
            .find(|unit| unit.identifier() == "f")
            .unwrap();
        assert!(field.is_field());
        assert!(
            !parenthesized
                .body_normalized_token_counts
                .contains_key(&(field.clone(), parenthesized.ranges[field][0]))
        );
        assert_count("export default function(x) { return x + 1 }", "default");
        assert_count("export default (x) => x + 1", "default");
        for (source, name) in [
            ("const obj = { f: (x) => x + 1 };", "f"),
            ("export default function(x) { return x + 1 }", "default"),
            ("export default (x) => x + 1", "default"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let file = ProjectFile::new(temp.path(), "fixture.js");
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_javascript::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let parsed = crate::javascript::parse_javascript_file(&file, source, &tree);
            let unit = parsed
                .declarations()
                .iter()
                .find(|unit| unit.identifier() == name && unit.is_callable())
                .unwrap();
            assert!(
                parsed
                    .body_normalized_token_counts
                    .get(&(unit.clone(), parsed.ranges[unit][0]))
                    .is_some_and(|count| *count > 0)
            );
        }
        let class = parse("class C { f = (x) => x + 1; }");
        for unit in class
            .declarations()
            .iter()
            .filter(|unit| unit.identifier() == "f" && unit.is_callable())
        {
            assert!(
                class
                    .body_normalized_token_counts
                    .contains_key(&(unit.clone(), class.ranges[unit][0]))
            );
        }
    }

    /// `(identifier, is_field)` for every unit the parse minted, sorted so the
    /// assertions compare sets exactly.
    fn minted(
        parsed: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    ) -> Vec<(String, bool)> {
        let mut units: Vec<(String, bool)> = parsed
            .ranges
            .keys()
            .map(|unit| (unit.identifier().to_owned(), unit.is_field()))
            .collect();
        units.sort();
        units
    }

    #[test]
    #[hardwon("#3020: a recovered abstract field with a missing name panicked indexing")]
    fn accessor_definite_assignment_without_a_name_mints_only_the_class() {
        let parsed = parse("class C {\n    accessor!: void;\n}\n");
        assert_eq!(
            minted(&parsed),
            vec![("C".to_string(), false)],
            "a nameless recovered field is unaddressable and is skipped: {parsed:?}"
        );
    }

    #[test]
    #[hardwon("#3020: recovered nameless interface and method members panicked indexing")]
    fn nameless_recovered_members_in_interfaces_and_method_shapes_are_skipped() {
        let parsed = parse("interface I {\n    : void;\n}\nclass C {\n    (): void;\n}\n");
        assert_eq!(
            minted(&parsed),
            vec![("C".to_string(), false), ("I".to_string(), false)],
            "neither the recovered property_signature nor the method_signature has a name: {parsed:?}"
        );
    }

    #[test]
    #[hardwon("#3020: modifier words were mistaken for recovered member names")]
    fn modifier_named_members_keep_their_names() {
        let parsed = parse(
            "class C {\n    readonly!: void;\n    abstract foo!: void;\n    public(): void;\n}\n",
        );
        assert_eq!(
            minted(&parsed),
            vec![
                ("C".to_string(), false),
                ("foo".to_string(), true),
                ("public".to_string(), false),
                ("readonly".to_string(), true),
            ],
            "`readonly` is this field's name and `public` this method's, not modifiers: {parsed:?}"
        );
    }

    /// The babel-parser `members-with-modifier-names` fixture shape from
    /// #3020: keyword-named members beside one genuinely nameless recovered
    /// field. The whole class must index, and the nameless member must leave
    /// no empty segment behind.
    #[test]
    #[hardwon("#3020: a recovered nameless modifier field panicked indexing the class")]
    fn members_with_modifier_names_fixture_indexes_without_a_nameless_member() {
        let parsed = parse(
            "class C {\n    public(): void;\n    public static(): void;\n    readonly = 0;\n    async<T>(): void;\n    abstract!:void;\n}\n",
        );
        assert_eq!(
            minted(&parsed),
            vec![
                ("C".to_string(), false),
                ("async".to_string(), false),
                ("public".to_string(), false),
                ("readonly".to_string(), true),
                ("static".to_string(), false),
            ],
            "`abstract!:void` recovers without a name and is skipped: {parsed:?}"
        );
    }

    #[hardwon("#3020: zero-width recovered TypeScript field names panicked workspace indexing")]
    #[test]
    fn abstract_definite_assignment_without_a_name_mints_only_the_class() {
        let parsed = parse("class C {\n    abstract!: void;\n}\n");
        assert_eq!(
            minted(&parsed),
            vec![("C".to_string(), false)],
            "a nameless recovered field is unaddressable and is skipped: {parsed:?}"
        );
    }
}

#[cfg(test)]
mod typescript_declaration_surface_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: brace and equals scans truncate TypeScript declaration signatures"
    )]
    fn typescript_signature_syntax_boundaries() {
        let mut failures = Vec::new();
        for (source, expected) in [
            (
                "export/*comment*/interface Box {}",
                "export/*comment*/interface Box {",
            ),
            (
                "export/*comment*/function f() {}",
                "export/*comment*/function f() { ... }",
            ),
            (
                "class Box { method({x}: {x:number}): {x:number} {return {x};} }",
                "method({x}: {x:number}): {x:number} { ... }",
            ),
            (
                "interface Box { method(): {x:number}; }",
                "method(): {x:number}",
            ),
            ("enum Box { A /*comment*/, B }", "A,"),
            (
                "export interface Box<T = {x:number}> {}",
                "export interface Box<T = {x:number}> {",
            ),
            (
                "export function f({x}: {x:number}) {}",
                "export function f({x}: {x:number}) { ... }",
            ),
            (
                "export default class<T extends {x:number}> {run(){return 1;}}",
                "export default class<T extends {x:number}> {",
            ),
            (
                "class Box { handler: (x:number)=>number = external(); }",
                "handler: (x:number)=>number",
            ),
        ] {
            let tree = crate::test_support::parse_typescript(source);
            assert!(!tree.root_node().has_error(), "{source}");
            let dir = tempfile::tempdir().unwrap();
            let file = ProjectFile::new(dir.path().canonicalize().unwrap(), "signature.ts");
            let parsed = parse_typescript_file(&file, source, &tree);
            let signatures: Vec<_> = parsed
                .signatures
                .values()
                .flatten()
                .map(String::as_str)
                .collect();
            if !signatures.contains(&expected) {
                failures.push(format!(
                    "{source}: expected {expected:?}, got {signatures:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn ts_export_forms() {
        crate::javascript::declaration_surface_tests::assert_surface_golden(
            "ts_export_forms",
            &[
                "declare global { type Token = string; }",
                "export type Token = string; namespace N {export type Config={}; export const Config=1;}",
                "export default { run() {}, key: 1 };",
                "export default class extends Base {run(){return 1;}}",
                "export default (value: string)=>value;",
            ],
            typescript_declaration_snapshot,
        );
    }

    #[test]
    fn ts_factory_scopes() {
        crate::javascript::declaration_surface_tests::assert_surface_golden(
            "ts_factory_scopes",
            &[
                "function outer(){function inner(){return {ghost:1};}return {};}",
                "function build(x){const helper={m(){return x;}}; return 0;} export const value=build({ghost:1});",
                "class C { constructor(){const helper={m(){this.ghost=1;}};this.own=1;} }",
                "function wrap(config: Object){return config;} export const api=wrap({run(){}});",
            ],
            typescript_declaration_snapshot,
        );
    }
    #[test]
    fn object_key_grammar_boundary() {
        let source = "const value: I = { pair: 1, shorthand, run() {} };";
        let tree = crate::test_support::parse_typescript(source);
        assert!(!tree.root_node().has_error());
        let object = tree
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("value")
            .unwrap();
        for index in 0..object.named_child_count() {
            let property = object.named_child(index).unwrap();
            let key = crate::syntax::object_literal_property_key_node(property).unwrap();
            for node in [property, key] {
                let (selected, owner, name) =
                    ts_object_literal_property_at_key(node, source).unwrap();
                assert_eq!(selected, property);
                assert_eq!(owner, object);
                assert_eq!(name, crate::syntax::slice(key, source));
            }
        }
    }
    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: variable headers truncate function types"
    )]
    fn variable_function_type_header_keeps_arrow() {
        let source = "export const handler: (x:number)=>number = external;";
        let snapshot = typescript_declaration_snapshot(source);
        assert!(
            snapshot.contains("export const handler: (x:number)=>number = external"),
            "{snapshot}"
        );
    }
    fn typescript_declaration_snapshot(source: &str) -> String {
        let tree = crate::test_support::parse_typescript(source);
        assert!(
            !tree.root_node().has_error(),
            "{source}: {}",
            tree.root_node().to_sexp()
        );
        let dir = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(dir.path().canonicalize().unwrap(), "surface.ts");
        crate::javascript::declaration_surface_tests::parsed_snapshot(parse_typescript_file(
            &file, source, &tree,
        ))
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: an outer factory supplied a shadowed inner call's return shape"
    )]
    fn shadowed_factory_shape() {
        let source = "function identity(x){return x;} function scope(){function identity(x){return 0;} const v=identity({ghost:1});}";
        let tree = crate::test_support::parse_typescript(source);
        let call = crate::test_support::first_named_node_matching_reverse_preorder(
            tree.root_node(),
            |node| node.kind() == "call_expression",
        )
        .unwrap();
        assert_eq!(
            TS_SHAPE_DIALECT.call_shape(call, call, source, 0),
            ShapePreservation::DoesNotPreserve
        );
    }
}
