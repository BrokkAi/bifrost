pub use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::analyzer::fq_name::{
    FqName, SegmentKind, joined_segments, segment_interner,
};
use brokk_bifrost_core::analyzer::model::ParseCompleteness;
use brokk_bifrost_core::analyzer::model::{
    CallableArity, CallableOverrideModifier, DispatchExtensibility, JavaTypeConstructorShape,
    SignatureMetadata, StructuredTypeIdentity, StructuredTypeIdentityBuilder, StructuredTypeName,
};
use brokk_bifrost_core::analyzer::model::{DeclarationInfo, DeclarationKind};
use brokk_bifrost_core::analyzer::parsed_file::{
    ParsedFile, ParsedSourceFacts, SourceDeclarationMetadataLink, SourceImportFact,
};
use brokk_bifrost_core::analyzer::source_facts::{
    PrimarySourceFactCollector, SourceDeclarationId, SourceDeclarationVisibilityFact,
    SourceImportId,
};
use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollector;
use brokk_bifrost_core::analyzer::structural::recovered_words::attach_recovered_words;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::structural::spec::{CompiledKinds, StructuralSpec};
use brokk_bifrost_core::analyzer::tree_walk::{OWNER_SCOPE_MARKER, first_named_child_of_kind};
use brokk_bifrost_core::analyzer::tree_walk::{
    ParentIndex, TreeWalkAction, WalkControl, walk_named_tree_preorder,
};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use tree_sitter::{Node, Parser, Tree};

use crate::java::graph_support::{java_declared_type_parameters, java_type_parameter_name};
use crate::java::imports::{
    JavaImportSyntax, JavaPackageSyntax, parse_import_syntax, parse_package_syntax,
};
use crate::java::resolution::{JavaResolutionBuilder, JavaResolutionExtraction};
use crate::java::source_types::is_java_synthetic_class_body;
use crate::java::structural::{JAVA_KIND_TABLE, JAVA_STRUCTURAL_SPEC};

/// The declaration's modifier keyword tokens, excluding annotations and
/// comments. In particular, `non-sealed` is one token, not `sealed` plus text.
pub fn java_modifier_keywords(node: Node<'_>) -> impl Iterator<Item = &'static str> + '_ {
    let modifiers = node.child_by_field_name("modifiers").or_else(|| {
        (0..node.named_child_count())
            .filter_map(|index| node.named_child(index))
            .find(|child| child.kind() == "modifiers")
    });
    modifiers.into_iter().flat_map(|modifiers| {
        (0..modifiers.child_count()).filter_map(move |index| {
            let child = modifiers.child(index).expect("modifier child exists");
            (!child.is_named()).then(|| child.kind())
        })
    })
}

/// The explicit public, protected, or private modifier on a Java source node.
/// Public wins over protected, which wins over private when syntax is malformed.
pub fn explicit_java_source_visibility(node: Node<'_>) -> Option<DeclaredVisibility> {
    let modifiers = java_modifier_keywords(node).collect::<Vec<_>>();
    if modifiers.contains(&"public") {
        Some(DeclaredVisibility::Public)
    } else if modifiers.contains(&"protected") {
        Some(DeclaredVisibility::Protected)
    } else if modifiers.contains(&"private") {
        Some(DeclaredVisibility::Private)
    } else {
        None
    }
}

/// Java's package path is stored `.`-joined in `package_name`.
const JAVA_PACKAGE_SEPARATOR: &str = ".";

/// Build the structured package-path prefix for a Java declaration.
///
/// `package_name` is the `.`-joined dotted package (`com.example.pkg`, empty
/// for the unnamed package). Each component becomes one
/// [`SegmentKind::Package`] segment - mirroring python's `python_module_fq`
/// (`Package`-`Package` renders `.` by default, which is exactly this
/// convention; unlike go's `/`-joined import path, java's package has no
/// `Path` component).
pub(crate) fn java_package_fq(package_name: &str) -> FqName {
    let mut fq = FqName::new();
    for component in joined_segments(package_name, JAVA_PACKAGE_SEPARATOR) {
        fq.push(segment_interner().intern(component, SegmentKind::Package));
    }
    fq
}

struct JavaTopLevelPackageSyntaxes<'tree, 'source> {
    syntaxes: Vec<JavaPackageSyntax<'tree, 'source>>,
    display_index: Option<usize>,
}

impl<'tree, 'source> JavaTopLevelPackageSyntaxes<'tree, 'source> {
    fn display(&self) -> Option<&JavaPackageSyntax<'tree, 'source>> {
        self.display_index.map(|index| &self.syntaxes[index])
    }
}

/// Interpret every top-level package node once for the primary walk. The
/// display candidate deliberately keeps the historical first-package-before-
/// class boundary, while the full record list lets native lowering reuse the
/// same syntax for late package nodes and retain its independent admission
/// gaps.
fn collect_top_level_package_syntaxes<'tree, 'source>(
    root: Node<'tree>,
    source: &'source str,
) -> JavaTopLevelPackageSyntaxes<'tree, 'source> {
    let mut syntaxes = Vec::new();
    let mut display_index = None;
    let mut display_prefix = true;
    for index in 0..root.named_child_count() {
        let Some(child) = root.named_child(index) else {
            continue;
        };
        if child.kind() == "package_declaration" {
            let syntax = parse_package_syntax(child, source);
            if display_prefix && display_index.is_none() {
                display_index = Some(syntaxes.len());
            }
            syntaxes.push(syntax);
        }
        if is_class_like_declaration_kind(child.kind()) {
            display_prefix = false;
        }
    }
    JavaTopLevelPackageSyntaxes {
        syntaxes,
        display_index,
    }
}

// Both source and native projections use the same scope rule for type access.
pub(crate) fn java_type_visibility(
    node: Node<'_>,
    local: bool,
    ordinary: DeclaredVisibility,
) -> DeclaredVisibility {
    let mut ancestor = node.parent();
    let mut recovered = false;
    while let Some(parent) = ancestor {
        if parent.is_error()
            || (parent.kind() == "block"
                && (parent
                    .child(0)
                    .is_none_or(|child| child.kind() != "{" || child.is_missing())
                    || parent
                        .child(parent.child_count().saturating_sub(1))
                        .is_none_or(|child| child.is_missing())))
        {
            recovered = true;
            break;
        }
        ancestor = parent.parent();
    }
    if local || recovered {
        DeclaredVisibility::Unknown
    } else {
        ordinary
    }
}

fn package_name_from_syntax(syntax: Option<&JavaPackageSyntax<'_, '_>>) -> String {
    if crate::java::imports::classify_package_header(syntax)
        != crate::java::imports::JavaPackageHeader::Valid
    {
        return String::new();
    }
    let segments = syntax
        .expect("valid package")
        .segments
        .as_ref()
        .expect("valid path");
    segments
        .iter()
        .map(|(_, spelling)| *spelling)
        .collect::<Vec<_>>()
        .join(JAVA_PACKAGE_SEPARATOR)
}

pub fn determine_package_name(root: Node<'_>, source: &str) -> String {
    let packages = collect_top_level_package_syntaxes(root, source);
    package_name_from_syntax(packages.display())
}

fn strip_generic_type_arguments(input: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::with_capacity(input.len());

    for ch in input.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }

    out
}

pub fn normalize_java_full_name(fq_name: &str) -> String {
    let mut normalized = strip_generic_type_arguments(fq_name);

    if ["$anon$", "$lambda$", "$enum$", "$owner$", "$local$"]
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        let mut out = String::with_capacity(normalized.len());
        let mut chars = normalized.char_indices();

        while let Some((index, ch)) = chars.next() {
            if let Some(marker) = ["$anon$", "$lambda$", "$enum$", "$owner$", "$local$"]
                .into_iter()
                .find(|marker| normalized[index..].starts_with(marker))
            {
                out.push_str(marker);
                for _ in 0..marker.len() - 1 {
                    chars.next();
                }
                continue;
            }

            out.push(if ch == '$' { '.' } else { ch });
        }

        return out;
    }

    normalized = strip_trailing_numeric_suffix(&normalized);
    normalized = strip_location_suffix(&normalized);
    normalized.replace('$', ".")
}

/// Canonicalize an extracted Java identity one semantic segment at a time.
/// Nested-owner joins are represented by `SegmentKind`, so the canonical form
/// changes the join kind instead of replacing `$` in a rendered full name.
/// Bytecode-only suffixes can still occur inside one segment; the existing
/// segment-text normalizer handles exactly that local vocabulary.
pub fn normalize_java_fq_name(fq_name: &FqName) -> FqName {
    let interner = segment_interner();
    let mut normalized = FqName::new();
    for &segment_id in fq_name.segments() {
        let (text, kind) = interner.resolve(segment_id);
        let text = if ["anon$", "lambda$", "enum$", "owner$", "local$"]
            .iter()
            .any(|prefix| text.starts_with(prefix))
        {
            text.to_string()
        } else {
            normalize_java_full_name(text)
        };
        if text.is_empty() {
            continue;
        }
        let kind = match kind {
            SegmentKind::Nested | SegmentKind::Companion => SegmentKind::Type,
            other => other,
        };
        normalized.push(interner.intern(&text, kind));
    }
    if normalized.is_empty() {
        fq_name.clone()
    } else {
        normalized
    }
}

fn strip_trailing_numeric_suffix(input: &str) -> String {
    let colon_split = input.rsplit_once(':');
    let candidate = colon_split.map(|(head, _)| head).unwrap_or(input);
    // fqname-M4: parses a JVM bytecode-derived synthetic name (anonymous `$<digits>` suffix),
    // not a CodeUnit's structured short_name — the `$anon`/binary-name subsystem, not fq inference.
    let Some((prefix, suffix)) = candidate.rsplit_once('$') else {
        return input.to_string();
    };

    if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return input.to_string();
    }

    if let Some((_, location)) = colon_split {
        format!("{prefix}:{location}")
    } else {
        prefix.to_string()
    }
}

fn strip_location_suffix(input: &str) -> String {
    let Some((head, tail)) = input.rsplit_once(':') else {
        return input.to_string();
    };
    if !tail.bytes().all(|byte| byte.is_ascii_digit()) {
        return input.to_string();
    }

    if let Some((grand_head, middle)) = head.rsplit_once(':')
        && middle.bytes().all(|byte| byte.is_ascii_digit())
    {
        return grand_head.to_string();
    }

    head.to_string()
}

pub(super) fn looks_like_pascal_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    first.is_ascii_uppercase() && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub fn is_java_anonymous_structure(fq_name: &str) -> bool {
    ["$anon$", "$lambda$", "$enum$"]
        .iter()
        .any(|marker| fq_name.contains(marker))
        || fq_name
            // fqname-M4: classifies a JVM bytecode-derived anonymous-structure name, not a CodeUnit fq
            .rsplit_once('$')
            .map(|(_, suffix)| suffix.chars().all(|ch| ch.is_ascii_digit()))
            .unwrap_or(false)
}

pub fn collect_type_identifiers(node: Node<'_>, source: &str, identifiers: &mut HashSet<String>) {
    walk_named_tree_preorder(node, true, |node| {
        match node.kind() {
            "type_identifier" | "scoped_type_identifier" => {
                let text = node_text(node, source).trim();
                if !text.is_empty() {
                    identifiers.insert(text.to_string());
                }
            }
            _ => {}
        }
        WalkControl::Continue
    });
}

/// Whether `node` is the `name` field of the declaration that encloses it.
pub(super) fn is_declared_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        brokk_bifrost_core::analyzer::structural::adapter_helpers::is_field_of(parent, node, "name")
    })
}

/// Facts needed to publish one class-like scope, whichever form introduced it.
#[derive(Debug, Clone, Copy)]
pub(super) struct JavaTypeShape {
    pub(super) is_static: bool,
    pub(super) constructor_shape: Option<JavaTypeConstructorShape>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct JavaFieldShape {
    pub(super) is_static: bool,
    pub(super) is_final: bool,
}

#[derive(Debug, Clone)]
pub(super) struct JavaCallableShape {
    properties: JavaCallableProperties,
    parameter_repetition: HashMap<usize, bool>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct JavaCallableProperties {
    pub(super) is_static: bool,
    pub(super) is_constructor: bool,
    pub(super) arity: CallableArity,
}

impl JavaCallableShape {
    pub(super) fn properties(&self) -> JavaCallableProperties {
        self.properties
    }

    pub(super) fn repeated_for(&self, node_id: usize) -> Option<bool> {
        self.parameter_repetition.get(&node_id).copied()
    }
}

struct JavaClassScopeFacts<'tree> {
    unit: CodeUnit,
    /// The node whose range anchors the declaration. The loop also reads its
    /// kind: only a `record_declaration` has components and a compact
    /// constructor.
    anchor: Node<'tree>,
    raw_supertypes: Vec<String>,
    signature: String,
    is_interface: bool,
    is_static: bool,
    constructor_shape: Option<JavaTypeConstructorShape>,
}

/// Build the stable identity for a written class-like declaration without
/// walking its members. The dependency-only parser uses this to retain the
/// type names needed by Java import resolution.
pub fn class_like_code_unit(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    package_name: &str,
    parent: Option<&CodeUnit>,
) -> Option<CodeUnit> {
    let name_node = node.child_by_field_name("name")?;
    let simple_name = node_text(name_node, source).trim();
    if simple_name.is_empty() {
        return None;
    }
    let local_name = parent.filter(|parent| parent.is_function()).map(|parent| {
        format!(
            "{OWNER_SCOPE_MARKER}${}{}",
            parent.declaration_id(),
            java_synthetic_name(node)
        )
    });
    let short_name = parent
        .map(|parent| match &local_name {
            Some(name) => format!("{}${name}.{simple_name}", parent.short_name()),
            None => format!("{}.{}", parent.short_name(), simple_name),
        })
        .unwrap_or_else(|| simple_name.to_string());
    let fq = match parent {
        Some(parent) => {
            let mut fq = parent.fq().clone();
            if let Some(name) = &local_name {
                fq.push(segment_interner().intern(name, SegmentKind::Nested));
            }
            fq.with_pushed(segment_interner().intern(simple_name, SegmentKind::Type))
        }
        None => java_package_fq(package_name)
            .with_pushed(segment_interner().intern(simple_name, SegmentKind::Type)),
    };
    Some(CodeUnit::new_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
        package_name.to_string(),
        short_name,
        fq,
    ))
}

/// The scope a written `class`/`interface`/`enum`/`record`/`@interface`
/// declaration introduces, wherever it is written: a top-level type, a nested
/// member type, or a class local to one method body.
fn declared_class_scope<'tree>(
    file: &ProjectFile,
    source: &str,
    node: Node<'tree>,
    package_name: &str,
    parent: Option<&CodeUnit>,
    type_shape: JavaTypeShape,
) -> Option<JavaClassScopeFacts<'tree>> {
    let unit = class_like_code_unit(file, source, node, package_name, parent)?;

    Some(JavaClassScopeFacts {
        unit,
        anchor: node,
        raw_supertypes: extract_raw_supertypes(node, source),
        signature: class_signature(node, source),
        is_interface: matches!(
            node.kind(),
            "interface_declaration" | "annotation_type_declaration"
        ),
        is_static: type_shape.is_static,
        constructor_shape: type_shape.constructor_shape,
    })
}

/// The scope an anonymous `new Base(...) { ... }` body introduces.
///
/// The unit takes a ranked anonymous-kind marker, so no source spelling can
/// name it and it stays synthetic. The written `Base`
/// becomes its one raw supertype, which is what lets a member the body
/// inherits resolve exactly as a named subclass's would. The range anchors on
/// the body, not on the whole expression: the constructor arguments are
/// written in the enclosing scope and must keep resolving there.
fn anonymous_class_scope<'tree>(
    file: &ProjectFile,
    source: &str,
    creation: Node<'tree>,
    body: Node<'tree>,
    package_name: &str,
    parent: &CodeUnit,
) -> JavaClassScopeFacts<'tree> {
    let (short_name, fq) = java_anonymous_scope_identity(parent, creation);
    let mut raw_supertypes = Vec::new();
    if let Some(supertype) = creation.child_by_field_name("type") {
        collect_supertype_nodes(supertype, source, &mut raw_supertypes);
    }
    let header = source
        .get(creation.start_byte()..body.start_byte())
        .unwrap_or("")
        .trim_end();

    JavaClassScopeFacts {
        unit: CodeUnit::with_signature_and_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
            package_name.to_string(),
            short_name,
            None,
            true,
            fq,
        ),
        anchor: body,
        raw_supertypes,
        signature: format!("{} {{", normalize_whitespace(header)),
        is_interface: false,
        is_static: false,
        constructor_shape: None,
    }
}

/// The class scope introduced by an enum constant with its own body.
///
/// JLS 8.9.1 makes this an anonymous direct subclass of the declaring enum.
/// It is distinct for every constant, inherits the enum's methods and
/// interfaces, and owns any methods or nested anonymous classes written in the
/// body (#2272, #2273).
fn enum_constant_class_scope<'tree>(
    file: &ProjectFile,
    source: &str,
    constant: Node<'tree>,
    body: Node<'tree>,
    package_name: &str,
    declaring_enum: &CodeUnit,
) -> JavaClassScopeFacts<'tree> {
    let name = java_synthetic_name(constant);
    let anon = segment_interner().intern(&name[1..], SegmentKind::Nested);
    let short_name = format!("{}{name}", declaring_enum.short_name());
    let fq = declaring_enum.fq().clone().with_pushed(anon);
    let header = source
        .get(constant.start_byte()..body.start_byte())
        .unwrap_or("")
        .trim_end();

    JavaClassScopeFacts {
        unit: CodeUnit::with_signature_and_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
            package_name.to_string(),
            short_name,
            None,
            true,
            fq,
        ),
        anchor: body,
        raw_supertypes: vec![declaring_enum.identifier().to_string()],
        signature: format!("{} {{", normalize_whitespace(header)),
        is_interface: false,
        is_static: false,
        constructor_shape: None,
    }
}

fn record_source_declaration(
    collector: &mut PrimarySourceFactCollector<'_>,
    links: &mut Vec<(SourceDeclarationId, CodeUnit)>,
    node: Node<'_>,
    unit: &CodeUnit,
) -> SourceDeclarationId {
    let declaration = collector.declare_node(node, node.child_by_field_name("name"));
    links.push((declaration, unit.clone()));
    declaration
}

fn add_source_metadata(
    parsed: &mut ParsedFile,
    links: &mut Vec<SourceDeclarationMetadataLink>,
    declaration: SourceDeclarationId,
    unit: &CodeUnit,
    metadata: SignatureMetadata,
    visibility: DeclaredVisibility,
) {
    let metadata_ordinal = parsed.add_signature_with_metadata(
        unit.clone(),
        metadata.with_source_declared_visibility(visibility),
    );
    links.push(SourceDeclarationMetadataLink {
        declaration,
        unit: unit.clone(),
        metadata_ordinal,
    });
}

#[allow(clippy::too_many_arguments)]
fn visit_callable<'tree>(
    file: &ProjectFile,
    source: &str,
    node: Node<'tree>,
    package_name: &str,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    collector: &mut PrimarySourceFactCollector<'_>,
    links: &mut Vec<(SourceDeclarationId, CodeUnit)>,
    metadata_links: &mut Vec<SourceDeclarationMetadataLink>,
    visibility: DeclaredVisibility,
    modifiers: JavaDeclarationModifiers,
    properties: JavaCallableProperties,
) -> Option<CodeUnit> {
    let name_node = node.child_by_field_name("name")?;

    let name = node_text(name_node, source).trim();
    if name.is_empty() {
        return None;
    }

    let signature = if node.kind() == "annotation_type_element_declaration" {
        Some("()".to_string())
    } else {
        node.child_by_field_name("parameters")
            .map(|parameters| canonical_parameters_signature(parameters, source))
    };
    let short_name = format!("{}.{}", parent.short_name(), name);
    let callable_sig = callable_signature(node, source);
    let parameter_labels = node
        .child_by_field_name("parameters")
        .map(|parameters| parameter_labels(parameters, source))
        .unwrap_or_default();
    let fq = parent
        .fq()
        .clone()
        .with_pushed(segment_interner().intern(name, SegmentKind::Member));
    let code_unit = CodeUnit::with_signature_and_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
        package_name.to_string(),
        short_name,
        signature.clone(),
        false,
        fq,
    );

    parsed.add_code_unit(
        code_unit.clone(),
        node,
        source,
        Some(parent.clone()),
        Some(top_level.clone()),
    );
    let declaration = record_source_declaration(collector, links, node, &code_unit);
    let implicit_abstract = !properties.is_constructor
        && !modifiers.is_static
        && modifiers.explicit_visibility != Some(DeclaredVisibility::Private)
        && node
            .parent()
            .is_some_and(|body| matches!(body.kind(), "interface_body" | "annotation_type_body"))
        && node.child_by_field_name("body").is_none();
    let override_modifier = if modifiers.is_abstract || implicit_abstract {
        CallableOverrideModifier::Abstract
    } else {
        CallableOverrideModifier::NotDeclared
    };
    add_source_metadata(
        parsed,
        metadata_links,
        declaration,
        &code_unit,
        SignatureMetadata::with_parameter_labels(callable_sig, parameter_labels)
            .with_callable_arity(properties.arity)
            .with_callable_modifiers(properties.is_static, properties.is_constructor, visibility)
            .with_overload_discriminator(Some(java_overload_discriminator(
                node.child_by_field_name("parameters"),
                source,
            )))
            .with_callable_parameter_types(
                node.child_by_field_name("parameters")
                    .map(|parameters| canonical_parameter_type_texts(parameters, source))
                    .unwrap_or_default(),
            )
            .with_callable_native(modifiers.is_native)
            .with_declaration_only(node.child_by_field_name("body").is_none())
            .with_callable_override_modifier(override_modifier)
            .with_dispatch_extensibility(java_callable_dispatch_extensibility(
                node, modifiers, properties,
            )),
        visibility,
    );

    Some(code_unit)
}

#[allow(clippy::too_many_arguments)]
fn visit_compact_constructor<'tree>(
    file: &ProjectFile,
    source: &str,
    node: Node<'tree>,
    record: Node<'tree>,
    package_name: &str,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    collector: &mut PrimarySourceFactCollector<'_>,
    links: &mut Vec<(SourceDeclarationId, CodeUnit)>,
    metadata_links: &mut Vec<SourceDeclarationMetadataLink>,
    visibility: DeclaredVisibility,
    properties: JavaCallableProperties,
) -> Option<CodeUnit> {
    let name_node = node.child_by_field_name("name")?;
    let parameters = record.child_by_field_name("parameters")?;
    let name = node_text(name_node, source).trim();
    if name.is_empty() {
        return None;
    }

    let signature = canonical_parameters_signature(parameters, source);
    let short_name = format!("{}.{}", parent.short_name(), name);
    let declaration_header = callable_signature(node, source);
    let callable_sig = format!("{declaration_header}{signature}");
    let fq = parent
        .fq()
        .clone()
        .with_pushed(segment_interner().intern(name, SegmentKind::Member));
    let code_unit = CodeUnit::with_signature_and_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
        package_name.to_string(),
        short_name,
        Some(signature),
        false,
        fq,
    );
    parsed.add_code_unit(
        code_unit.clone(),
        node,
        source,
        Some(parent.clone()),
        Some(top_level.clone()),
    );
    let declaration = record_source_declaration(collector, links, node, &code_unit);
    add_source_metadata(
        parsed,
        metadata_links,
        declaration,
        &code_unit,
        SignatureMetadata::with_parameter_labels(
            callable_sig,
            parameter_labels(parameters, source),
        )
        .with_callable_arity(properties.arity)
        .with_callable_modifiers(properties.is_static, properties.is_constructor, visibility)
        .with_overload_discriminator(Some(java_overload_discriminator(Some(parameters), source)))
        .with_callable_parameter_types(canonical_parameter_type_texts(parameters, source))
        .with_dispatch_extensibility(DispatchExtensibility::Closed),
        visibility,
    );

    Some(code_unit)
}

fn java_callable_dispatch_extensibility(
    node: Node<'_>,
    modifiers: JavaDeclarationModifiers,
    properties: JavaCallableProperties,
) -> DispatchExtensibility {
    if properties.is_constructor
        || modifiers.is_static
        || modifiers.is_final
        || modifiers.explicit_visibility == Some(DeclaredVisibility::Private)
        || enclosing_java_type_is_final(node)
    {
        DispatchExtensibility::Closed
    } else {
        DispatchExtensibility::Open
    }
}

/// Whether the nearest declaring type is final. Outer types cannot close a
/// nested type's methods. Anonymous creation bodies are non-final; enum
/// constant bodies and records are implicitly final (JLS 8.9, 8.10, 15.9.5).
pub fn enclosing_java_type_is_final(node: Node<'_>) -> bool {
    let mut ancestor = node.parent();
    while let Some(current) = ancestor {
        match current.kind() {
            "record_declaration" => return true,
            "class_declaration" => {
                return java_modifier_keywords(current).any(|modifier| modifier == "final");
            }
            "interface_declaration" | "annotation_type_declaration" => return false,
            "enum_declaration" => {
                let Some(body) = current.child_by_field_name("body") else {
                    return false;
                };
                let mut cursor = body.walk();
                return !body.named_children(&mut cursor).any(|member| {
                    member.kind() == "enum_constant" && member.child_by_field_name("body").is_some()
                });
            }
            "class_body" if is_java_synthetic_class_body(current) => {
                return current
                    .parent()
                    .is_some_and(|parent| parent.kind() == "enum_constant");
            }
            _ => ancestor = current.parent(),
        }
    }
    false
}

// Java array dimensions may follow either the type or an individual declarator.
fn java_field_type_identity(
    ty: Node<'_>,
    declarator_dimensions: Option<Node<'_>>,
    repeated: bool,
    source: &str,
) -> Option<StructuredTypeIdentity> {
    if ty.has_error() || declarator_dimensions.is_some_and(|node| node.has_error()) {
        return None;
    }
    let name = crate::java::graph::return_type::java_type_name_from_node(ty, source)?;
    let path = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
        brokk_bifrost_core::analyzer::model::Language::Java,
        &name,
    );
    let mut builder = StructuredTypeIdentityBuilder::default();
    let mut root = builder.named(StructuredTypeName::new(path, Vec::new(), false)?)?;
    let mut dimensions = Vec::new();
    let mut current = ty;
    loop {
        if current.kind() == "array_type" {
            dimensions.push(current.child_by_field_name("dimensions")?);
            current = current.child_by_field_name("element")?;
        } else if current.kind() == "annotated_type" {
            let mut cursor = current.walk();
            current = current.named_children(&mut cursor).find(|node| {
                crate::java::graph::return_type::is_java_nominal_type_node(node.kind())
            })?;
        } else {
            break;
        }
    }
    dimensions.extend(declarator_dimensions);
    for dim in dimensions {
        let mut cursor = dim.walk();
        for child in dim.children(&mut cursor) {
            if child.kind() == "[" {
                root = builder.array(root)?;
            }
        }
    }
    if repeated {
        root = builder.array(root)?;
    }
    builder.finish(root)
}

#[allow(clippy::too_many_arguments)]
fn visit_field_declaration<'tree>(
    file: &ProjectFile,
    source: &str,
    node: Node<'tree>,
    package_name: &str,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    collector: &mut PrimarySourceFactCollector<'_>,
    links: &mut Vec<(SourceDeclarationId, CodeUnit)>,
    metadata_links: &mut Vec<SourceDeclarationMetadataLink>,
    visibility: DeclaredVisibility,
    shape: JavaFieldShape,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }

        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };

        let name = node_text(name_node, source).trim();
        if name.is_empty() {
            continue;
        }

        let fq = parent
            .fq()
            .clone()
            .with_pushed(segment_interner().intern(name, SegmentKind::Member));
        let code_unit = CodeUnit::new_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Field,
            package_name.to_string(),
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
        let declaration = record_source_declaration(collector, links, child, &code_unit);
        let signature = field_signature(node, child, source);
        let field_type = node
            .child_by_field_name("type")
            .map(|type_node| normalize_whitespace(node_text(type_node, source)));
        let has_initializer = child.child_by_field_name("value").is_some();
        add_source_metadata(
            parsed,
            metadata_links,
            declaration,
            &code_unit,
            SignatureMetadata::new(signature, Vec::new())
                .with_return_type_text(field_type)
                .with_return_type_identity(node.child_by_field_name("type").and_then(|ty| {
                    java_field_type_identity(
                        ty,
                        child.child_by_field_name("dimensions"),
                        false,
                        source,
                    )
                }))
                .with_field_modifiers(shape.is_static, shape.is_final)
                .with_field_initializer(has_initializer),
            visibility,
        );
    }
}

/// One complete component of a record header. The same grammar reader feeds
/// source metadata and native members, including the array implied by `...`.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct JavaRecordComponent<'tree> {
    pub node: Node<'tree>,
    pub name: Node<'tree>,
    pub ty: Node<'tree>,
    pub repeated: bool,
}

#[doc(hidden)]
pub fn java_record_components(
    parameters: Node<'_>,
) -> Result<Vec<JavaRecordComponent<'_>>, Vec<Node<'_>>> {
    use brokk_bifrost_core::analyzer::tree_walk::{named_children, walk_tree_preorder};
    let mut malformed = Vec::new();
    // Include unnamed tokens: a missing ')' is as incomplete as a missing
    // component name. Attribute recovery nodes to their header component.
    walk_tree_preorder(parameters, true, |node| {
        if node.is_error() || node.is_missing() {
            let mut component = node;
            while let Some(parent) = component.parent() {
                if parent == parameters || component == parameters {
                    break;
                }
                component = parent;
            }
            if !component.is_named()
                && let Some(preceding) = named_children(parameters)
                    .into_iter()
                    .filter(|child| !child.is_extra())
                    .take_while(|child| child.end_byte() <= node.start_byte())
                    .last()
            {
                // A missing separator or closing token belongs to the
                // preceding component, whose name explains the header gap.
                component = preceding;
            }
            if !malformed.contains(&component) {
                malformed.push(component);
            }
        }
        WalkControl::Continue
    });
    let mut components = Vec::new();
    for node in named_children(parameters)
        .into_iter()
        .filter(|node| !node.is_extra())
    {
        let repeated = node.kind() == "spread_parameter";
        let fields = match node.kind() {
            "formal_parameter" if node.child_by_field_name("dimensions").is_none() => node
                .child_by_field_name("name")
                .zip(node.child_by_field_name("type")),
            "spread_parameter" => spread_parameter_name(node).zip(spread_parameter_type_node(node)),
            _ => None,
        };
        if let Some((name, ty)) = fields {
            components.push(JavaRecordComponent {
                node,
                name,
                ty,
                repeated,
            });
        } else if !malformed.contains(&node) {
            malformed.push(node);
        }
    }
    if malformed.is_empty() {
        Ok(components)
    } else {
        Err(malformed)
    }
}

#[doc(hidden)]
pub fn java_record_declares_accessor(record: Node<'_>, name: &str, source: &str) -> bool {
    let Some(body) = record.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    body.named_children(&mut cursor).any(|member| {
        member.kind() == "method_declaration"
            && member
                .child_by_field_name("name")
                .is_some_and(|node| node_text(node, source) == name)
            && member
                .child_by_field_name("parameters")
                .is_some_and(|parameters| callable_arity_for_parameters(parameters).total() == 0)
    })
}

#[allow(clippy::too_many_arguments)]
fn visit_record_components(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    package_name: &str,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut ParsedFile,
    collector: &mut PrimarySourceFactCollector<'_>,
    links: &mut Vec<(SourceDeclarationId, CodeUnit)>,
    metadata_links: &mut Vec<SourceDeclarationMetadataLink>,
) {
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return;
    };
    let Ok(components) = java_record_components(parameters) else {
        return;
    };
    for component in components {
        let name = node_text(component.name, source);
        let ty = format!(
            "{}{}",
            normalize_whitespace(node_text(component.ty, source)),
            if component.repeated { "[]" } else { "" }
        );
        let fq = parent
            .fq()
            .clone()
            .with_pushed(segment_interner().intern(name, SegmentKind::Member));
        let field = CodeUnit::new_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Field,
            package_name.to_string(),
            format!("{}.{}", parent.short_name(), name),
            fq.clone(),
        );
        parsed.add_code_unit(
            field.clone(),
            component.node,
            source,
            Some(parent.clone()),
            Some(top_level.clone()),
        );
        let declaration = collector.declare_node(component.node, Some(component.name));
        links.push((declaration, field.clone()));
        add_source_metadata(
            parsed,
            metadata_links,
            declaration,
            &field,
            SignatureMetadata::new(format!("private final {ty} {name}"), Vec::new())
                .with_return_type_text(Some(ty.clone()))
                .with_return_type_identity(java_field_type_identity(
                    component.ty,
                    None,
                    component.repeated,
                    source,
                ))
                .with_field_modifiers(false, true)
                .with_field_initializer(false),
            DeclaredVisibility::Private,
        );
        if java_record_declares_accessor(node, name, source) {
            continue;
        }
        let accessor = CodeUnit::with_signature_and_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
            package_name.to_string(),
            format!("{}.{}", parent.short_name(), name),
            Some("()".to_owned()),
            false,
            fq,
        );
        parsed.add_code_unit(
            accessor.clone(),
            component.node,
            source,
            Some(parent.clone()),
            Some(top_level.clone()),
        );
        // The header supplies an implicit method; the component node supplies
        // its field. Distinct occurrence/name pairs keep their identities apart.
        let declaration = collector.declare_node(parameters, Some(component.name));
        links.push((declaration, accessor.clone()));
        add_source_metadata(
            parsed,
            metadata_links,
            declaration,
            &accessor,
            SignatureMetadata::with_parameter_labels(format!("public {ty} {name}()"), Vec::new())
                .with_return_type_text(Some(ty))
                .with_callable_arity(CallableArity::exact(0))
                .with_callable_modifiers(false, false, DeclaredVisibility::Public)
                .with_overload_discriminator(Some(java_overload_discriminator(None, source)))
                .with_callable_parameter_types(Vec::new())
                .with_dispatch_extensibility(DispatchExtensibility::Closed),
            DeclaredVisibility::Public,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn visit_enum_constant(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    package_name: &str,
    parent: &CodeUnit,
    top_level: &CodeUnit,
    parsed: &mut brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    collector: &mut PrimarySourceFactCollector<'_>,
    links: &mut Vec<(SourceDeclarationId, CodeUnit)>,
    metadata_links: &mut Vec<SourceDeclarationMetadataLink>,
    visibility: DeclaredVisibility,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };

    let name = node_text(name_node, source).trim();
    if name.is_empty() {
        return;
    }

    let fq = parent
        .fq()
        .clone()
        .with_pushed(segment_interner().intern(name, SegmentKind::Member));
    let code_unit = CodeUnit::new_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Field,
        package_name.to_string(),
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
    let declaration = record_source_declaration(collector, links, node, &code_unit);
    add_source_metadata(
        parsed,
        metadata_links,
        declaration,
        &code_unit,
        SignatureMetadata::new(enum_constant_signature(node, source), Vec::new())
            .with_field_modifiers(true, true),
        visibility,
    );
}

fn lambda_code_unit(
    file: &ProjectFile,
    package_name: &str,
    parent: &CodeUnit,
    node: Node<'_>,
) -> CodeUnit {
    let (short_name, fq) = java_anonymous_scope_identity(parent, node);
    CodeUnit::with_signature_and_fq(
        file.clone(),
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
        package_name.to_string(),
        short_name,
        None,
        true,
        fq,
    )
}

/// Attach a ranked synthetic kind to the existing stable owner identity.
fn java_anonymous_scope_identity(parent: &CodeUnit, node: Node<'_>) -> (String, FqName) {
    let name = java_synthetic_name(node);
    let name = if parent.is_function() {
        format!("${OWNER_SCOPE_MARKER}${}{name}", parent.declaration_id())
    } else {
        name
    };
    let anon = segment_interner().intern(&name[1..], SegmentKind::Nested);

    if parent.is_function() || parent.is_synthetic() {
        let short_name = format!("{}{name}", parent.short_name());
        return (short_name, parent.fq().clone().with_pushed(anon));
    }

    let short_name = format!("{}.{}{name}", parent.short_name(), parent.identifier());
    let mut fq = parent.fq().clone();
    fq.push(
        parent
            .fq()
            .last()
            .expect("a CodeUnit qualified name always has a terminal segment"),
    );
    (short_name, fq.with_pushed(anon))
}

pub fn normalize_whitespace(text: &str) -> String {
    brokk_bifrost_core::analyzer::common::collapse_whitespace(text)
}

pub fn parse_tree(source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("failed to load java parser");
    parser.parse(source, None)
}

pub fn is_comment_node(node: Node<'_>) -> bool {
    brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(node.kind())
}

/// Whether `node` is the object expression of a Java field or method access.
pub fn java_field_access_is_selector_object(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        matches!(parent.kind(), "field_access" | "method_invocation")
            && parent.child_by_field_name("object") == Some(node)
    })
}

/// A declaration that introduces a name in one of Java's callable scopes.
#[derive(Clone, Copy)]
pub enum JavaScopeDeclaration<'tree> {
    /// A direct child of a method, constructor, or compact-constructor parameter list.
    MethodParameter(Node<'tree>),
    /// The parameter a catch clause declares, reported for the clause's body
    /// block.
    CatchParameter(Node<'tree>),
    /// The binding name declared by an enhanced-for statement.
    EnhancedForName(Node<'tree>),
}

/// The written type of a typed binding declaration: its `type` field, or the
/// one alternative of a catch parameter's `catch_type`, since the grammar
/// gives `catch_formal_parameter` no `type` field. A multi-catch name still
/// shadows outer names, but no one alternative is its type, so it stays
/// unknown until the union's join is modeled.
pub fn java_declared_binding_type(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "catch_formal_parameter" {
        return node.child_by_field_name("type");
    }
    let types = first_named_child_of_kind(node, "catch_type")?;
    let mut cursor = types.walk();
    let mut alternatives = types
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let ty = alternatives.next()?;
    (alternatives.next().is_none() && !node.has_error()).then_some(ty)
}

/// The method, catch, or enhanced-for bindings introduced by `node`.
pub fn java_scope_declarations<'tree>(node: Node<'tree>) -> Vec<JavaScopeDeclaration<'tree>> {
    match node.kind() {
        "method_declaration" | "constructor_declaration" | "compact_constructor_declaration" => {
            let Some(parameters) = node.child_by_field_name("parameters") else {
                return Vec::new();
            };
            let mut cursor = parameters.walk();
            parameters
                .named_children(&mut cursor)
                .map(JavaScopeDeclaration::MethodParameter)
                .collect()
        }
        // A catch parameter is in scope in the catch body only (JLS 6.3), not
        // in its own annotations, so the body block declares it.
        "block" => node
            .parent()
            .filter(|clause| {
                clause.kind() == "catch_clause" && clause.child_by_field_name("body") == Some(node)
            })
            .and_then(|clause| first_named_child_of_kind(clause, "catch_formal_parameter"))
            .map(JavaScopeDeclaration::CatchParameter)
            .into_iter()
            .collect(),
        "enhanced_for_statement" => node
            .child_by_field_name("name")
            .map(JavaScopeDeclaration::EnhancedForName)
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether a node is the body of a Java type declaration, and so the scope its
/// members are declared in.
///
/// tree-sitter-java gives each declaration form its own body node. Treating
/// only `class_body` as a member scope left an enum's, an interface's and an
/// annotation's fields declared in whatever scope happened to be open around
/// them, which is what hid a bare implicit-this read of an enum-body field:
/// the field's own declaration counted as a shadowing local (#2156).
pub fn is_java_type_body(kind: &str) -> bool {
    matches!(
        kind,
        "class_body" | "enum_body" | "interface_body" | "annotation_type_body"
    )
}

/// Whether a node opens a scope for the variable bindings the Java usage-graph
/// walkers seed: a type body, a callable, a block, or a statement that declares
/// a name for part of itself.
///
/// `switch_block` is listed because a local variable declared in a switch block
/// statement group is in scope for the rest of the switch block, later groups
/// included, and not after it (JLS 6.3). A local class is scoped to its group
/// instead; these walkers seed no local types.
pub fn is_java_variable_scope_node(kind: &str) -> bool {
    is_java_type_body(kind)
        || matches!(
            kind,
            "method_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration"
                | "block"
                | "lambda_expression"
                | "catch_clause"
                | "enhanced_for_statement"
                | "for_statement"
                | "switch_block"
        )
}

/// The header `formal_parameter` components of the record whose body `node` is.
///
/// A record component is a field of the record and a parameter of its
/// canonical constructor, so its name is in scope in the record body only
/// (JLS 8.10.1, 6.3). The header's `formal_parameter` nodes sit outside that
/// body, which is why walkers seed them here and skip them inline
/// ([`is_java_record_component`]).
pub fn java_record_body_parameters<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    if node.kind() != "class_body" {
        return Vec::new();
    }
    let Some(record) = node
        .parent()
        .filter(|parent| parent.kind() == "record_declaration")
    else {
        return Vec::new();
    };
    let Some(parameters) = record.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|parameter| parameter.kind() == "formal_parameter")
        .collect()
}

/// Whether a `formal_parameter` is a record header component.
pub fn is_java_record_component(node: Node<'_>) -> bool {
    node.kind() == "formal_parameter"
        && node
            .parent()
            .and_then(|parameters| parameters.parent())
            .is_some_and(|owner| owner.kind() == "record_declaration")
}

/// The enhanced `for` whose contained statement is `node`.
///
/// The loop variable's scope is that statement only (JLS 6.3, 14.14.2), so it
/// does not cover the iterable expression: in `for (C C : C.values())` the `C`
/// of `C.values()` still names the type. Walkers declare the variable when
/// they reach the statement.
pub fn java_enhanced_for_of_body<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    let statement = node
        .parent()
        .filter(|parent| parent.kind() == "enhanced_for_statement")?;
    (statement.child_by_field_name("body") == Some(node)).then_some(statement)
}

/// The declared type of an enhanced-for variable, when it is the type of the
/// variable's value.
///
/// `var` names no type, an array variable (`T[] x` or `T x[]`) does not have
/// `T`'s members, and a type parameter in scope is not the class it may be
/// spelled like. Each of those leaves the variable an untyped shadow.
pub fn java_enhanced_for_value_type<'tree>(
    statement: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if statement.child_by_field_name("dimensions").is_some() {
        return None;
    }
    let ty = statement.child_by_field_name("type")?;
    if ty.kind() == "array_type" {
        return None;
    }
    if ty.kind() == "type_identifier" {
        let name = ty.utf8_text(source.as_bytes()).ok()?;
        if name == "var"
            || crate::java::graph_support::java_type_parameter_in_scope(ty, source, name).is_some()
        {
            return None;
        }
    }
    Some(ty)
}

pub fn is_declaration_parent(kind: &str) -> bool {
    matches!(
        kind,
        "method_declaration"
            | "field_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "variable_declarator"
            | "formal_parameter"
            | "catch_formal_parameter"
            | "enhanced_for_statement"
            | "resource"
    )
}

pub fn is_class_like_declaration_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

/// Whether the nearest enclosing type declaration places this reference in its header.
pub fn source_reference_is_in_type_header(node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), |ancestor| ancestor.parent())
        .find(|ancestor| is_class_like_declaration_kind(ancestor.kind()))
        .is_some_and(|owner| {
            !owner.child_by_field_name("body").is_some_and(|body| {
                body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
            }) && !(owner.kind() == "record_declaration"
                && owner
                    .child_by_field_name("parameters")
                    .is_some_and(|parameters| {
                        parameters.start_byte() <= node.start_byte()
                            && node.end_byte() <= parameters.end_byte()
                    }))
        })
}

/// The member declarations one class-like body holds, reversed so a stack pops
/// them in source order.
///
/// A Java `enum_body` is not a flat member list. Its constants come first, and
/// every ordinary member -- field, method, constructor, nested type -- sits
/// under one `enum_body_declarations` wrapper introduced by the `;` that ends
/// the constant list. Splicing that wrapper's own children in place is what
/// makes an enum's members reach the same dispatch a class body's members
/// reach; without it they are silently dropped (#2045).
pub fn class_like_body_children_rev<'tree>(body: Node<'tree>) -> Vec<Node<'tree>> {
    let mut children = Vec::new();
    for index in (0..body.named_child_count()).rev() {
        let Some(child) = body.named_child(index) else {
            continue;
        };
        if child.kind() == "enum_body_declarations" {
            for inner in (0..child.named_child_count()).rev() {
                let Some(inner) = child.named_child(inner) else {
                    continue;
                };
                children.push(inner);
            }
            continue;
        }
        children.push(child);
    }
    children
}

pub fn find_nearest_declaration_from_node(
    start_node: Node<'_>,
    identifier: &str,
    source: &str,
) -> Option<DeclarationInfo> {
    let mut current = Some(start_node);

    while let Some(node) = current {
        match node.kind() {
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration" => {
                if let Some(found) = check_formal_parameters(node, identifier, source) {
                    return Some(found);
                }
            }
            "enhanced_for_statement" => {
                if let Some(found) = match_named_field(
                    node,
                    "name",
                    identifier,
                    source,
                    DeclarationKind::EnhancedForVariable,
                ) {
                    return Some(found);
                }
            }
            "catch_clause" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "catch_formal_parameter"
                        && let Some(found) = match_named_field(
                            child,
                            "name",
                            identifier,
                            source,
                            DeclarationKind::CatchParameter,
                        )
                    {
                        return Some(found);
                    }
                }
            }
            "try_with_resources_statement" => {
                if let Some(resources) = node.child_by_field_name("resources") {
                    let mut cursor = resources.walk();
                    for child in resources.named_children(&mut cursor) {
                        if child.kind() == "resource"
                            && let Some(found) = match_named_field(
                                child,
                                "name",
                                identifier,
                                source,
                                DeclarationKind::ResourceVariable,
                            )
                        {
                            return Some(found);
                        }
                    }
                }
            }
            "lambda_expression" => {
                if let Some(parameters) = node.child_by_field_name("parameters") {
                    if parameters.kind() == "identifier" {
                        if node_text(parameters, source).trim() == identifier {
                            return Some(declaration_info(
                                identifier,
                                DeclarationKind::LambdaParameter,
                                parameters,
                            ));
                        }
                    } else {
                        let mut cursor = parameters.walk();
                        for child in parameters.named_children(&mut cursor) {
                            if child.kind() == "identifier"
                                && node_text(child, source).trim() == identifier
                            {
                                return Some(declaration_info(
                                    identifier,
                                    DeclarationKind::LambdaParameter,
                                    child,
                                ));
                            }
                            if child.kind() == "formal_parameter"
                                && let Some(found) = match_named_field(
                                    child,
                                    "name",
                                    identifier,
                                    source,
                                    DeclarationKind::LambdaParameter,
                                )
                            {
                                return Some(found);
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        if let Some(found) = check_preceding_local_variables(node, identifier, source) {
            return Some(found);
        }

        current = node.parent();
    }

    None
}

fn check_formal_parameters(
    node: Node<'_>,
    identifier: &str,
    source: &str,
) -> Option<DeclarationInfo> {
    let params = node.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    for child in params.named_children(&mut cursor) {
        if child.kind() == "formal_parameter"
            && let Some(found) = match_named_field(
                child,
                "name",
                identifier,
                source,
                DeclarationKind::Parameter,
            )
        {
            return Some(found);
        }
    }
    None
}

fn check_preceding_local_variables(
    current: Node<'_>,
    identifier: &str,
    source: &str,
) -> Option<DeclarationInfo> {
    let parent = current.parent()?;
    let mut cursor = parent.walk();
    for sibling in parent.named_children(&mut cursor) {
        if sibling.end_byte() > current.start_byte() {
            break;
        }
        if sibling.kind() != "local_variable_declaration" {
            continue;
        }
        let mut local_cursor = sibling.walk();
        for child in sibling.named_children(&mut local_cursor) {
            if child.kind() == "variable_declarator"
                && let Some(found) = match_named_field(
                    child,
                    "name",
                    identifier,
                    source,
                    DeclarationKind::LocalVariable,
                )
            {
                return Some(found);
            }
        }
    }
    None
}

fn match_named_field(
    node: Node<'_>,
    field_name: &str,
    identifier: &str,
    source: &str,
    kind: DeclarationKind,
) -> Option<DeclarationInfo> {
    let name_node = node.child_by_field_name(field_name)?;
    if node_text(name_node, source).trim() == identifier {
        Some(declaration_info(identifier, kind, name_node))
    } else {
        None
    }
}

fn declaration_info(identifier: &str, kind: DeclarationKind, node: Node<'_>) -> DeclarationInfo {
    DeclarationInfo {
        identifier: identifier.to_string(),
        kind,
        range: brokk_bifrost_core::analyzer::Range {
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
        },
    }
}

fn class_signature(node: Node<'_>, source: &str) -> String {
    let body_start = node
        .child_by_field_name("body")
        .map(|body| body.start_byte())
        .unwrap_or(node.end_byte());
    format!(
        "{} {{",
        crate::source_header(source, node.start_byte(), body_start)
    )
}

fn callable_signature(node: Node<'_>, source: &str) -> String {
    let end = node
        .child_by_field_name("body")
        .map(|body| body.start_byte())
        .unwrap_or(node.end_byte());
    crate::source_header(source, node.start_byte(), end)
}

fn canonical_parameters_signature(parameters: Node<'_>, source: &str) -> String {
    format!(
        "({})",
        canonical_parameter_type_texts(parameters, source).join(", ")
    )
}

/// The declared type of each parameter, in order, read from the parameter's own
/// `type` node (plus its array dimensions or varargs marker).
///
/// This is the strongest per-parameter fact the Java declaration walk holds: a
/// source spelling, not a resolved or erased type. It is recorded so that
/// consumers can discriminate overloads structurally instead of splitting a
/// rendered signature string.
pub(super) fn canonical_parameter_type_texts(parameters: Node<'_>, source: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cursor = parameters.walk();
    for child in parameters.named_children(&mut cursor) {
        match child.kind() {
            "formal_parameter" => {
                if let Some(type_node) = child.child_by_field_name("type") {
                    let mut ty = normalize_whitespace(node_text(type_node, source));
                    if let Some(dimensions) = child.child_by_field_name("dimensions") {
                        ty.push_str(node_text(dimensions, source).trim());
                    }
                    parts.push(ty);
                }
            }
            "spread_parameter" => {
                if let Some(type_node) = spread_parameter_type_node(child) {
                    parts.push(format!(
                        "{}[]",
                        normalize_whitespace(node_text(type_node, source))
                    ));
                }
            }
            "ERROR" => {
                if let Some(type_node) = malformed_spread_parameter_type_node(child) {
                    parts.push(format!(
                        "{}[]",
                        normalize_whitespace(node_text(type_node, source))
                    ));
                }
            }
            "receiver_parameter" => {
                if let Some(type_node) = child.child_by_field_name("type") {
                    parts.push(normalize_whitespace(node_text(type_node, source)));
                }
            }
            _ => {}
        }
    }

    parts
}

/// The modifier facts one Java declaration states, read from its structured
/// `modifiers` child rather than from its rendered header text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct JavaDeclarationModifiers {
    pub(super) is_abstract: bool,
    pub(super) is_static: bool,
    pub(super) is_final: bool,
    /// The declaration is implemented outside every source the workspace can
    /// read. A consumer that must not guess past a body-less callee needs this
    /// to tell `native` from `abstract`.
    pub(super) is_native: bool,
    /// `None` means that Java's owner-aware default applies. Keeping the
    /// written modifier distinct from its effective visibility lets the
    /// resolution producer apply interface and annotation implicit-public
    /// semantics without changing ordinary class-member metadata.
    pub(super) explicit_visibility: Option<DeclaredVisibility>,
}

pub(super) fn java_declaration_modifiers(node: Node<'_>) -> JavaDeclarationModifiers {
    let mut modifiers = JavaDeclarationModifiers::default();
    for modifier in java_modifier_keywords(node) {
        match modifier {
            "abstract" => modifiers.is_abstract = true,
            "static" => modifiers.is_static = true,
            "final" => modifiers.is_final = true,
            "native" => modifiers.is_native = true,
            "public" => {
                modifiers.explicit_visibility = Some(DeclaredVisibility::Public);
            }
            "protected" => {
                modifiers.explicit_visibility = Some(DeclaredVisibility::Protected);
            }
            "private" => {
                modifiers.explicit_visibility = Some(DeclaredVisibility::Private);
            }
            _ => {}
        }
    }
    modifiers
}

fn parameter_labels(parameters: Node<'_>, source: &str) -> Vec<String> {
    let mut labels = Vec::new();
    let mut cursor = parameters.walk();
    for child in parameters.named_children(&mut cursor) {
        let name = match child.kind() {
            "formal_parameter" => child.child_by_field_name("name"),
            "spread_parameter" => spread_parameter_name(child),
            "ERROR" => malformed_spread_parameter_name(child),
            _ => None,
        };
        if let Some(name) = name {
            let label = node_text(name, source).trim();
            if !label.is_empty() {
                labels.push(label.to_string());
            }
        }
    }
    labels
}

/// Callable argument arity, excluding an explicit receiver parameter.
#[doc(hidden)]
pub fn callable_arity_for_parameters(parameters: Node<'_>) -> CallableArity {
    let mut total = 0usize;
    let mut repeated = false;
    let mut cursor = parameters.walk();
    for child in parameters.named_children(&mut cursor) {
        match child.kind() {
            "formal_parameter" => total += 1,
            "spread_parameter" => {
                total += 1;
                repeated = true;
            }
            "ERROR" if malformed_spread_parameter_name(child).is_some() => {
                total += 1;
                repeated = true;
            }
            _ => {}
        }
    }
    let required = total.saturating_sub(usize::from(repeated));
    CallableArity::new(required, total, repeated)
}

fn java_callable_shape(
    parameters: Option<Node<'_>>,
    modifiers: JavaDeclarationModifiers,
    is_constructor: bool,
) -> JavaCallableShape {
    let (arity, parameter_repetition) = parameters
        .map(|parameters| {
            let mut total = 0usize;
            let mut repeated_any = false;
            let mut parameter_repetition = HashMap::default();
            let mut cursor = parameters.walk();
            for child in parameters.named_children(&mut cursor) {
                let repeated = match child.kind() {
                    "formal_parameter" => {
                        total += 1;
                        false
                    }
                    "spread_parameter" => {
                        total += 1;
                        repeated_any = true;
                        true
                    }
                    "ERROR" if malformed_spread_parameter_name(child).is_some() => {
                        total += 1;
                        repeated_any = true;
                        true
                    }
                    _ => continue,
                };
                assert!(
                    parameter_repetition.insert(child.id(), repeated).is_none(),
                    "one Java callable parameter shape per source node"
                );
            }
            (
                CallableArity::new(
                    total.saturating_sub(usize::from(repeated_any)),
                    total,
                    repeated_any,
                ),
                parameter_repetition,
            )
        })
        .unwrap_or_else(|| (CallableArity::exact(0), HashMap::default()));
    JavaCallableShape {
        properties: JavaCallableProperties {
            is_static: modifiers.is_static,
            is_constructor,
            arity,
        },
        parameter_repetition,
    }
}

fn java_type_constructor_shape(node: Node<'_>) -> Option<JavaTypeConstructorShape> {
    match node.kind() {
        "class_declaration" => {
            let body = node.child_by_field_name("body")?;
            let has_explicit_constructor = {
                let mut cursor = body.walk();
                body.named_children(&mut cursor).any(|child| {
                    matches!(
                        child.kind(),
                        "constructor_declaration" | "compact_constructor_declaration"
                    )
                })
            };
            Some(if has_explicit_constructor {
                JavaTypeConstructorShape::NoImplicit
            } else {
                JavaTypeConstructorShape::Default
            })
        }
        "record_declaration" => Some(JavaTypeConstructorShape::RecordCanonical(
            callable_arity_for_parameters(node.child_by_field_name("parameters")?),
        )),
        "interface_declaration" | "enum_declaration" | "annotation_type_declaration" => {
            Some(JavaTypeConstructorShape::NoImplicit)
        }
        kind => panic!("unsupported Java type constructor shape node kind {kind}"),
    }
}

pub fn spread_parameter_type_node(parameter: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = parameter.walk();
    parameter.named_children(&mut cursor).find(|child| {
        !brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(child.kind())
            && !matches!(
                child.kind(),
                "variable_declarator" | "modifiers" | "annotation" | "marker_annotation"
            )
    })
}

pub(crate) fn spread_parameter_name(parameter: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = parameter.walk();
    for child in parameter.named_children(&mut cursor) {
        if child.kind() == "variable_declarator" {
            return child.child_by_field_name("name");
        }
    }
    None
}

fn malformed_spread_parameter_type_node(parameter: Node<'_>) -> Option<Node<'_>> {
    if parameter.kind() != "ERROR" {
        return None;
    }
    let mut cursor = parameter.walk();
    parameter
        .named_children(&mut cursor)
        .find(|child| is_malformed_spread_parameter_type_node(child.kind()))
}

fn malformed_spread_parameter_name(parameter: Node<'_>) -> Option<Node<'_>> {
    let type_end = malformed_spread_parameter_type_node(parameter)?.end_byte();
    let mut stack = vec![parameter];
    let mut last = None;
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier" && node.start_byte() > type_end {
            last = Some(node);
        }
        let mut cursor = node.walk();
        let mut children: Vec<_> = node.named_children(&mut cursor).collect();
        children.reverse();
        stack.extend(children);
    }
    last
}

fn is_malformed_spread_parameter_type_node(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "type_identifier"
            | "scoped_identifier"
            | "scoped_type_identifier"
            | "generic_type"
            | "annotated_type"
            | "array_type"
    )
}

fn field_signature(field_node: Node<'_>, declarator: Node<'_>, source: &str) -> String {
    let Some(type_node) = field_node.child_by_field_name("type") else {
        return normalize_whitespace(node_text(field_node, source));
    };
    let Some(name_node) = declarator.child_by_field_name("name") else {
        return normalize_whitespace(node_text(field_node, source));
    };

    let prefix = normalize_whitespace(
        source
            .get(field_node.start_byte()..type_node.start_byte())
            .unwrap_or(""),
    );
    let type_text = normalize_whitespace(node_text(type_node, source));
    let name_text = node_text(name_node, source).trim();

    let mut signature = String::new();
    for part in [prefix.as_str(), type_text.as_str(), name_text] {
        if part.is_empty() {
            continue;
        }
        if !signature.is_empty() {
            signature.push(' ');
        }
        signature.push_str(part);
    }

    let suffix = declarator
        .child_by_field_name("value")
        .and_then(|value| literal_field_initializer(value, source))
        .map(|value| format!(" = {value};"))
        .unwrap_or_else(|| ";".to_string());
    signature.push_str(&suffix);
    signature
}

fn literal_field_initializer<'a>(value: Node<'_>, source: &'a str) -> Option<&'a str> {
    let kind = value.kind();
    if crate::is_literal_initializer_kind(kind) {
        Some(node_text(value, source).trim())
    } else {
        None
    }
}

fn enum_constant_signature(node: Node<'_>, source: &str) -> String {
    let mut text = node_text(node, source).trim().to_string();
    if node.next_named_sibling().is_some() {
        text.push(',');
    }
    text
}

#[derive(Clone)]
struct JavaDeclarationContext {
    unit: CodeUnit,
    top_level: CodeUnit,
    is_record: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JavaSourceOwnerKind {
    Class,
    Interface,
    Enum,
    Record,
    Annotation,
}

#[derive(Debug, Clone, Copy)]
struct JavaSourceOwner {
    kind: JavaSourceOwnerKind,
    body_id: usize,
}

impl JavaSourceOwner {
    fn from_declaration(node: Node<'_>) -> Option<Self> {
        let kind = match node.kind() {
            "class_declaration" => JavaSourceOwnerKind::Class,
            "interface_declaration" => JavaSourceOwnerKind::Interface,
            "enum_declaration" => JavaSourceOwnerKind::Enum,
            "record_declaration" => JavaSourceOwnerKind::Record,
            "annotation_type_declaration" => JavaSourceOwnerKind::Annotation,
            _ => return None,
        };
        Some(Self {
            kind,
            body_id: node
                .child_by_field_name("body")
                .map(|body| body.id())
                .unwrap_or(node.id()),
        })
    }

    fn synthetic_class(body: Node<'_>) -> Self {
        assert_eq!(body.kind(), "class_body");
        Self {
            kind: JavaSourceOwnerKind::Class,
            body_id: body.id(),
        }
    }
}

struct JavaPrimaryParseState<'tree, 'source, 'parsed> {
    file: ProjectFile,
    source: &'source str,
    package_name: String,
    package_module: Option<CodeUnit>,
    package_syntaxes: HashMap<usize, JavaPackageSyntax<'tree, 'source>>,
    root_id: usize,
    parsed: &'parsed mut ParsedFile,
    resolution: JavaResolutionBuilder<'source>,
    structural: StructuralFactCollector<'source, 'tree>,
    structural_kinds: &'source CompiledKinds,
    call_site_context: &'source brokk_bifrost_core::analyzer::structural::callable::CallSiteContext,
    structural_parents: Vec<Option<u32>>,
    declaration_contexts: Vec<JavaDeclarationContext>,
    declaration_exits: Vec<bool>,
    source_visibility_owners: Vec<JavaSourceOwner>,
    source_visibility_exits: Vec<bool>,
    source_declaration_visibilities: Vec<SourceDeclarationVisibilityFact>,
    source_declaration_units: Vec<(SourceDeclarationId, CodeUnit)>,
    source_declaration_by_node: HashMap<usize, SourceDeclarationId>,
    source_declaration_metadata: Vec<SourceDeclarationMetadataLink>,
    source_imports: Vec<SourceImportFact>,
    generic_imports: Vec<SourceImportId>,
    body_counts: brokk_bifrost_core::analyzer::tree_walk::ActiveBodyCounts<'tree>,
}

impl<'tree, 'source, 'parsed> JavaPrimaryParseState<'tree, 'source, 'parsed> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        file: &ProjectFile,
        source: &'source str,
        package_name: String,
        package_module: Option<CodeUnit>,
        package_syntaxes: HashMap<usize, JavaPackageSyntax<'tree, 'source>>,
        parsed: &'parsed mut ParsedFile,
        root: Node<'tree>,
        structural_kinds: &'source CompiledKinds,
        call_site_context: &'source brokk_bifrost_core::analyzer::structural::callable::CallSiteContext,
    ) -> Self {
        let resolution = JavaResolutionBuilder::new(root, source);
        let structural = StructuralFactCollector::new(
            &JAVA_STRUCTURAL_SPEC,
            source,
            call_site_context,
            ParentIndex::new(root),
            usize::MAX,
            None,
        );
        Self {
            file: file.clone(),
            source,
            package_name,
            package_module,
            package_syntaxes,
            root_id: root.id(),
            parsed,
            resolution,
            structural,
            structural_kinds,
            call_site_context,
            structural_parents: vec![None],
            declaration_contexts: Vec::new(),
            declaration_exits: Vec::new(),
            source_visibility_owners: Vec::new(),
            source_visibility_exits: Vec::new(),
            source_declaration_visibilities: Vec::new(),
            source_declaration_units: Vec::new(),
            source_declaration_by_node: HashMap::default(),
            source_declaration_metadata: Vec::new(),
            source_imports: Vec::new(),
            generic_imports: Vec::new(),
            body_counts: Default::default(),
        }
    }

    fn current_owner(&self) -> Option<&CodeUnit> {
        self.declaration_contexts
            .last()
            .map(|context| &context.unit)
    }

    fn current_top_level(&self) -> Option<CodeUnit> {
        self.declaration_contexts
            .last()
            .map(|context| context.top_level.clone())
    }

    fn intern_source_declaration(&mut self, node: Node<'_>) -> SourceDeclarationId {
        let collector = self.resolution.source_collector_mut();
        collector.declare_node(node, node.child_by_field_name("name"))
    }

    fn direct_member_of_current_type(&self, node: Node<'_>) -> bool {
        let Some(owner) = self.source_visibility_owners.last() else {
            return false;
        };
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.id() == owner.body_id {
            return true;
        }
        owner.kind == JavaSourceOwnerKind::Enum
            && parent.kind() == "enum_body_declarations"
            && parent
                .parent()
                .is_some_and(|body| body.id() == owner.body_id)
    }

    fn direct_member_of_interface_or_annotation(&self, node: Node<'_>) -> bool {
        self.direct_member_of_current_type(node)
            && matches!(
                self.source_visibility_owners.last().map(|owner| owner.kind),
                Some(JavaSourceOwnerKind::Interface | JavaSourceOwnerKind::Annotation)
            )
    }

    fn source_type_shape(
        &self,
        node: Node<'_>,
        modifiers: JavaDeclarationModifiers,
    ) -> JavaTypeShape {
        let has_parent = self.current_owner().is_some();
        let implicit_static = matches!(
            node.kind(),
            "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration"
        ) || self.direct_member_of_interface_or_annotation(node);
        JavaTypeShape {
            is_static: has_parent && (modifiers.is_static || implicit_static),
            constructor_shape: java_type_constructor_shape(node),
        }
    }

    fn source_field_shape(
        &self,
        node: Node<'_>,
        modifiers: JavaDeclarationModifiers,
    ) -> JavaFieldShape {
        let implicit_static_final = self.direct_member_of_interface_or_annotation(node);
        JavaFieldShape {
            is_static: modifiers.is_static || implicit_static_final,
            is_final: modifiers.is_final || implicit_static_final,
        }
    }

    fn source_callable_parameters(node: Node<'tree>) -> Option<Node<'tree>> {
        if node.kind() == "compact_constructor_declaration" {
            node.parent()
                .and_then(|body| body.parent())
                .filter(|record| record.kind() == "record_declaration")
                .and_then(|record| record.child_by_field_name("parameters"))
        } else {
            node.child_by_field_name("parameters")
        }
    }

    fn source_visibility_for(&self, node: Node<'_>) -> DeclaredVisibility {
        let explicit = self
            .resolution
            .source_modifiers_for(node)
            .explicit_visibility;
        if is_class_like_declaration_kind(node.kind()) {
            let ordinary = explicit.unwrap_or_else(|| {
                if node
                    .parent()
                    .is_some_and(|parent| parent.id() == self.root_id)
                {
                    DeclaredVisibility::PackagePrivate
                } else if self.direct_member_of_current_type(node) {
                    match self.source_visibility_owners.last().map(|owner| owner.kind) {
                        Some(JavaSourceOwnerKind::Interface | JavaSourceOwnerKind::Annotation) => {
                            DeclaredVisibility::Public
                        }
                        _ => DeclaredVisibility::PackagePrivate,
                    }
                } else {
                    DeclaredVisibility::Unknown
                }
            });
            let local = !node
                .parent()
                .is_some_and(|parent| parent.id() == self.root_id)
                && !self.direct_member_of_current_type(node);
            return java_type_visibility(node, local, ordinary);
        }
        if let Some(explicit) = explicit {
            return explicit;
        }

        match node.kind() {
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "annotation_type_element_declaration" => {
                let constructor = matches!(
                    node.kind(),
                    "constructor_declaration" | "compact_constructor_declaration"
                );
                if constructor
                    && self.source_visibility_owners.last().map(|owner| owner.kind)
                        == Some(JavaSourceOwnerKind::Enum)
                {
                    DeclaredVisibility::Private
                } else if self.direct_member_of_current_type(node)
                    && matches!(
                        self.source_visibility_owners.last().map(|owner| owner.kind),
                        Some(JavaSourceOwnerKind::Interface | JavaSourceOwnerKind::Annotation)
                    )
                {
                    DeclaredVisibility::Public
                } else {
                    DeclaredVisibility::PackagePrivate
                }
            }
            "field_declaration" | "constant_declaration" => {
                if self.direct_member_of_current_type(node)
                    && matches!(
                        self.source_visibility_owners.last().map(|owner| owner.kind),
                        Some(JavaSourceOwnerKind::Interface | JavaSourceOwnerKind::Annotation)
                    )
                {
                    DeclaredVisibility::Public
                } else {
                    DeclaredVisibility::PackagePrivate
                }
            }
            "enum_constant" => DeclaredVisibility::Public,
            kind => panic!("unsupported Java source visibility node kind {kind}"),
        }
    }

    fn capture_source_visibility(
        &mut self,
        node: Node<'tree>,
        declaration: SourceDeclarationId,
        visibility: DeclaredVisibility,
    ) {
        self.source_declaration_visibilities
            .push(SourceDeclarationVisibilityFact {
                declaration,
                visibility,
            });
        self.resolution
            .set_source_declaration_visibility(node, declaration, visibility);
    }

    fn capture_source_properties(&mut self, node: Node<'tree>) {
        let mut pushed_owner = false;
        let is_modifier_owner = is_class_like_declaration_kind(node.kind())
            || matches!(
                node.kind(),
                "method_declaration"
                    | "constructor_declaration"
                    | "compact_constructor_declaration"
                    | "field_declaration"
                    | "constant_declaration"
                    | "enum_constant"
                    | "annotation_type_element_declaration"
            );
        if is_modifier_owner {
            let modifiers = java_declaration_modifiers(node);
            self.resolution
                .set_source_declaration_modifiers(node, modifiers);
            if is_class_like_declaration_kind(node.kind()) {
                let shape = self.source_type_shape(node, modifiers);
                self.resolution.set_source_type_shape(node, shape);
            } else if matches!(
                node.kind(),
                "method_declaration"
                    | "constructor_declaration"
                    | "compact_constructor_declaration"
                    | "annotation_type_element_declaration"
            ) {
                let parameters = Self::source_callable_parameters(node);
                let shape = java_callable_shape(
                    parameters,
                    modifiers,
                    matches!(
                        node.kind(),
                        "constructor_declaration" | "compact_constructor_declaration"
                    ),
                );
                self.resolution.set_source_callable_shape(node, shape);
            } else if matches!(node.kind(), "field_declaration" | "constant_declaration") {
                let shape = self.source_field_shape(node, modifiers);
                self.resolution.set_source_field_shape(node, shape);
            }
        }

        match node.kind() {
            kind if is_class_like_declaration_kind(kind) => {
                let declaration = self.intern_source_declaration(node);
                let visibility = self.source_visibility_for(node);
                self.capture_source_visibility(node, declaration, visibility);
                if node.kind() == "record_declaration"
                    && let Some(parameters) = node.child_by_field_name("parameters")
                    && let Ok(components) = java_record_components(parameters)
                {
                    for component in components {
                        let field = self
                            .resolution
                            .source_collector_mut()
                            .declare_node(component.node, Some(component.name));
                        self.capture_source_visibility(
                            component.node,
                            field,
                            DeclaredVisibility::Private,
                        );
                        self.resolution
                            .record_source_declaration_owner(field, declaration);
                        if !java_record_declares_accessor(
                            node,
                            node_text(component.name, self.source),
                            self.source,
                        ) {
                            let accessor = self
                                .resolution
                                .source_collector_mut()
                                .declare_node(parameters, Some(component.name));
                            self.capture_source_visibility(
                                component.name,
                                accessor,
                                DeclaredVisibility::Public,
                            );
                            self.resolution
                                .record_source_callable(component.node, accessor);
                            self.resolution
                                .record_source_declaration_owner(accessor, declaration);
                        }
                    }
                }
                if let Some(owner) = JavaSourceOwner::from_declaration(node) {
                    self.source_visibility_owners.push(owner);
                    pushed_owner = true;
                }
            }
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "annotation_type_element_declaration" => {
                if node.child_by_field_name("name").is_some() {
                    let declaration = self.intern_source_declaration(node);
                    let visibility = self.source_visibility_for(node);
                    self.capture_source_visibility(node, declaration, visibility);
                }
            }
            "field_declaration" | "constant_declaration" => {
                let visibility = self.source_visibility_for(node);
                let mut cursor = node.walk();
                for declarator in node.named_children(&mut cursor) {
                    if declarator.kind() != "variable_declarator"
                        || declarator.child_by_field_name("name").is_none()
                    {
                        continue;
                    }
                    let declaration = self.intern_source_declaration(declarator);
                    self.capture_source_visibility(declarator, declaration, visibility);
                }
            }
            "enum_constant" if node.child_by_field_name("name").is_some() => {
                let declaration = self.intern_source_declaration(node);
                let visibility = self.source_visibility_for(node);
                self.capture_source_visibility(node, declaration, visibility);
            }
            "class_body" if is_java_synthetic_class_body(node) => {
                self.source_visibility_owners
                    .push(JavaSourceOwner::synthetic_class(node));
                pushed_owner = true;
            }
            _ => {}
        }
        self.source_visibility_exits.push(pushed_owner);
    }

    fn source_visibility(&self, node: Node<'_>) -> DeclaredVisibility {
        self.resolution.source_visibility_for(node)
    }

    fn field_visibility(&self, node: Node<'_>) -> Option<DeclaredVisibility> {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|child| {
                child.kind() == "variable_declarator" && child.child_by_field_name("name").is_some()
            })
            .map(|declarator| self.source_visibility(declarator))
    }

    fn record_unit_source(&mut self, node: Node<'_>, unit: &CodeUnit) -> SourceDeclarationId {
        record_source_declaration(
            self.resolution.source_collector_mut(),
            &mut self.source_declaration_units,
            node,
            unit,
        )
    }

    /// Capture the source-owned type family before native or display admission.
    fn capture_source_type_facts(&mut self, node: Node<'tree>) {
        let is_callable = matches!(
            node.kind(),
            "method_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration"
                | "annotation_type_element_declaration"
        );
        let is_class = is_class_like_declaration_kind(node.kind());
        if !is_callable && !is_class {
            return;
        }
        if !is_class && node.child_by_field_name("name").is_none() {
            return;
        }
        let declaration = self.intern_source_declaration(node);
        self.source_declaration_by_node
            .insert(node.id(), declaration);
        if let Some(owner) = self.source_declaration_owner(node) {
            self.resolution
                .record_source_declaration_owner(declaration, owner);
        }
        if is_class {
            self.resolution
                .record_source_type_parameters(node, declaration);
            self.resolution.record_source_local_type(node, declaration);
        } else {
            self.resolution.record_source_callable(node, declaration);
        }
    }

    fn source_declaration_owner(&self, node: Node<'tree>) -> Option<SourceDeclarationId> {
        let mut current = node.parent();
        while let Some(ancestor) = current {
            if is_java_synthetic_class_body(ancestor) {
                return None;
            }
            if is_class_like_declaration_kind(ancestor.kind())
                || matches!(
                    ancestor.kind(),
                    "method_declaration"
                        | "constructor_declaration"
                        | "compact_constructor_declaration"
                )
            {
                return self.source_declaration_by_node.get(&ancestor.id()).copied();
            }
            current = ancestor.parent();
        }
        None
    }

    fn register_class_scope(
        &mut self,
        unit: CodeUnit,
        anchor: Node<'tree>,
        raw_supertypes: Vec<String>,
        parent: Option<CodeUnit>,
    ) -> (CodeUnit, CodeUnit) {
        let top_level = self.current_top_level().unwrap_or_else(|| unit.clone());
        self.parsed.add_code_unit(
            unit.clone(),
            anchor,
            self.source,
            parent,
            Some(top_level.clone()),
        );
        self.parsed.set_raw_supertypes(unit.clone(), raw_supertypes);
        (unit, top_level)
    }

    fn add_class_scope(&mut self, node: Node<'tree>) -> bool {
        let parent = self.current_owner().cloned();
        let is_root = parent.is_none();
        let type_shape = self.resolution.source_type_shape_for(node);
        let Some(facts) = declared_class_scope(
            &self.file,
            self.source,
            node,
            &self.package_name,
            parent.as_ref(),
            type_shape,
        ) else {
            return false;
        };
        let (unit, top_level) = self.register_class_scope(
            facts.unit.clone(),
            facts.anchor,
            facts.raw_supertypes,
            parent,
        );
        let declaration = self.record_unit_source(node, &unit);
        let visibility = self.source_visibility(node);
        let mut metadata = SignatureMetadata::new(facts.signature, Vec::new())
            .with_class_like_interface(facts.is_interface)
            .with_class_like_static(facts.is_static)
            .with_class_like_sealed(
                java_modifier_keywords(node).any(|modifier| modifier == "sealed"),
            )
            .with_recorded_type_parameters(
                java_declared_type_parameters(node)
                    .into_iter()
                    .filter_map(|parameter| java_type_parameter_name(parameter, self.source))
                    .map(str::to_string)
                    .collect(),
            );
        if let Some(shape) = facts.constructor_shape {
            metadata = metadata.with_java_type_constructor_shape(shape);
        }
        add_source_metadata(
            self.parsed,
            &mut self.source_declaration_metadata,
            declaration,
            &unit,
            metadata,
            visibility,
        );
        if facts.anchor.kind() == "record_declaration" {
            visit_record_components(
                &self.file,
                self.source,
                facts.anchor,
                &self.package_name,
                &unit,
                &top_level,
                self.parsed,
                self.resolution.source_collector_mut(),
                &mut self.source_declaration_units,
                &mut self.source_declaration_metadata,
            );
        }
        if is_root && let Some(module) = self.package_module.clone() {
            self.parsed.add_child(module, unit.clone());
        }
        self.declaration_contexts.push(JavaDeclarationContext {
            unit,
            top_level,
            is_record: facts.anchor.kind() == "record_declaration",
        });
        true
    }

    fn add_synthetic_class_scope(&mut self, node: Node<'tree>) -> bool {
        let Some(parent) = self.current_owner().cloned() else {
            return false;
        };
        let Some(parent_node) = node.parent() else {
            return false;
        };
        let facts = match parent_node.kind() {
            "object_creation_expression" => anonymous_class_scope(
                &self.file,
                self.source,
                parent_node,
                node,
                &self.package_name,
                &parent,
            ),
            "enum_constant" => enum_constant_class_scope(
                &self.file,
                self.source,
                parent_node,
                node,
                &self.package_name,
                &parent,
            ),
            _ => return false,
        };
        let (unit, top_level) =
            self.register_class_scope(facts.unit, facts.anchor, facts.raw_supertypes, Some(parent));
        self.resolution.record_synthetic_type_unit(node, &unit);
        self.parsed.add_signature_with_metadata(
            unit.clone(),
            SignatureMetadata::new(facts.signature, Vec::new())
                .with_class_like_interface(facts.is_interface)
                .with_class_like_static(facts.is_static)
                .with_class_like_sealed(
                    java_modifier_keywords(node).any(|modifier| modifier == "sealed"),
                ),
        );
        self.declaration_contexts.push(JavaDeclarationContext {
            unit,
            top_level,
            is_record: false,
        });
        true
    }

    fn register_body_count(&mut self, node: Node<'tree>, unit: &CodeUnit) {
        if unit.is_callable()
            && !node.has_error()
            && !node.is_missing()
            && let Some(body) = node.child_by_field_name("body")
            && !body.has_error()
            && !body.is_missing()
        {
            self.body_counts.register(
                body,
                node,
                unit.clone(),
                brokk_bifrost_core::analyzer::tree_walk::node_range(node),
            );
        }
    }

    fn enter_declaration(&mut self, node: Node<'tree>) {
        let mut pushed = false;
        match node.kind() {
            "package_declaration" => {
                if let Some(module) = self.package_module.clone() {
                    self.parsed.add_code_unit(
                        module.clone(),
                        node,
                        self.source,
                        None,
                        Some(module.clone()),
                    );
                    self.parsed
                        .add_signature(module.clone(), format!("package {};", self.package_name));
                    self.record_unit_source(node, &module);
                }
            }
            kind if is_class_like_declaration_kind(kind) => {
                pushed = self.add_class_scope(node);
            }
            "method_declaration"
            | "constructor_declaration"
            | "annotation_type_element_declaration"
                if self.current_owner().is_some() =>
            {
                let parent = self.current_owner().cloned().expect("callable owner");
                let top_level = self.current_top_level().expect("callable top level");
                let visibility = self.source_visibility(node);
                let modifiers = self.resolution.source_modifiers_for(node);
                let properties = self.resolution.source_callable_shape_for(node).properties();
                if let Some(unit) = visit_callable(
                    &self.file,
                    self.source,
                    node,
                    &self.package_name,
                    &parent,
                    &top_level,
                    self.parsed,
                    self.resolution.source_collector_mut(),
                    &mut self.source_declaration_units,
                    &mut self.source_declaration_metadata,
                    visibility,
                    modifiers,
                    properties,
                ) {
                    self.register_body_count(node, &unit);
                    self.declaration_contexts.push(JavaDeclarationContext {
                        unit,
                        top_level,
                        is_record: false,
                    });
                    pushed = true;
                }
            }
            "compact_constructor_declaration"
                if self.current_owner().is_some()
                    && self
                        .declaration_contexts
                        .last()
                        .is_some_and(|context| context.is_record) =>
            {
                let parent = self.current_owner().cloned().expect("record owner");
                let top_level = self.current_top_level().expect("record top level");
                let record = node
                    .parent()
                    .and_then(|body| body.parent())
                    .filter(|record| record.kind() == "record_declaration");
                let visibility = self.source_visibility(node);
                let properties = self.resolution.source_callable_shape_for(node).properties();
                if let Some(record) = record
                    && let Some(unit) = visit_compact_constructor(
                        &self.file,
                        self.source,
                        node,
                        record,
                        &self.package_name,
                        &parent,
                        &top_level,
                        self.parsed,
                        self.resolution.source_collector_mut(),
                        &mut self.source_declaration_units,
                        &mut self.source_declaration_metadata,
                        visibility,
                        properties,
                    )
                {
                    self.register_body_count(node, &unit);
                    self.declaration_contexts.push(JavaDeclarationContext {
                        unit,
                        top_level,
                        is_record: false,
                    });
                    pushed = true;
                }
            }
            "field_declaration" | "constant_declaration" if self.current_owner().is_some() => {
                let parent = self.current_owner().cloned().expect("field owner");
                let top_level = self.current_top_level().expect("field top level");
                if let Some(visibility) = self.field_visibility(node) {
                    let shape = self.resolution.source_field_shape_for(node);
                    visit_field_declaration(
                        &self.file,
                        self.source,
                        node,
                        &self.package_name,
                        &parent,
                        &top_level,
                        self.parsed,
                        self.resolution.source_collector_mut(),
                        &mut self.source_declaration_units,
                        &mut self.source_declaration_metadata,
                        visibility,
                        shape,
                    );
                }
            }
            "enum_constant" if self.current_owner().is_some() => {
                let parent = self.current_owner().cloned().expect("enum owner");
                let top_level = self.current_top_level().expect("enum top level");
                let visibility = self.source_visibility(node);
                visit_enum_constant(
                    &self.file,
                    self.source,
                    node,
                    &self.package_name,
                    &parent,
                    &top_level,
                    self.parsed,
                    self.resolution.source_collector_mut(),
                    &mut self.source_declaration_units,
                    &mut self.source_declaration_metadata,
                    visibility,
                );
            }
            "class_body" => {
                pushed = self.add_synthetic_class_scope(node);
            }
            "lambda_expression" if self.current_owner().is_some() => {
                let parent = self.current_owner().cloned().expect("lambda owner");
                let top_level = self.current_top_level().expect("lambda top level");
                let unit = lambda_code_unit(&self.file, &self.package_name, &parent, node);
                self.parsed.add_code_unit(
                    unit.clone(),
                    node,
                    self.source,
                    Some(parent),
                    Some(top_level.clone()),
                );
                self.register_body_count(node, &unit);
                self.declaration_contexts.push(JavaDeclarationContext {
                    unit,
                    top_level,
                    is_record: false,
                });
                pushed = true;
            }
            _ => {}
        }
        self.declaration_exits.push(pushed);
    }

    fn enter_import(&mut self, node: Node<'tree>, syntax: &JavaImportSyntax<'tree, 'source>) {
        assert_eq!(node.kind(), "import_declaration");
        let raw = node_text(node, self.source).trim().to_string();
        let import = syntax.to_import_info(node, raw);
        let declaration = self.resolution.source_collector_mut().intern_node(node);
        let target = if syntax.is_wildcard {
            None
        } else {
            syntax
                .segments
                .as_ref()
                .and_then(|segments| segments.last().map(|(segment, _)| *segment))
                .map(|target| self.resolution.source_collector_mut().intern_node(target))
        };
        let source_import_id = SourceImportId::try_from_index(self.source_imports.len())
            .expect("Java source import count exceeds u32");
        self.source_imports.push(SourceImportFact::from_import(
            import,
            declaration,
            target,
            None,
            Vec::new(),
        ));
        self.generic_imports.push(source_import_id);
    }

    fn take_package_syntax(&mut self, node: Node<'tree>) -> JavaPackageSyntax<'tree, 'source> {
        assert_eq!(node.kind(), "package_declaration");
        if let Some(syntax) = self.package_syntaxes.remove(&node.id()) {
            return syntax;
        }
        assert_ne!(
            node.parent().map(|parent| parent.id()),
            Some(self.root_id),
            "every top-level Java package syntax must be precollected"
        );
        parse_package_syntax(node, self.source)
    }

    fn enter(&mut self, node: Node<'tree>, native_active: bool) -> TreeWalkAction {
        // Capture source-owned declaration properties before either projection
        // applies its own admission or suppression rules.
        self.resolution.enter_execution_node(node);
        self.capture_source_type_facts(node);
        self.capture_source_properties(node);
        let enclosing = *self
            .structural_parents
            .last()
            .expect("Java structural traversal has a root frame");
        let mut structural_parent = enclosing;
        if node.is_named()
            && let Some(kind) = self.structural_kinds.kind_of(&node)
            && JAVA_STRUCTURAL_SPEC.should_extract(node, kind)
        {
            let kind = JAVA_STRUCTURAL_SPEC.refine_kind(
                node,
                kind,
                enclosing.map(|id| self.structural.normalized_kind(id)),
                self.source,
                self.call_site_context,
            );
            let fact_id = self
                .structural
                .enter(
                    node,
                    kind,
                    enclosing,
                    self.resolution.source_collector_mut(),
                )
                .expect("complete Java preparation has no structural admission limit");
            let mut sink = self
                .structural
                .role_sink(self.resolution.source_collector_mut());
            JAVA_STRUCTURAL_SPEC.extract(node, kind, &mut sink);
            let parts = sink.into_parts();
            self.structural
                .accept_roles(fact_id, parts)
                .expect("complete Java preparation has no structural admission limit");
            structural_parent = Some(fact_id);
        }
        self.structural_parents.push(structural_parent);
        let package_syntax = (native_active && node.kind() == "package_declaration")
            .then(|| self.take_package_syntax(node));
        let import_syntax =
            (node.kind() == "import_declaration").then(|| parse_import_syntax(node, self.source));
        if let Some(syntax) = import_syntax.as_ref() {
            self.enter_import(node, syntax);
        }
        let native_action = if !node.is_named() {
            // The Java resolution lowerer historically receives named nodes;
            // keep punctuation transparent while the coordinated driver lets
            // structural collection observe the complete parser tree.
            TreeWalkAction::Descend
        } else if native_active {
            if let Some(syntax) = package_syntax.as_ref() {
                self.resolution.enter_package(node, syntax)
            } else if let Some(syntax) = import_syntax.as_ref() {
                self.resolution.enter_import(node, syntax)
            } else {
                self.resolution.enter(node)
            }
        } else {
            self.resolution.record_type_identifier(node);
            TreeWalkAction::Skip
        };
        self.enter_declaration(node);
        native_action
    }

    fn exit(&mut self, native_exit: bool) {
        self.resolution.exit_execution_node();
        assert!(self.structural_parents.pop().is_some());
        if self
            .source_visibility_exits
            .pop()
            .expect("every Java primary node has a source-property exit")
        {
            self.source_visibility_owners
                .pop()
                .expect("Java source-property owner exit must balance");
        }
        if self
            .declaration_exits
            .pop()
            .expect("every Java primary node has a declaration exit")
        {
            self.declaration_contexts
                .pop()
                .expect("Java declaration context exit must balance");
        }
        if native_exit {
            self.resolution.exit_scope();
        }
    }

    fn finish(mut self, root: Node<'_>) {
        assert_eq!(self.structural_parents, [None]);
        assert!(self.declaration_contexts.is_empty());
        assert!(self.declaration_exits.is_empty());
        assert!(self.source_visibility_owners.is_empty());
        assert!(self.source_visibility_exits.is_empty());
        let structural = self
            .structural
            .finish(root)
            .expect("complete Java preparation has no structural admission limit");
        let structural = attach_recovered_words(
            structural,
            root,
            self.source,
            self.parsed.completeness == ParseCompleteness::Partial,
            None,
        )
        .expect("an uncancellable word walk completes");
        let native: JavaResolutionExtraction = self.resolution.finish(root);
        let source_imports = std::mem::take(&mut self.source_imports);
        let generic_imports = std::mem::take(&mut self.generic_imports);
        self.parsed.source_declaration_units = std::mem::take(&mut self.source_declaration_units);
        self.parsed.source_declaration_metadata =
            std::mem::take(&mut self.source_declaration_metadata);
        self.parsed.imports = generic_imports
            .iter()
            .map(|id| {
                source_imports
                    .get(id.index())
                    .expect("Java generic import projection references a source import")
                    .import_info(&native.source_facts)
            })
            .collect();
        self.parsed.type_identifiers = native.type_identifiers;
        self.parsed.resolution_facts = native.facts;
        let java_source_facts = native.java_source_facts;
        assert!(
            java_source_facts.valid_links(&native.source_facts),
            "Java source facts contain an invalid source or arena link"
        );
        self.parsed.source_facts = Some(ParsedSourceFacts {
            js_ts: None,
            scala: None,
            php: None,
            cpp: None,
            go: None,
            java: Some(java_source_facts),
            ruby: None,
            python: None,
            source_bytes: self.source.len(),
            occurrences: native.source_facts,
            structural,
            native_site_occurrences: native.site_occurrences,
            native_declaration_sources: native.declaration_sources,
            declaration_visibilities: Some(std::mem::take(
                &mut self.source_declaration_visibilities,
            )),
            rust_declaration_properties: Vec::new(),
            rust_modules: None,
            rust_types: Vec::new(),
            rust_items: Default::default(),
            imports: source_imports,
            generic_imports,
            rust_import_contexts: Vec::new(),
        });
        assert_eq!(
            self.parsed.imports.len(),
            self.parsed
                .source_facts
                .as_ref()
                .expect("Java source facts were just published")
                .generic_imports
                .len(),
            "generic Java imports and canonical import occurrences share one order"
        );
    }
}

enum JavaPrimaryFrame<'tree> {
    Enter {
        node: Node<'tree>,
        native_active: bool,
        parent_kind: Option<&'static str>,
    },
    Exit {
        node: Node<'tree>,
        native_exit: bool,
    },
}

fn java_body_skip(node: Node<'_>, body: Node<'_>, parent_kind: Option<&str>) -> bool {
    matches!(node.kind(), "line_comment" | "block_comment")
        || (matches!(body.kind(), "block" | "constructor_body")
            && matches!(node.kind(), "{" | "}")
            && node.parent().is_some_and(|parent| parent.id() == body.id()))
        || (parent_kind == Some("string_literal") && node.kind() != "string_interpolation")
}

fn java_body_atomic(node: Node<'_>) -> bool {
    match node.kind() {
        "character_literal" => true,
        "string_literal" => {
            let mut cursor = node.walk();
            !node
                .named_children(&mut cursor)
                .any(|child| child.kind() == "string_interpolation")
        }
        _ => false,
    }
}

fn walk_java_primary_tree<'tree>(
    root: Node<'tree>,
    state: &mut JavaPrimaryParseState<'tree, '_, '_>,
) {
    let mut stack = vec![JavaPrimaryFrame::Enter {
        node: root,
        native_active: true,
        parent_kind: None,
    }];
    while let Some(frame) = stack.pop() {
        match frame {
            JavaPrimaryFrame::Enter {
                node,
                native_active,
                parent_kind,
            } => {
                state.body_counts.enter_node(
                    node,
                    state.source,
                    |child, body| java_body_skip(child, body, parent_kind),
                    java_body_atomic(node),
                );
                let native_action = state.enter(node, native_active);
                let native_descend = native_active
                    && matches!(
                        &native_action,
                        TreeWalkAction::Descend | TreeWalkAction::DescendWithExit
                    );
                let native_exit =
                    native_active && matches!(&native_action, TreeWalkAction::DescendWithExit);
                stack.push(JavaPrimaryFrame::Exit { node, native_exit });
                let mut cursor = node.walk();
                let mut children = node.children(&mut cursor).collect::<Vec<_>>();
                children.reverse();
                stack.extend(children.into_iter().map(|child| JavaPrimaryFrame::Enter {
                    node: child,
                    native_active: native_descend,
                    parent_kind: Some(node.kind()),
                }));
            }
            JavaPrimaryFrame::Exit { node, native_exit } => {
                state
                    .body_counts
                    .exit_node(node, &mut state.parsed.body_normalized_token_counts);
                state.exit(native_exit);
            }
        }
    }
}

pub fn module_code_unit(file: &ProjectFile, package_name: &str) -> CodeUnit {
    let fq = java_package_fq(package_name);
    match package_name.rsplit_once('.') {
        Some((parent, leaf)) => CodeUnit::new_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Module,
            parent.to_string(),
            leaf.to_string(),
            fq,
        ),
        None => CodeUnit::new_fq(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Module,
            String::new(),
            package_name.to_string(),
            fq,
        ),
    }
}

pub fn extract_raw_supertypes(node: Node<'_>, source: &str) -> Vec<String> {
    let mut raw = Vec::new();

    if let Some(superclass) = node.child_by_field_name("superclass") {
        collect_supertype_nodes(superclass, source, &mut raw);
    }
    if let Some(interfaces) = node.child_by_field_name("interfaces") {
        collect_supertype_nodes(interfaces, source, &mut raw);
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "extends_interfaces" {
            collect_supertype_nodes(child, source, &mut raw);
        }
    }

    raw
}

fn collect_supertype_nodes(node: Node<'_>, source: &str, raw: &mut Vec<String>) {
    walk_named_tree_preorder(node, true, |node| {
        match node.kind() {
            // A type argument is not a supertype: `extends ArrayList<String>`
            // makes the class a list, not a string. Recording the argument left
            // the hierarchy free to link a class to its own element type, and
            // left an unresolvable type parameter (`extends SetView<E>`) looking
            // like a supertype outside the workspace (#2161).
            "type_arguments" | "annotation" | "marker_annotation" => {
                return WalkControl::SkipChildren;
            }
            "type_identifier" | "scoped_type_identifier" => {
                let text = node_text(node, source).trim();
                if !text.is_empty() {
                    let name = (!node.has_error())
                        .then(|| {
                            crate::java::graph::return_type::java_type_name_from_node(node, source)
                        })
                        .flatten()
                        .unwrap_or_else(|| text.to_string());
                    raw.push(name);
                }
                // The selected type already includes its qualified name.
                // Its nested type nodes are name components, not more supertypes.
                return WalkControl::SkipChildren;
            }
            _ => {}
        }
        WalkControl::Continue
    });
}

/// The whole-file declaration walk behind `JavaAdapter::parse_file`: the
/// package module unit, the import facts, and every top-level class-like
/// declaration with its members.
pub fn parse_java_file(file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
    let root = tree.root_node();
    let package_syntaxes = collect_top_level_package_syntaxes(root, source);
    let package_name = package_name_from_syntax(package_syntaxes.display());
    let package_syntaxes = package_syntaxes
        .syntaxes
        .into_iter()
        .map(|syntax| (syntax.node.id(), syntax))
        .collect::<HashMap<_, _>>();
    let mut parsed = ParsedFile::new(package_name.clone());
    let package_module_code_unit =
        (!package_name.is_empty()).then(|| module_code_unit(file, &package_name));
    let grammar = tree_sitter_java::LANGUAGE.into();
    let structural_kinds = CompiledKinds::compile(&grammar, JAVA_KIND_TABLE);
    let call_site_context = JAVA_STRUCTURAL_SPEC.call_site_context(root, source);
    let mut state = JavaPrimaryParseState::new(
        file,
        source,
        package_name,
        package_module_code_unit,
        package_syntaxes,
        &mut parsed,
        root,
        &structural_kinds,
        &call_site_context,
    );
    walk_java_primary_tree(root, &mut state);
    state.finish(root);
    parsed
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn java_source_facts_for_test(
    source: &str,
) -> brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts {
    use brokk_bifrost_core::analyzer::ProjectFile;
    use tree_sitter::Parser;

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("Java grammar");
    let tree = parser.parse(source, None).expect("Java fixture tree");
    let root = std::env::current_dir()
        .expect("current directory")
        .join("fact-resolution-java-correctness");
    let file = ProjectFile::new(root, "src/Fixture.java");
    parse_java_file(&file, source, &tree).resolution_facts
}

fn java_overload_discriminator(parameters: Option<Node<'_>>, source: &str) -> [u8; 32] {
    use brokk_bifrost_core::analyzer::tree_walk::{
        canonical_type_tokens, overload_discriminator, overload_parameter_tokens,
    };
    let mut tokens = Vec::new();
    if let Some(parameters) = parameters {
        let mut cursor = parameters.walk();
        for parameter in parameters.named_children(&mut cursor) {
            let ty = match parameter.kind() {
                "formal_parameter" => parameter.child_by_field_name("type"),
                "spread_parameter" => spread_parameter_type_node(parameter),
                "receiver_parameter" => continue,
                kind if brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(kind) => continue,
                _ => continue,
            };
            tokens.extend(overload_parameter_tokens(ty, source));
            if let Some(dimensions) = parameter.child_by_field_name("dimensions") {
                tokens.extend(canonical_type_tokens(dimensions, source));
            }
            if parameter.kind() == "spread_parameter" {
                tokens.push("<varargs>".to_owned());
            }
        }
    }
    overload_discriminator(tokens)
}

/// The kind labels `java_synthetic_name` gives synthetic scopes. The name tools
/// derive the words a generated Java identity can hold from these (#21856).
pub const JAVA_LAMBDA_KIND: &str = "lambda";
pub const JAVA_LOCAL_KIND: &str = "local";
pub const JAVA_ENUM_BODY_KIND: &str = "enum";
pub const JAVA_ANONYMOUS_KIND: &str = "anon";

/// Grammar classification shared by public declarations and native bodies.
pub(crate) fn java_synthetic_name(node: Node<'_>) -> String {
    brokk_bifrost_core::analyzer::tree_walk::synthetic_name(
        node,
        |candidate| match candidate.kind() {
            "lambda_expression" => Some(JAVA_LAMBDA_KIND),
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => Some(JAVA_LOCAL_KIND),
            "object_creation_expression" | "enum_constant" => {
                let mut cursor = candidate.walk();
                candidate
                    .named_children(&mut cursor)
                    .any(|child| child.kind() == "class_body")
                    .then_some(if candidate.kind() == "enum_constant" {
                        JAVA_ENUM_BODY_KIND
                    } else {
                        JAVA_ANONYMOUS_KIND
                    })
            }
            _ => None,
        },
        |candidate| {
            matches!(
                candidate.kind(),
                "method_declaration"
                    | "constructor_declaration"
                    | "compact_constructor_declaration"
                    | "class_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "record_declaration"
                    | "annotation_type_declaration"
            )
        },
    )
    .to_string()
}

#[cfg(test)]
mod same_package_identifier_tests {

    use super::*;

    fn parse(source: &str) -> Tree {
        parse_tree(source).expect("java tree")
    }

    /// The `type_identifiers` family the coarse file graph reads for Java's
    /// same-package tier. A class named only as a static or value qualifier
    /// (`SamePackageOwner.INSTANCE`) is spelled as a plain `identifier`, not a
    /// `type_identifier`, so the walk has to keep capitalized identifiers --
    /// but not a declaration's own name, which is a definition rather than a
    /// reference.

    #[test]
    fn type_identifiers_keep_referenced_names_and_drop_declared_ones() {
        let source = r#"package sample;
import sample.explicit.Target;
class Outer {
    class Inner { void nestedMethod() {} }
    Target field;
    void method(Target value) {
        NotAType local = null;
        SamePackageOwner.INSTANCE.use();
    }
}
"#;
        let file = ProjectFile::new(
            std::env::current_dir().expect("test working directory must be available"),
            "src/Outer.java",
        );
        let tree = parse(source);
        let parsed = parse_java_file(&file, source, &tree);

        assert!(parsed.type_identifiers.contains("Target"));
        assert!(parsed.type_identifiers.contains("NotAType"));
        assert!(parsed.type_identifiers.contains("SamePackageOwner"));
        assert!(
            !parsed.type_identifiers.contains("Outer"),
            "a declaration's own name is a definition, not a reference: {:?}",
            parsed.type_identifiers
        );
    }
}

#[cfg(test)]
mod source_shape_tests {

    use super::*;
    use brokk_bifrost_core::analyzer::model::JavaTypeConstructorShape;

    fn parse(source: &str) -> ParsedFile {
        let tree = parse_tree(source).expect("java tree");
        let file = ProjectFile::new(
            std::env::temp_dir().join("java-source-shape"),
            "src/Fixture.java",
        );
        parse_java_file(&file, source, &tree)
    }

    #[test]
    fn method_retains_trailing_array_return() {
        use brokk_bifrost_core::analyzer::java_facts::JavaTypeSyntaxShape;
        let parsed = parse("class C { int m()[] { return null; } }");
        let (declaration, _) = parsed
            .source_declaration_units
            .iter()
            .find(|(_, unit)| unit.identifier() == "m")
            .unwrap();
        let java = parsed.source_facts.as_ref().unwrap().java.as_ref().unwrap();
        let result = java
            .callable_returns
            .iter()
            .find(|row| row.callable == *declaration)
            .unwrap()
            .ty
            .unwrap();
        assert!(matches!(
            java.types[result.index()].shape,
            JavaTypeSyntaxShape::Array { dimensions: 1, .. }
        ));
    }

    #[test]
    fn annotation_element_retains_trailing_array_return() {
        use brokk_bifrost_core::analyzer::java_facts::JavaTypeSyntaxShape;
        let parsed = parse("package api; @interface Ann { int x()[] default {}; }");
        let (declaration, unit) = parsed
            .source_declaration_units
            .iter()
            .find(|(_, unit)| unit.fq_name() == "api.Ann.x")
            .expect("published element");
        assert_eq!(unit.signature(), Some("()"));
        let java = parsed.source_facts.as_ref().unwrap().java.as_ref().unwrap();
        let result = java
            .callable_returns
            .iter()
            .find(|row| row.callable == *declaration)
            .unwrap()
            .ty
            .unwrap();
        assert!(matches!(
            java.types[result.index()].shape,
            JavaTypeSyntaxShape::Array { dimensions: 1, .. }
        ));
    }

    #[test]
    fn callable_body_counts_use_the_existing_java_walk() {
        fn count(source: &str, name: &str) -> Option<u32> {
            let parsed = parse(source);
            let unit = parsed
                .declarations()
                .iter()
                .find(|u| u.identifier() == name && u.is_callable())?;
            let range = *parsed.ranges.get(unit)?.first()?;
            parsed
                .body_normalized_token_counts
                .get(&(unit.clone(), range))
                .copied()
        }
        assert_eq!(count("class C { void f() {} }", "f"), Some(0));
        assert_eq!(count("abstract class C { abstract void f(); }", "f"), None);
        assert_eq!(count("class C { native int f(); }", "f"), None);
        assert_eq!(
            count("class C { String f() { return \"unterminated; } }", "f"),
            None
        );
        let text_block = count(
            "class C { String f() { return \"\"\"\nhello\n\"\"\"; } }",
            "f",
        );
        let longer_block = count(
            "class C { String f() { return \"\"\"\nlonger text\n\"\"\"; } }",
            "f",
        );
        assert!(text_block.is_some());
        assert_eq!(text_block, longer_block);

        assert!(
            count("class C { void f() { Runnable r = () -> { g(); }; } }", "f").unwrap()
                > count("class C { void f() {} }", "f").unwrap()
        );
        let first = count(
            r#"class C { String f(int x) { return STR."short \{x}"; } }"#,
            "f",
        );
        let second = count(
            r#"class C { String f(int y) { return STR."much longer \{y}"; } }"#,
            "f",
        );
        assert!(first.is_some());
        assert_eq!(first, second);
        assert_eq!(
            first,
            count(r#"class C { String f(int x) { return STR."\{x}"; } }"#, "f")
        );
        assert_eq!(
            first,
            count(
                "class C { String f(int x) { return STR.\"\"\"\nshort \\s \\{x}\n\"\"\"; } }",
                "f"
            )
        );

        let compact = count("class C { int f(int x) { return g(x, 123); } }", "f");
        let expanded = count(
            "class C { int f(int longer) { // comment\n return g( longer, 1 ); } }",
            "f",
        );
        assert!(compact.is_some_and(|n| n > 0));
        assert_eq!(compact, expanded);
        assert!(count("class C { C() { super(); } }", "C").is_some());
        assert!(
            count(
                "record C(int x) { C { if (x < 0) throw new IllegalArgumentException(); } }",
                "C"
            )
            .is_some()
        );
        assert_eq!(
            count("class C { void f() { String s = \"x\"; } }", "f"),
            count(
                "class C { void f() { String longer = \"much longer\"; } }",
                "f"
            )
        );
        assert_eq!(count("class C { int f() { return (1 + ); } }", "f"), None);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10497: qualified supertype components became independent hierarchy edges"
    )]
    fn raw_hierarchy_names_are_whole_types() {
        for (syntax, expected) in [
            ("extends org.example.Base", "org.example.Base"),
            ("extends Outer.Inner", "Outer.Inner"),
            ("extends p.Outer<String>.Inner", "p.Outer.Inner"),
            ("extends Outer<String>.Inner", "Outer.Inner"),
            ("implements p.A<X>.B<Y>", "p.A.B"),
            ("extends p.Outer<,>.Inner", "p.Outer<,>.Inner"),
            ("extends a.b.Outer.Inner<T>", "a.b.Outer.Inner"),
            ("implements @Ann a.b.C", "a.b.C"),
        ] {
            let parsed = parse(&format!("class Foo {syntax} {{}}"));
            let parents = parsed
                .raw_supertypes
                .iter()
                .find(|(unit, _)| unit.short_name() == "Foo")
                .unwrap()
                .1;
            assert_eq!(parents, &[expected], "{syntax}");
        }
    }

    #[test]
    fn synthetic_segment_normalization_preserves_rank() {
        let interner = segment_interner();
        for text in [
            "anon$0",
            "anon$1",
            "lambda$2",
            "enum$3",
            "owner$decl:v1:abc",
            "local$4",
        ] {
            let fq = FqName::new().with_pushed(interner.intern(text, SegmentKind::Nested));
            let normalized = normalize_java_fq_name(&fq);
            assert_eq!(interner.resolve(normalized.segments()[0]).0, text);
        }
    }

    #[test]
    fn overload_anonymous_declarations_keep_distinct_ids() {
        let source = "class Owner { void f(int x) { Object v = new Object() { void marker() {} }; } void f(String x) { Object v = new Object() { void marker() {} }; } }";
        let file = ProjectFile::new(std::env::temp_dir(), "Owner.java");
        let parsed = parse_java_file(&file, source, &parse_tree(source).expect("java tree"));
        let ids: Vec<_> = parsed
            .declarations()
            .iter()
            .filter(|unit| unit.identifier() == "marker")
            .map(|unit| unit.declaration_id())
            .collect();
        assert_eq!(ids.len(), 2, "both overloads keep their anonymous member");
        assert_ne!(ids[0], ids[1], "anonymous members have distinct identities");
    }

    #[test]
    fn synthetic_declaration_ids_follow_rank_across_edits() {
        fn ids(source: &str) -> std::collections::BTreeSet<String> {
            let parsed = parse(source);
            parsed
                .declarations()
                .iter()
                .filter(|unit| matches!(unit.identifier(), "target" | "localTarget"))
                .map(|unit| {
                    assert_eq!(
                        unit.is_anonymous(),
                        unit.identifier() == "target",
                        "members retain their anonymous or named-local ancestry: {unit:?}"
                    );
                    unit.declaration_id().to_string()
                })
                .collect()
        }
        let source = "class Fixture { void f(){ class Local { void localTarget(){} } Object a = new Object(){ void target(){} }; } } enum E { A { void target(){} }; } record R(int x) { R { Object a = new Object(){ void target(){} }; } }";
        let original = ids(source);
        assert_eq!(
            original.len(),
            4,
            "method, local-class, enum and compact-constructor members were produced"
        );
        assert_eq!(original, ids(&format!("// byte shift\n{source}")));
        assert_eq!(
            original,
            ids(&source.replace(
                "Object a =",
                "Object plain = new Object(); Runnable r = () -> {}; Object a ="
            ))
        );
        assert_eq!(
            original,
            ids(&source.replace(
                "record R(int x) {",
                "record R(int x) { static Object noise = new Object(){};"
            ))
        );
        let inserted = ids(
            "class Fixture { void f(){ class Before {} class Local { void localTarget(){} } Object earlier = new Object(){}; Object a = new Object(){ void target(){} }; } } enum E { B {}, A { void target(){} }; } record R(int x) { R { Object earlier = new Object(){}; Object a = new Object(){ void target(){} }; } }",
        );
        assert_eq!(original.len(), inserted.len());
        assert!(
            original.is_disjoint(&inserted),
            "earlier siblings change ranks"
        );
    }

    fn metadata<'a>(parsed: &'a ParsedFile, prefix: &str) -> &'a SignatureMetadata {
        parsed
            .signature_metadata
            .values()
            .flat_map(|rows| rows.iter())
            .find(|metadata| metadata.label().starts_with(prefix))
            .unwrap_or_else(|| panic!("missing Java metadata beginning with {prefix:?}"))
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22200: Java declared types written p.Outer<T>.Inner resolved to the outer class"
    )]
    fn java_field_identity_keeps_nominal_and_array_shape() {
        let parsed = parse(
            "class C { p.Outer<String>.Inner scalar, post[], deep[][]; p.Outer<String>.Inner[] prefix; } record R(p.Outer<String>.Inner item, p.Outer<String>.Inner... many) {}",
        );
        for (name, depth) in [
            ("scalar", 0),
            ("post", 1),
            ("deep", 2),
            ("prefix", 1),
            ("item", 0),
            ("many", 1),
        ] {
            let (_, rows) = parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.is_field() && unit.identifier() == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            let mut identity = rows[0]
                .return_type_identity()
                .unwrap_or_else(|| panic!("missing type for {name}"))
                .clone();
            for _ in 0..depth {
                assert!(identity.is_array(), "{name}");
                identity = identity.into_container_element_with(|| true).unwrap();
            }
            assert_eq!(
                identity.nominal_name().unwrap().path(),
                ["p", "Outer", "Inner"],
                "{name}"
            );
        }
    }

    #[test]
    fn java_class_metadata_records_sealed_modifier() {
        let parsed = parse(
            "sealed interface Locked permits Open {} non-sealed interface Open extends Locked {} interface Plain {}",
        );
        assert!(metadata(&parsed, "sealed interface Locked").class_like_is_sealed());
        assert!(!metadata(&parsed, "non-sealed interface Open").class_like_is_sealed());
        assert!(!metadata(&parsed, "interface Plain").class_like_is_sealed());
    }

    #[test]
    fn source_shapes_feed_metadata_and_native_staticness_without_ancestor_reinterpretation() {
        let parsed = parse(
            "class Outer { class Inner {} class Explicit { Explicit() {} } void local() { class OuterLocal {} } static void shape(String first, String... rest) {} Runnable anonymous = new Runnable() { int anonymousField; }; } \
             interface I { int field; Runnable interfaceAnonymous = new Runnable() { int bodyField; }; class Nested {} void method() { class InterfaceLocal {} } } \
             enum E { ONE { int enumField; } } record R(int value) {}",
        );

        assert_eq!(
            metadata(&parsed, "class Outer {").java_type_constructor_shape(),
            Some(JavaTypeConstructorShape::Default)
        );
        assert_eq!(
            metadata(&parsed, "class Explicit {").java_type_constructor_shape(),
            Some(JavaTypeConstructorShape::NoImplicit)
        );
        assert_eq!(
            metadata(&parsed, "record R(").java_type_constructor_shape(),
            Some(JavaTypeConstructorShape::RecordCanonical(
                CallableArity::exact(1)
            ))
        );
        assert!(metadata(&parsed, "static void shape").callable_is_static());
        assert_eq!(
            metadata(&parsed, "static void shape").callable_arity(),
            Some(CallableArity::new(1, 2, true))
        );
        assert!(metadata(&parsed, "int field").field_is_static());
        assert!(metadata(&parsed, "class Nested {").class_like_is_static());
        assert!(!metadata(&parsed, "class InterfaceLocal {").class_like_is_static());
        for field in ["int anonymousField", "int bodyField", "int enumField"] {
            assert!(!metadata(&parsed, field).field_is_static());
            assert!(!metadata(&parsed, field).field_is_final());
        }
    }

    #[test]
    fn callable_dispatch_extensibility_follows_java_finality() {
        let parsed = parse(
            "final class FinalOwner { void inherited() {} } \
             class OpenOwner { void open() {} final void fixed() {} private void secret() {} static void shared() {} } \
             record RecordOwner(int value) { void recordMethod() {} }",
        );

        for prefix in [
            "void inherited",
            "final void fixed",
            "private void secret",
            "static void shared",
            "void recordMethod",
        ] {
            assert_eq!(
                metadata(&parsed, prefix).dispatch_extensibility(),
                Some(DispatchExtensibility::Closed),
                "{prefix} has a declaration-side closed dispatch proof",
            );
        }
        assert_eq!(
            metadata(&parsed, "void open").dispatch_extensibility(),
            Some(DispatchExtensibility::Open),
            "an overridable instance method stays open",
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6291: a nested interface's methods inherited finality from an outer final class"
    )]
    fn nested_type_dispatch_finality_stops_at_its_own_owner() {
        let parsed = parse(
            "final class Outer { \
               interface Handler { void handle(); } \
               class Inner { void inner() {} } \
               Object value = new Object() { void anonymous() {} }; \
               enum OpenEnum { VALUE { void constantBody() {} }; void enumMethod() {} } \
               enum FinalEnum { VALUE; void finalEnumMethod() {} } \
               record NestedRecord() { void recordMethod() {} } \
               void outerMethod() {} \
             }",
        );
        for prefix in [
            "void handle",
            "void inner",
            "void anonymous",
            "void enumMethod",
        ] {
            assert_eq!(
                metadata(&parsed, prefix).dispatch_extensibility(),
                Some(DispatchExtensibility::Open),
                "{prefix} does not inherit finality from Outer",
            );
        }
        for prefix in [
            "void constantBody",
            "void finalEnumMethod",
            "void recordMethod",
            "void outerMethod",
        ] {
            assert_eq!(
                metadata(&parsed, prefix).dispatch_extensibility(),
                Some(DispatchExtensibility::Closed),
                "{prefix} belongs to its own final type",
            );
        }
    }

    #[test]
    fn synthetic_class_metadata_does_not_publish_source_constructor_shape() {
        let parsed =
            parse("class Outer { Runnable value = new Runnable() { public void run() {} }; }");
        let synthetic = parsed
            .signature_metadata
            .iter()
            .find(|(unit, _)| unit.is_synthetic())
            .map(|(_, rows)| rows)
            .expect("anonymous class metadata");
        assert!(
            synthetic
                .iter()
                .all(|metadata| metadata.java_type_constructor_shape().is_none())
        );
    }
}

#[cfg(test)]
mod type_parameter_metadata_tests {

    use super::*;
    use tree_sitter::Parser;

    /// A Java class-like declaration records its own type-parameter list, so a
    /// nongeneric class is a proven zero rather than the unread list an empty
    /// `type_parameters` used to mean (#1651).

    #[test]
    fn java_class_like_declarations_record_their_type_parameters() {
        let source = r#"package example;

public class Foo {
    public interface Inner<T> {}
    public record Pair<K, V>(K key, V value) {}
    public enum Colour { RED }
    public <T> T identity(T value) { return value; }
}
"#;
        let file = ProjectFile::new(
            std::env::current_dir().expect("test working directory must be available"),
            "src/example/Foo.java",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .expect("Java grammar");
        let tree = parser.parse(source, None).expect("Java tree");
        let parsed = parse_java_file(&file, source, &tree);

        crate::test_support::assert_recorded_type_parameter_counts(
            &parsed,
            &[
                ("Foo", 0),
                ("Foo.Colour", 0),
                ("Foo.Inner", 1),
                ("Foo.Pair", 2),
            ],
        );
    }
}
