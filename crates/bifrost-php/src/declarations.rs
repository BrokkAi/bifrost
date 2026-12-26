use brokk_bifrost_core::analyzer::fq_name::{
    FqName, SegmentKind, joined_segments, normalize_joined, segment_interner,
};
use brokk_bifrost_core::analyzer::model::{
    CodeUnitType, ParameterMetadata, Range, SignatureMetadata, StructuredTypeIdentity,
    StructuredTypeIdentityBuilder, StructuredTypeName,
};
use brokk_bifrost_core::analyzer::parsed_file::{ParsedFile, ParsedSourceFacts};
use brokk_bifrost_core::analyzer::source_facts::{PrimarySourceFactCollector, SourceImportId};
use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollector;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::structural::spec::{CompiledKinds, StructuralSpec};
use brokk_bifrost_core::analyzer::tree_walk::{ParentIndex, has_child_of_kind};
use brokk_bifrost_core::hash::{HashMap, HashSet};

use crate::structural::{PHP_KIND_TABLE, PHP_STRUCTURAL_SPEC};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use tree_sitter::{Node, Point, Tree};

use crate::aliases::{
    PhpFileContext, PhpUseAliases, module_constant_fq, php_use_aliases_from_node,
    resolve_php_type_node,
};
use crate::graph::syntax::{instanceof_type_node, object_creation_type, static_member_parts};
use crate::source_properties::PhpSourcePropertyCollector;
use brokk_bifrost_core::analyzer::php_facts::PhpDeclaredSourceType;

/// PHP's `\`-separated namespace path is stored `.`-joined in `package_name`.
const PHP_PACKAGE_SEPARATOR: &str = ".";

/// Build the structured namespace prefix for a PHP declaration.
///
/// `determine_php_package_name` (below) already turns the namespace's `\`-
/// separated AST text into a `.`-joined string (`replace('\\', ".")`) before it
/// ever becomes `package_name`. Each component becomes one
/// [`SegmentKind::Package`] segment: `Package`-`Package` renders with `.` by
/// default, matching this convention exactly (unlike Go's `/`-joined import
/// path, which needs the `Path` kind).
///
/// [`joined_segments`] is the split half of the shared empty-component
/// decision; `php_namespace_package_name` applies [`normalize_joined`], its
/// join half, to the string it stores. Making one decision in one place is what
/// keeps the two spellings from disagreeing when malformed source puts a
/// literal `.` where a PHP identifier cannot have one (#2352).
fn php_package_fq(package_name: &str) -> FqName {
    let mut fq = FqName::new();
    for component in joined_segments(package_name, PHP_PACKAGE_SEPARATOR) {
        fq.push(segment_interner().intern(component, SegmentKind::Package));
    }
    fq
}

pub fn parse_php_file(file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
    let package_name = determine_php_package_name(tree.root_node(), source);
    let mut parsed = ParsedFile::new(package_name);
    let mut visitor = PhpVisitor {
        file,
        source,
        parsed: &mut parsed,
        source_facts: PrimarySourceFactCollector::new(source),
        properties: PhpSourcePropertyCollector::new(),
    };
    // The walk starts in the global namespace, which is what PHP has in force
    // before the file's first `namespace` declaration; every declaration takes
    // its package from the declaration that governs it rather than from the
    // file-level qualifier above.
    visitor.visit_children(tree.root_node(), &PhpScope::new(String::new(), None));
    collect_php_imported_type_names(tree.root_node(), source, &mut parsed.type_identifiers);
    parsed
}

/// The workspace-visible FQ names one PHP file imports.
///
/// PHP binds an unqualified class name written inside `namespace N;` to
/// `N\Name` by language rule, with no `use` declaration anywhere in the file.
/// A PHP file's imports are therefore not its `use` declarations alone, and a
/// reader that collects only those sees no import at all in the common
/// single-namespace library layout (#1713). This records both: the target of
/// every `use` declaration, and the type named by every type reference the
/// file spells, each resolved through the namespace and alias context in force
/// where it is written. A `use` alias wins over the namespace rule because
/// [`resolve_php_type_node`] applies aliases first, which is PHP's own
/// precedence.
///
/// The names stored are already absolute. Resolution happens here, while the
/// parser tree is present, so no reader reconstructs PHP name syntax from
/// text. That is why this family holds resolved FQ names for PHP where it
/// holds written names for Java: a Java name needs the READER's package to
/// resolve, a PHP name needs only the file it is written in.
///
/// A declaration's own name never appears: only reference positions are
/// matched. A name that no workspace file declares (`\Exception`, a `use` of a
/// vendor class) is stored and simply finds no definition when a reader looks
/// it up.
///
/// A bare function call or constant read (`helper()`, `LIMIT`) is not recorded
/// unless a `use function` / `use const` clause binds it. PHP gives those two
/// a global-namespace fallback that types do not have, so an unqualified one
/// names two candidate declarations rather than one, and this family stores a
/// resolved name per entry. The inverted usage graph already resolves that
/// pair at its own site through [`crate::aliases::resolve_php_function`].
fn collect_php_imported_type_names(root: Node<'_>, source: &str, out: &mut HashSet<String>) {
    let mut scopes = vec![(root, String::new())];
    while let Some((scope, namespace)) = scopes.pop() {
        let mut ctx = PhpFileContext {
            namespace,
            aliases: PhpUseAliases::default(),
        };
        let mut cursor = scope.walk();
        for child in scope.named_children(&mut cursor) {
            if let Some(declaration) = php_namespace_declaration(child, source) {
                match declaration.body {
                    // `namespace N { ... }` is its own scope, with its own
                    // `use` declarations.
                    Some(body) => scopes.push((body, declaration.package_name)),
                    // `namespace N;` replaces the file scope's namespace
                    // from this statement on, and starts a fresh alias set.
                    None => {
                        ctx.namespace = declaration.package_name;
                        ctx.aliases = PhpUseAliases::default();
                    }
                }
                continue;
            }
            match child.kind() {
                "namespace_use_declaration" => {
                    let Some(aliases) = php_use_aliases_from_node(child, source, &mut || true)
                    else {
                        continue;
                    };
                    // Every `use` clause binds a name to a declaration made
                    // elsewhere, whichever kind it names. A constant is stored
                    // under the module-constant identity its declaration
                    // carries, the same mapping `resolve_php_constant` applies.
                    out.extend(aliases.type_aliases.values().cloned());
                    out.extend(aliases.function_aliases.values().cloned());
                    out.extend(
                        aliases
                            .const_aliases
                            .values()
                            .map(|target| module_constant_fq(target)),
                    );
                    ctx.aliases.extend(aliases);
                }
                _ => collect_php_type_reference_names(child, source, &ctx, out),
            }
        }
    }
}

/// The types one statement subtree names in reference position.
fn collect_php_type_reference_names(
    root: Node<'_>,
    source: &str,
    ctx: &PhpFileContext,
    out: &mut HashSet<String>,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            // Parameter, return, property and `catch` types, and casts:
            // `named_type` wraps the written name in every one of them.
            "named_type" => push_php_resolved_type(node, source, ctx, out),
            // `extends`, `implements`, a class body's `use TraitName;`, and an
            // attribute name each hold a bare `name`/`qualified_name` child
            // rather than a `named_type`.
            "base_clause" | "class_interface_clause" | "use_declaration" | "attribute" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if matches!(child.kind(), "name" | "qualified_name") {
                        push_php_resolved_type(child, source, ctx, out);
                    }
                }
            }
            "object_creation_expression" => {
                if let Some(type_node) = object_creation_type(node) {
                    push_php_resolved_type(type_node, source, ctx, out);
                }
            }
            // `X::method()`, `X::$property` and `X::CONST` each name `X` as a
            // type. `self`/`static`/`parent` name no absolute type and the
            // resolver drops them.
            "scoped_call_expression"
            | "scoped_property_access_expression"
            | "class_constant_access_expression" => {
                if let Some((scope, _)) = static_member_parts(node) {
                    push_php_resolved_type(scope, source, ctx, out);
                }
            }
            "binary_expression" => {
                if let Some(type_node) = instanceof_type_node(node) {
                    push_php_resolved_type(type_node, source, ctx, out);
                }
            }
            _ => {}
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
    }
}

fn push_php_resolved_type(
    node: Node<'_>,
    source: &str,
    ctx: &PhpFileContext,
    out: &mut HashSet<String>,
) {
    if let Some(resolved) = resolve_php_type_node(node, source, ctx, || true) {
        out.insert(resolved);
    }
}

#[derive(Clone)]
struct PhpScope {
    package_name: String,
    class_unit: Option<CodeUnit>,
}

impl PhpScope {
    fn new(package_name: String, class_unit: Option<CodeUnit>) -> Self {
        Self {
            package_name,
            class_unit,
        }
    }
}

struct PhpContainer<'tree> {
    node: Node<'tree>,
    scope: PhpScope,
}

struct PhpNodeWork<'tree> {
    node: Node<'tree>,
    scope: PhpScope,
}

enum PhpWork<'tree> {
    Container(PhpContainer<'tree>),
    Node(PhpNodeWork<'tree>),
}

/// Push one work item per statement `node` holds, each carrying the package
/// that PHP has in force where that statement is written.
///
/// This is the sibling half of [`php_namespace_declaration`]: an unbraced
/// `namespace N;` has no body, so the statements it governs are its LATER
/// SIBLINGS, and it keeps governing them until the next `namespace`
/// declaration or the end of the container. Re-scoping only the
/// `namespace_definition`'s own children left every statement after a second
/// `namespace B;` holding the first namespace's package (#3104). A braced
/// `namespace N { ... }` governs its body and nothing else, so its body is
/// pushed as a container under the declared package while the running package
/// for the siblings is untouched.
///
/// The running package advances in source order, so the statements are pushed
/// in source order and the run this call appended is reversed in place: the
/// LIFO stack then pops them back into source order without a second vector.
fn push_php_child_work<'tree>(
    node: Node<'tree>,
    scope: PhpScope,
    source: &str,
    stack: &mut Vec<PhpWork<'tree>>,
) {
    let appended_from = stack.len();
    let mut package_name = scope.package_name;
    for index in 0..node.named_child_count() {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        let Some(declaration) = php_namespace_declaration(child, source) else {
            stack.push(PhpWork::Node(PhpNodeWork {
                node: child,
                scope: PhpScope::new(package_name.clone(), scope.class_unit.clone()),
            }));
            continue;
        };
        match declaration.body {
            Some(body) => stack.push(PhpWork::Container(PhpContainer {
                node: body,
                scope: PhpScope::new(declaration.package_name, scope.class_unit.clone()),
            })),
            None => package_name = declaration.package_name,
        }
    }
    stack[appended_from..].reverse();
}

struct PhpVisitor<'a> {
    file: &'a ProjectFile,
    source: &'a str,
    parsed: &'a mut ParsedFile,
    source_facts: PrimarySourceFactCollector<'a>,
    properties: PhpSourcePropertyCollector,
}

impl<'a> PhpVisitor<'a> {
    fn visit_children(&mut self, root: Node<'_>, scope: &PhpScope) {
        let grammar = tree_sitter_php::LANGUAGE_PHP.into();
        let kinds = CompiledKinds::compile(&grammar, PHP_KIND_TABLE);
        let context = PHP_STRUCTURAL_SPEC.call_site_context(root, self.source);
        let mut structural = StructuralFactCollector::new(
            &PHP_STRUCTURAL_SPEC,
            self.source,
            &context,
            ParentIndex::new(root),
            usize::MAX,
            None,
        );
        // Declaration admission remains independent from structural admission.
        // A method body or closure still contributes expression facts even
        // when its nested declarations are outside the display inventory.
        let mut declaration_work = HashMap::default();
        let mut scheduled = Vec::new();
        push_php_child_work(root, scope.clone(), self.source, &mut scheduled);
        Self::schedule_declarations(self.source, &mut declaration_work, scheduled);
        enum Frame<'tree> {
            Enter(Node<'tree>, Option<u32>),
            RestoreContext(brokk_bifrost_core::analyzer::php_facts::PhpSourceContextId),
        }
        let mut stack = vec![Frame::Enter(root, None)];
        while let Some(frame) = stack.pop() {
            let (node, enclosing) = match frame {
                Frame::Enter(node, enclosing) => (node, enclosing),
                Frame::RestoreContext(context) => {
                    self.properties.context = context;
                    continue;
                }
            };
            if node.kind() == "namespace_definition" {
                if node.child_by_field_name("body").is_some() {
                    stack.push(Frame::RestoreContext(self.properties.context));
                }
                let namespace = node
                    .child_by_field_name("name")
                    .map(|name| php_namespace_package_name(name, self.source))
                    .unwrap_or_default();
                self.properties.enter_namespace(namespace);
            }
            if node.kind() == "namespace_use_declaration" {
                let syntax = crate::imports::parse_php_import_syntax(node, self.source);
                let aliases = crate::imports::project_alias_source_facts(
                    &syntax,
                    self.properties.imports.len(),
                );
                self.properties
                    .imports
                    .extend(crate::imports::project_source_imports(
                        &syntax,
                        node,
                        self.source,
                        &mut self.source_facts,
                    ));
                self.properties.add_aliases(aliases);
            }
            if matches!(
                node.kind(),
                "include_expression"
                    | "include_once_expression"
                    | "require_expression"
                    | "require_once_expression"
            ) {
                let expression = (node.named_child_count() == 1)
                    .then(|| node.named_child(0))
                    .flatten();
                let context = self.properties.context();
                self.properties
                    .imports
                    .push(crate::imports::project_include_source_fact(
                        node,
                        expression,
                        self.source,
                        &context,
                        &mut self.source_facts,
                    ));
            }
            self.properties
                .capture(node, self.source, &mut self.source_facts);
            self.properties
                .capture_write(node, self.source, &mut self.source_facts);
            self.properties.capture_trait_use(node);
            let mut structural_parent = enclosing;
            if node.is_named()
                && let Some(kind) = kinds.kind_of(&node)
                && PHP_STRUCTURAL_SPEC.should_extract(node, kind)
            {
                let kind = PHP_STRUCTURAL_SPEC.refine_kind(
                    node,
                    kind,
                    enclosing.map(|id| structural.normalized_kind(id)),
                    self.source,
                    &context,
                );
                let id = structural
                    .enter(node, kind, enclosing, &mut self.source_facts)
                    .expect("complete PHP preparation has no structural admission limit");
                let mut sink = structural.role_sink(&mut self.source_facts);
                PHP_STRUCTURAL_SPEC.extract(node, kind, &mut sink);
                let parts = sink.into_parts();
                structural
                    .accept_roles(id, parts)
                    .expect("complete PHP preparation has no structural admission limit");
                structural_parent = Some(id);
            }
            if let Some(scope) = declaration_work.remove(&node.id()) {
                let mut scheduled = Vec::new();
                self.visit_node(node, &scope, &mut scheduled);
                Self::schedule_declarations(self.source, &mut declaration_work, scheduled);
            }
            for index in (0..node.child_count()).rev() {
                if let Some(child) = node.child(index) {
                    stack.push(Frame::Enter(child, structural_parent));
                }
            }
        }
        assert!(
            declaration_work.is_empty(),
            "all PHP declaration events were visited"
        );
        let source_facts = std::mem::replace(
            &mut self.source_facts,
            PrimarySourceFactCollector::new(self.source),
        )
        .finish();
        let imports = std::mem::take(&mut self.properties.imports);
        self.parsed.imports = imports
            .iter()
            .map(|import| import.import_info(&source_facts))
            .collect();
        let generic_imports: Vec<SourceImportId> = (0..imports.len())
            .map(|index| SourceImportId::try_from_index(index).expect("PHP import ids fit in u32"))
            .collect();
        // The store zips `parsed.imports` with the generic projection
        // positionally, so the 1:1 shape is a producer contract, not a
        // coincidence (#4288: the last filtered reinterpretation of
        // `parsed.imports` panicked the store on a trailing-comma group
        // `use`).
        assert_eq!(
            self.parsed.imports.len(),
            generic_imports.len(),
            "PHP parsed imports project the canonical source imports one to one"
        );
        let php = std::mem::take(&mut self.properties.facts);
        assert!(
            php.valid_links(&source_facts, &imports),
            "PHP source properties must have valid canonical links"
        );
        self.parsed.source_facts = Some(ParsedSourceFacts {
            cpp: None,
            php: Some(php),
            go: None,
            java: None,
            js_ts: None,
            scala: None,
            ruby: None,
            python: None,
            source_bytes: self.source.len(),
            occurrences: source_facts,
            structural: structural
                .finish(root)
                .expect("complete PHP preparation has no structural admission limit"),
            native_site_occurrences: Vec::new(),
            native_declaration_sources: Vec::new(),
            declaration_visibilities: None,
            rust_declaration_properties: Vec::new(),
            rust_modules: None,
            rust_types: Vec::new(),
            rust_items: Default::default(),
            imports,
            generic_imports,
            rust_import_contexts: Vec::new(),
        });
    }

    fn schedule_declarations(
        source: &str,
        pending: &mut HashMap<usize, PhpScope>,
        mut scheduled: Vec<PhpWork<'_>>,
    ) {
        while let Some(work) = scheduled.pop() {
            match work {
                PhpWork::Container(container) => {
                    push_php_child_work(container.node, container.scope, source, &mut scheduled);
                }
                PhpWork::Node(work) => {
                    assert!(
                        pending.insert(work.node.id(), work.scope).is_none(),
                        "one PHP node has one declaration event"
                    );
                }
            }
        }
    }

    fn link_declaration(&mut self, unit: &CodeUnit, node: Node<'_>, name: Node<'_>) {
        let declaration = self
            .properties
            .capture(node, self.source, &mut self.source_facts)
            .expect("display declaration has canonical PHP source properties");
        let name_occurrence = self.source_facts.intern_node(name);
        debug_assert_eq!(
            self.source_facts.declaration(declaration).name,
            Some(name_occurrence)
        );
        self.parsed
            .source_declaration_units
            .push((declaration, unit.clone()));
    }

    fn add_source_signature_metadata(
        &mut self,
        unit: CodeUnit,
        node: Node<'_>,
        metadata: SignatureMetadata,
    ) {
        let declaration = self.properties.declaration(node).declaration;
        self.parsed
            .add_signature_with_source_declaration_metadata(declaration, unit, metadata);
    }

    fn visit_node<'tree>(
        &mut self,
        node: Node<'tree>,
        scope: &PhpScope,
        stack: &mut Vec<PhpWork<'tree>>,
    ) {
        if php_declaration_kind(node.kind())
            && php_declaration_overlaps_parse_error(node, self.source)
        {
            return;
        }
        match node.kind() {
            // `push_php_child_work` is the only producer of node work, and it
            // resolves every `namespace_definition` into the package its
            // statements carry, so one never reaches the dispatcher.
            "namespace_definition" => unreachable!(
                "push_php_child_work consumes every namespace_definition before it is dispatched"
            ),
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => self.visit_type_declaration(node, scope, stack),
            "function_definition" => self.visit_function(node, scope),
            "method_declaration" => self.visit_method(node, scope),
            "property_declaration" => self.visit_property_declaration(node, scope),
            "const_declaration" => self.visit_const_declaration(node, scope),
            "enum_case" => self.visit_enum_case(node, scope),
            "declaration_list" | "compound_statement" => {
                stack.push(PhpWork::Container(PhpContainer {
                    node,
                    scope: PhpScope::new(scope.package_name.clone(), scope.class_unit.clone()),
                }))
            }
            "anonymous_function" | "arrow_function" => {}
            _ if scope.class_unit.is_none() && node.named_child_count() > 0 => {
                stack.push(PhpWork::Container(PhpContainer {
                    node,
                    scope: PhpScope::new(scope.package_name.clone(), None),
                }))
            }
            _ => {}
        }
    }

    fn visit_type_declaration<'tree>(
        &mut self,
        node: Node<'tree>,
        scope: &PhpScope,
        stack: &mut Vec<PhpWork<'tree>>,
    ) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = php_node_text(name_node, self.source).trim().to_string();
        if name.is_empty() {
            return;
        }

        let short_name = if let Some(parent) = &scope.class_unit {
            format!("{}${name}", parent.short_name())
        } else {
            name.clone()
        };
        // A nested type (class/interface/trait/enum inside another type) is
        // always `$`-joined in the legacy convention above; `Nested` is the tag whose
        // join IS a literal `$` regardless of the previous segment's kind. A top-level type has no parent and is a
        // plain `Type` hanging off the namespace `Package` chain.
        let fq = match &scope.class_unit {
            Some(parent) => parent
                .fq()
                .clone()
                .with_pushed(segment_interner().intern(&name, SegmentKind::Nested)),
            None => php_package_fq(&scope.package_name)
                .with_pushed(segment_interner().intern(&name, SegmentKind::Type)),
        };
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            CodeUnitType::Class,
            scope.package_name.clone(),
            short_name,
            fq,
        );
        self.link_declaration(&code_unit, node, name_node);
        self.parsed.add_code_unit_with_range(
            code_unit.clone(),
            php_declaration_range(node, self.source),
            scope.class_unit.clone(),
            None,
        );
        self.parsed
            .add_signature(code_unit.clone(), php_type_signature(node, self.source));
        self.parsed
            .set_raw_supertypes(code_unit.clone(), self.properties.raw_supertypes(node));

        if let Some(body) = php_class_body(node) {
            stack.push(PhpWork::Container(PhpContainer {
                node: body,
                scope: PhpScope::new(scope.package_name.clone(), Some(code_unit)),
            }));
        }
    }

    fn visit_function(&mut self, node: Node<'_>, scope: &PhpScope) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = php_node_text(name_node, self.source).trim().to_string();
        if name.is_empty() {
            return;
        }
        let short_name = if let Some(parent) = &scope.class_unit {
            format!("{}.{}", parent.short_name(), name)
        } else {
            name.clone()
        };
        let fq = match &scope.class_unit {
            Some(parent) => parent
                .fq()
                .clone()
                .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
            None => php_package_fq(&scope.package_name)
                .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
        };
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            CodeUnitType::Function,
            scope.package_name.clone(),
            short_name,
            fq,
        );
        self.link_declaration(&code_unit, node, name_node);
        self.parsed.add_code_unit_with_range(
            code_unit.clone(),
            php_declaration_range(node, self.source),
            scope.class_unit.clone(),
            None,
        );
        let signature = php_function_signature(node, self.source);
        self.add_source_signature_metadata(
            code_unit,
            node,
            php_signature_metadata(signature, node, self.source).with_return_type_identity(
                source_declared_type_identity(&self.properties.declaration(node).declared_type),
            ),
        );
    }

    fn visit_method(&mut self, node: Node<'_>, scope: &PhpScope) {
        self.visit_function(node, scope);
        self.visit_promoted_parameters(node, scope);
    }

    fn visit_property_declaration(&mut self, node: Node<'_>, scope: &PhpScope) {
        let Some(parent) = &scope.class_unit else {
            return;
        };
        let modifiers = php_property_prefix(node, self.source);
        let (is_static, is_readonly) = php_field_modifiers(node);
        let type_prefix = node
            .child_by_field_name("type")
            .map(|type_node| format!("{} ", php_node_text(type_node, self.source).trim()))
            .unwrap_or_default();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() != "property_element" {
                continue;
            }
            let Some(name_node) = child.child_by_field_name("name") else {
                continue;
            };
            let raw_name = php_node_text(name_node, self.source).trim().to_string();
            if raw_name.is_empty() {
                continue;
            }
            let stripped_name = raw_name.trim_start_matches('$');
            if stripped_name.is_empty() {
                continue;
            }
            let code_unit = CodeUnit::new_fq(
                self.file.clone(),
                CodeUnitType::Field,
                scope.package_name.clone(),
                format!("{}.{}", parent.short_name(), stripped_name),
                parent
                    .fq()
                    .clone()
                    .with_pushed(segment_interner().intern(stripped_name, SegmentKind::Member)),
            );
            self.link_declaration(&code_unit, child, name_node);
            self.parsed.add_code_unit_with_range(
                code_unit.clone(),
                php_declaration_range(node, self.source),
                Some(parent.clone()),
                None,
            );
            let value = child
                .child_by_field_name("default_value")
                .filter(|value| php_is_literal(*value));
            let signature = if let Some(value) = value {
                format!(
                    "{modifiers}{type_prefix}{raw_name} = {};",
                    php_node_text(value, self.source).trim()
                )
            } else {
                format!("{modifiers}{type_prefix}{raw_name};")
            };
            self.add_source_signature_metadata(
                code_unit,
                child,
                SignatureMetadata::new(signature, Vec::new())
                    .with_field_modifiers(is_static, is_readonly)
                    .with_return_type_text(php_declared_type_text(node, self.source))
                    .with_return_type_identity(source_declared_type_identity(
                        &self.properties.declaration(child).declared_type,
                    )),
            );
        }
    }

    fn visit_const_declaration(&mut self, node: Node<'_>, scope: &PhpScope) {
        let prefix = php_const_prefix(node, self.source);
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() != "const_element" {
                continue;
            }
            let Some(name_node) = php_find_named_descendant(child, "name") else {
                continue;
            };
            let name = php_node_text(name_node, self.source).trim().to_string();
            if name.is_empty() {
                continue;
            }
            let short_name = if let Some(parent) = &scope.class_unit {
                format!("{}.{}", parent.short_name(), name)
            } else {
                format!("_module_.{name}")
            };
            // Mirrors `short_name`: a class constant extends its owning type's
            // `fq`; a free (module-level) constant gets the same synthetic
            // `_module_` scope marker Go uses for package-level `var`/`const`
            // (see `GO_MODULE_SCOPE_SEGMENT` in `src/analyzer/go/mod.rs` and the
            // matching Decision Log entry) — a `Package` segment, since it is a
            // module-scope marker rather than a real type or member.
            let fq = match &scope.class_unit {
                Some(parent) => parent
                    .fq()
                    .clone()
                    .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
                None => php_package_fq(&scope.package_name)
                    .with_pushed(segment_interner().intern("_module_", SegmentKind::Package))
                    .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
            };
            let code_unit = CodeUnit::new_fq(
                self.file.clone(),
                CodeUnitType::Field,
                scope.package_name.clone(),
                short_name,
                fq,
            );
            self.link_declaration(&code_unit, child, name_node);
            self.parsed.add_code_unit_with_range(
                code_unit.clone(),
                php_declaration_range(node, self.source),
                scope.class_unit.clone(),
                None,
            );
            let value = php_const_value(child).filter(|value| php_is_literal(*value));
            let signature = if let Some(value) = value {
                format!(
                    "{prefix}{name} = {};",
                    php_node_text(value, self.source).trim()
                )
            } else {
                format!("{prefix}{name};")
            };
            self.parsed.add_signature(code_unit, signature);
        }
    }

    fn visit_enum_case(&mut self, node: Node<'_>, scope: &PhpScope) {
        let Some(parent) = &scope.class_unit else {
            return;
        };
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = php_node_text(name_node, self.source).trim().to_string();
        if name.is_empty() {
            return;
        }
        let code_unit =
            CodeUnit::new_member_field(self.file.clone(), scope.package_name.clone(), parent, name);
        self.link_declaration(&code_unit, node, name_node);
        self.parsed.add_code_unit_with_range(
            code_unit.clone(),
            php_declaration_range(node, self.source),
            Some(parent.clone()),
            None,
        );
        self.parsed.add_signature(
            code_unit,
            normalize_php_snippet(&php_node_text(node, self.source)),
        );
    }

    fn visit_promoted_parameters(&mut self, node: Node<'_>, scope: &PhpScope) {
        let Some(parent) = &scope.class_unit else {
            return;
        };
        let Some(parameters) = node.child_by_field_name("parameters") else {
            return;
        };
        let mut cursor = parameters.walk();
        for parameter in parameters.named_children(&mut cursor) {
            if parameter.kind() != "property_promotion_parameter" {
                continue;
            }
            let Some(name_node) = parameter.child_by_field_name("name") else {
                continue;
            };
            let raw_name = php_node_text(name_node, self.source).trim().to_string();
            if raw_name.is_empty() {
                continue;
            }
            let stripped_name = raw_name.trim_start_matches('$');
            if stripped_name.is_empty() {
                continue;
            }
            let code_unit = CodeUnit::new_fq(
                self.file.clone(),
                CodeUnitType::Field,
                scope.package_name.clone(),
                format!("{}.{}", parent.short_name(), stripped_name),
                parent
                    .fq()
                    .clone()
                    .with_pushed(segment_interner().intern(stripped_name, SegmentKind::Member)),
            );
            self.link_declaration(&code_unit, parameter, name_node);
            self.parsed.add_code_unit_with_range(
                code_unit.clone(),
                php_declaration_range(parameter, self.source),
                Some(parent.clone()),
                None,
            );
            let (is_static, is_readonly) = php_field_modifiers(parameter);
            let signature = format!(
                "{};",
                normalize_php_snippet(&php_node_text(parameter, self.source)).trim_end_matches(',')
            );
            self.add_source_signature_metadata(
                code_unit,
                parameter,
                SignatureMetadata::new(signature, Vec::new())
                    .with_field_modifiers(is_static, is_readonly)
                    .with_return_type_text(php_declared_type_text(parameter, self.source))
                    .with_return_type_identity(source_declared_type_identity(
                        &self.properties.declaration(parameter).declared_type,
                    )),
            );
        }
    }
}

/// What one `namespace` declaration says, read off the grammar's two fields.
struct PhpNamespaceDeclaration<'tree> {
    /// The `.`-joined package the declaration names. `namespace { ... }` and
    /// the recovery shapes that lose the name both declare the global
    /// namespace, which is the empty package.
    package_name: String,
    /// The `compound_statement` of a braced `namespace N { ... }`. `None` is
    /// the unbraced `namespace N;`, whose statements are its later siblings.
    body: Option<Node<'tree>>,
}

/// Read `node` as a `namespace` declaration, or `None` when it is not one.
///
/// This is the single place that decides which of PHP's two namespace forms a
/// node is and which package it names, so the file-level qualifier, the
/// declaration walk's scoping and the imported-type walk cannot disagree about
/// where a namespace starts and stops.
fn php_namespace_declaration<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<PhpNamespaceDeclaration<'tree>> {
    if node.kind() != "namespace_definition" {
        return None;
    }
    Some(PhpNamespaceDeclaration {
        package_name: node
            .child_by_field_name("name")
            .map(|name_node| php_namespace_package_name(name_node, source))
            .unwrap_or_default(),
        body: node.child_by_field_name("body"),
    })
}

/// The one package a file writes for itself, or the empty package when it
/// writes more than one.
///
/// `ParsedFile::package_name` is the file-level qualifier every
/// namespace-per-file query prefers over the per-declaration answer, so it may
/// only be non-empty when the whole file agrees on it. Returning the file's
/// FIRST namespace gave a two-namespace file a qualifier that most of its
/// declarations do not carry (#3104); an empty qualifier hands the question to
/// `file_namespace_from_top_level_declarations`, which then answers with the
/// namespace of the first top-level declaration in source order.
fn determine_php_package_name(root: Node<'_>, source: &str) -> String {
    let mut declared: Option<String> = None;
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let Some(declaration) = php_namespace_declaration(child, source) else {
            continue;
        };
        match &declared {
            Some(existing) if *existing == declaration.package_name => {}
            Some(_) => return String::new(),
            None => declared = Some(declaration.package_name),
        }
    }
    declared.unwrap_or_default()
}

/// The `.`-joined package path a `namespace_definition` declares. A leading
/// `\` in the name text is tree-sitter recovering a namespace-RELATIVE name
/// reference (`namespace\Foo::CLASS;`) as a namespace definition: the marker
/// is an anonymous child token of the name node, so drop that token's range
/// rather than stripping text. Keeping it turned the package into `.Foo`
/// while the FqName bridge drops empty components, desyncing the
/// package/short boundary assert for every unit in the file (phan's
/// tests/files/src/0019_noop.php, #2413).
///
/// The `\` -> `.` mapping then goes through [`normalize_joined`], the same
/// decision about empty components that [`php_package_fq`] makes when it splits
/// this string back apart. A PHP identifier cannot contain a literal `.`, so a
/// well-formed namespace passes through untouched; malformed source can put one
/// there anyway. PHP_CodeSniffer's `namespace MyStandard\.hidden;` fixture --
/// which documents its own parse error -- mapped to `MyStandard..hidden`, whose
/// empty middle component the fq dropped and the stored package kept (#2352).
fn php_namespace_package_name(name_node: Node<'_>, source: &str) -> String {
    let start = name_node
        .child(0)
        .filter(|child| !child.is_named() && child.kind() == "\\")
        .map_or(name_node.start_byte(), |marker| marker.end_byte());
    let dotted = source
        .get(start..name_node.end_byte())
        .expect("namespace name node covers one source range")
        .replace('\\', PHP_PACKAGE_SEPARATOR);
    normalize_joined(&dotted, PHP_PACKAGE_SEPARATOR).into_owned()
}

fn php_class_body(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("body").or_else(|| {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|child| child.kind() == "declaration_list")
    })
}

fn php_type_signature(node: Node<'_>, source: &str) -> String {
    let declaration_text = php_raw_text_with_attributes(node, source);
    let trimmed = normalize_php_snippet(&declaration_text);
    let Some((head, _)) = trimmed.split_once('{') else {
        return trimmed.to_string();
    };
    format!("{} {{", head.trim_end())
}

fn php_function_signature(node: Node<'_>, source: &str) -> String {
    let declaration_range = php_declaration_range(node, source);
    if let Some(body) = node.child_by_field_name("body") {
        let header =
            normalize_php_snippet(&source[declaration_range.start_byte..body.start_byte()]);
        format!("{header} {{ ... }}")
    } else {
        php_text_with_attributes(node, source).trim().to_string()
    }
}

/// The one place PHP builds callable signature metadata, so no declaration
/// path can record parameter labels and forget the modifier facts that make
/// the callable keyable for procedure-summary binding (#2912):
/// `receiver_contract_of` refuses to answer for a callable whose adapter never
/// inspected modifiers.
///
/// PHP has no constructor declaration shape; `__construct` is an ordinary
/// `method_declaration` and stays an instance member here. Visibility stays
/// `Unknown`, matching the TypeScript (#2597) and Rust (#2589) adapters.
/// tree-sitter-php does publish `visibility_modifier` as its own node, but
/// nothing on the summary-binding path reads visibility, and recording it
/// would change the RQL `visibility` property for every PHP callable. That is
/// its own decision, not a side effect of this one.
fn php_signature_metadata(signature: String, node: Node<'_>, source: &str) -> SignatureMetadata {
    let parameters = php_parameter_metadata(&signature, node, source);
    SignatureMetadata::new(signature, parameters)
        .with_return_type_text(php_declared_type_text(node, source))
        .with_callable_modifiers(
            php_callable_is_static(node),
            false,
            DeclaredVisibility::Unknown,
        )
}

/// The callable's parameter labels, positioned inside the rendered
/// `signature`, mapped from grammar-selected name ranges through the same
/// whitespace normalization as the header. Empty without a parameter list.
fn php_parameter_metadata(signature: &str, node: Node<'_>, source: &str) -> Vec<ParameterMetadata> {
    let Some(parameters_node) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let declaration_start = php_declaration_range(node, source).start_byte;
    php_parameter_label_nodes(parameters_node)
        .into_iter()
        .map(|label_node| {
            let label = php_node_text(label_node, source);
            let end_byte =
                normalize_php_snippet(&source[declaration_start..label_node.end_byte()]).len();
            let start_byte = end_byte - label.len();
            assert_eq!(signature.get(start_byte..end_byte), Some(label.as_str()));
            ParameterMetadata::new(label, start_byte, end_byte)
        })
        .collect()
}

/// Whether this callable binds no `$this`, in the sense the receiver contract
/// asks about.
///
/// Only a `method_declaration` can bind a class receiver, and it does not when
/// it declares the `static` modifier, which tree-sitter-php publishes as a
/// `static_modifier` child of the declaration. Reading that child answers the
/// question the rendered header only approximates: the keyword could equally
/// appear inside an attribute argument or a parameter default. A
/// `function_definition` is reached through its own name, so nothing has to be
/// bound in receiver position and it is static in the same sense.
fn php_callable_is_static(node: Node<'_>) -> bool {
    debug_assert!(
        matches!(node.kind(), "function_definition" | "method_declaration"),
        "PHP callable signature metadata is built for function_definition and method_declaration, not {}",
        node.kind()
    );
    if node.kind() != "method_declaration" {
        return true;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| child.kind() == "static_modifier")
}

fn php_declared_type_text(node: Node<'_>, source: &str) -> Option<String> {
    php_declared_type_node(node)
        .map(|type_node| php_node_text(type_node, source).trim().to_string())
        .filter(|text| !text.is_empty())
}

/// Persist the one nominal PHP type named by this declaration as a canonical,
/// absolute component path. Alias and namespace resolution happen while the
/// parser tree is present, so readers of this nominal case never reconstruct
/// PHP type syntax from signature text.
fn source_declared_type_identity(ty: &PhpDeclaredSourceType) -> Option<StructuredTypeIdentity> {
    let PhpDeclaredSourceType::Nominal(arms) = ty else {
        return None;
    };
    let [resolved] = arms.as_slice() else {
        return None;
    };
    let path = joined_segments(resolved, PHP_PACKAGE_SEPARATOR)
        .map(str::to_string)
        .collect::<Vec<_>>();
    let name = StructuredTypeName::new(path, Vec::new(), true)?;
    let mut builder = StructuredTypeIdentityBuilder::default();
    let root = builder.named(name)?;
    builder.finish(root)
}

pub fn php_declared_type_node(node: Node<'_>) -> Option<Node<'_>> {
    let field_name = match node.kind() {
        "function_definition" | "method_declaration" => "return_type",
        "property_declaration" | "property_promotion_parameter" => "type",
        _ => return None,
    };
    node.child_by_field_name(field_name)
}

fn php_parameter_label_nodes(parameters_node: Node<'_>) -> Vec<Node<'_>> {
    let mut labels = Vec::new();
    let mut cursor = parameters_node.walk();
    for child in parameters_node.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "simple_parameter"
                | "optional_parameter"
                | "variadic_parameter"
                | "property_promotion_parameter"
        ) && let Some(name_node) = child.child_by_field_name("name")
        {
            labels.push(name_node);
        }
    }
    labels
}

// Shared field finality means a write-once value (like C# readonly), not
// PHP's final override restriction. A readonly class makes all its properties
// readonly, including constructor-promoted properties without that modifier.
fn php_field_modifiers(node: Node<'_>) -> (bool, bool) {
    let is_static = has_child_of_kind(node, "static_modifier");
    let mut is_readonly = has_child_of_kind(node, "readonly_modifier");
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if matches!(parent.kind(), "class_declaration" | "anonymous_class") {
            is_readonly |= has_child_of_kind(parent, "readonly_modifier");
            break;
        }
        ancestor = parent.parent();
    }
    (is_static, is_readonly)
}

fn php_property_prefix(node: Node<'_>, source: &str) -> String {
    let parts = php_attribute_modifier_parts(node, source);
    if parts.is_empty() {
        String::new()
    } else {
        format!("{} ", parts.join(" "))
    }
}

fn php_const_prefix(node: Node<'_>, source: &str) -> String {
    let mut parts = php_attribute_modifier_parts(node, source);
    parts.push("const".to_string());
    format!("{} ", parts.join(" "))
}

fn php_attribute_modifier_parts(node: Node<'_>, source: &str) -> Vec<String> {
    let mut parts = php_attribute_lines(node, source);
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "visibility_modifier"
            | "static_modifier"
            | "readonly_modifier"
            | "abstract_modifier"
            | "final_modifier" => parts.push(php_node_text(child, source).trim().to_string()),
            _ => {}
        }
    }
    parts
}

fn php_attribute_lines(node: Node<'_>, source: &str) -> Vec<String> {
    node.child_by_field_name("attributes")
        .map(|attributes| normalize_php_snippet(&php_node_text(attributes, source)))
        .into_iter()
        .collect()
}

fn php_text_with_attributes(node: Node<'_>, source: &str) -> String {
    normalize_php_snippet(&php_raw_text_with_attributes(node, source))
}

fn php_raw_text_with_attributes(node: Node<'_>, source: &str) -> String {
    let range = php_declaration_range(node, source);
    source[range.start_byte..range.end_byte].to_string()
}

/// Declaration ranges include attributes: the grammar attaches the attribute
/// list as a child of its declaration. Keep every conditional occurrence (#3292).
fn php_declaration_range(node: Node<'_>, _source: &str) -> Range {
    php_range(
        node.start_byte(),
        node.start_position(),
        node.end_byte(),
        node.end_position(),
    )
}

/// Whether publishing this declaration would make parser recovery look like
/// authoritative structure.
///
/// Tree-sitter keeps useful siblings around a damaged declaration, so a parse
/// error elsewhere in the file does not invalidate every fact in that file.
/// An error inside the declaration itself is different: its recorded range
/// overlaps recovery, and its member ownership can be a consequence of that
/// recovery. Attached attributes are part of the declaration range as well,
/// so they participate in the same gate.
fn php_declaration_overlaps_parse_error(node: Node<'_>, source: &str) -> bool {
    if node.is_error() || node.is_missing() {
        return true;
    }

    if php_type_declaration_kind(node.kind()) {
        let Some(body) = node.child_by_field_name("body") else {
            return true;
        };
        if body.is_error() || body.is_missing() {
            return true;
        }
        for index in 0..body.child_count() {
            if body.child(index).is_some_and(|child| child.is_missing()) {
                return true;
            }
        }

        // A type declaration owns nested declaration bodies. Recovery in one
        // method must not erase the type and every clean sibling before those
        // nested declarations can be judged independently (#3167). Inspect
        // the type header and attributes, but stop at the required body node.
        let mut stack = vec![node];
        while let Some(current) = stack.pop() {
            for index in (0..current.child_count()).rev() {
                let Some(child) = current.child(index) else {
                    continue;
                };
                if child.id() == body.id() {
                    continue;
                }
                if child.is_error() || child.is_missing() {
                    return true;
                }
                if child.has_error() {
                    stack.push(child);
                }
            }
        }
    } else if node.has_error() {
        return true;
    }

    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if parent.is_error() || parent.is_missing() {
            return true;
        }
        ancestor = parent.parent();
    }

    let mut current = node;
    while let Some(previous) = current.prev_named_sibling() {
        if previous.kind() != "attribute_list" {
            break;
        }
        let gap = &source[previous.end_byte()..current.start_byte()];
        if !gap.trim().is_empty() {
            break;
        }
        if previous.has_error() || previous.is_error() || previous.is_missing() {
            return true;
        }
        current = previous;
    }
    false
}

fn php_type_declaration_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration" | "interface_declaration" | "trait_declaration" | "enum_declaration"
    )
}

fn php_declaration_kind(kind: &str) -> bool {
    php_type_declaration_kind(kind)
        || matches!(
            kind,
            "function_definition"
                | "method_declaration"
                | "property_declaration"
                | "const_declaration"
                | "enum_case"
        )
}

fn php_is_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "integer"
            | "float"
            | "string"
            | "encapsed_string"
            | "string_value"
            | "boolean"
            | "boolean_literal"
            | "null"
            | "null_literal"
    )
}

fn php_node_text(node: Node<'_>, source: &str) -> String {
    brokk_bifrost_core::analyzer::common::try_node_source_text(node, source)
        .expect("PHP declaration nodes must point into UTF-8 source")
        .to_owned()
}

fn php_const_value(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("value").or_else(|| {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .filter(|child| child.kind() != "name")
            .find(|child| child.kind() != "comment")
    })
}

fn php_find_named_descendant<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(node, kind)
}

/// Trim every line and drop the empty ones. Only ASCII whitespace goes: PHP
/// admits Unicode whitespace in a name.
fn normalize_php_snippet(snippet: &str) -> String {
    snippet
        .lines()
        .map(str::trim_ascii)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn php_range(start_byte: usize, start: Point, end_byte: usize, end: Point) -> Range {
    Range {
        start_byte,
        end_byte,
        start_line: start.row + 1,
        end_line: end.row + 1,
    }
}

#[cfg(test)]
mod callable_modifier_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    /// The PHP half of #2912. A `function_definition` at namespace scope binds
    /// no receiver, a `method_declaration` binds one unless it declares
    /// `static`, and every callable states that the walk read its modifiers.
    /// An abstract method and an interface method are included because both
    /// are body-less `method_declaration` nodes that the same walk must key.
    #[test]
    #[hardwon("#2912: PHP callable receiver metadata was missing, preventing procedure keys")]
    fn callable_metadata_records_php_static_structurally() {
        let source = "<?php\nnamespace App;\n\nfunction free(string $value): string { return $value; }\n\nabstract class Widget {\n    public function __construct(string $spec) {}\n    public static function build(string $spec): Widget { return new Widget($spec); }\n    public function render(string $target): string { return $target; }\n    abstract protected function measure(string $target): int;\n    private static function reset(): void {}\n}\n\ninterface Renders {\n    public function paint(string $target): string;\n}\n";
        let file = ProjectFile::new(std::env::temp_dir(), "widget.php");
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("PHP parser language");
        let tree = parser.parse(source, None).expect("parse PHP fixture");
        let parsed = parse_php_file(&file, source, &tree);

        let modifiers = |fq_name: &str| {
            let metadata = parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.fq_name() == fq_name)
                .and_then(|(_, metadata)| metadata.first())
                .unwrap_or_else(|| {
                    panic!(
                        "missing PHP callable {fq_name}; recorded {:?}",
                        parsed
                            .signature_metadata
                            .keys()
                            .map(CodeUnit::fq_name)
                            .collect::<Vec<_>>()
                    )
                });
            assert!(
                metadata.callable_modifiers_recorded(),
                "{fq_name} must record that the walk read its modifiers"
            );
            (
                metadata.callable_is_static(),
                metadata.callable_is_constructor(),
                metadata.parameters().len(),
            )
        };

        assert_eq!(modifiers("App.free"), (true, false, 1));
        assert_eq!(modifiers("App.Widget.__construct"), (false, false, 1));
        assert_eq!(modifiers("App.Widget.build"), (true, false, 1));
        assert_eq!(modifiers("App.Widget.render"), (false, false, 1));
        assert_eq!(modifiers("App.Widget.measure"), (false, false, 1));
        assert_eq!(modifiers("App.Widget.reset"), (true, false, 0));
        assert_eq!(modifiers("App.Renders.paint"), (false, false, 1));
    }

    #[test]
    #[hardwon("#22745: a parameter name that ends in Unicode white space panicked the parse")]
    fn parameter_labels_keep_unicode_white_space() {
        let source = "<?php function sink($name\u{2028}, $\u{2028}) {}";
        let file = ProjectFile::new(std::env::temp_dir(), "sink.php");
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("PHP parser language");
        let tree = parser.parse(source, None).expect("parse PHP fixture");
        let parsed = parse_php_file(&file, source, &tree);
        let metadata = parsed
            .signature_metadata
            .values()
            .flatten()
            .next()
            .expect("sink signature");
        let labels = metadata
            .parameters()
            .iter()
            .map(|parameter| parameter.label())
            .collect::<Vec<_>>();
        assert_eq!(labels, ["$name\u{2028}", "$\u{2028}"]);
    }
}

#[cfg(test)]
mod imported_type_name_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    fn imported_names(source: &str) -> Vec<String> {
        let file = ProjectFile::new(std::env::temp_dir(), "collector.php");
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("PHP parser language");
        let tree = parser.parse(source, None).expect("parse PHP fixture");
        let parsed = parse_php_file(&file, source, &tree);
        let mut names: Vec<String> = parsed.type_identifiers.into_iter().collect();
        names.sort();
        names
    }

    /// #1713: an unqualified name inside `namespace N;` binds to `N\Name` with
    /// no `use` declaration, so every reference position resolves against the
    /// file's own namespace. A `use` alias overrides that, an absolute `\Name`
    /// escapes it, and the file's own declaration is not an import.
    #[test]
    #[hardwon("#1713: same-namespace PHP references produced no import edges")]
    fn same_namespace_references_resolve_without_a_use_declaration() {
        let names = imported_names(
            "<?php\nnamespace FastRoute;\n\nuse Other\\Helper as Aid;\n\nclass Collector extends Base implements Marker {\n    use Mixin;\n\n    private DataGenerator $generator;\n\n    public function build(RouteParser $parser): Result {\n        $made = new Handler();\n        Aid::make();\n        Settings::LIMIT;\n        if ($made instanceof Guard) {\n            return $made;\n        }\n        try {\n            return $parser;\n        } catch (\\RuntimeException $error) {\n            throw $error;\n        }\n    }\n}\n",
        );

        assert_eq!(
            names,
            vec![
                "FastRoute.Base".to_string(),
                "FastRoute.DataGenerator".to_string(),
                "FastRoute.Guard".to_string(),
                "FastRoute.Handler".to_string(),
                "FastRoute.Marker".to_string(),
                "FastRoute.Mixin".to_string(),
                "FastRoute.Result".to_string(),
                "FastRoute.RouteParser".to_string(),
                "FastRoute.Settings".to_string(),
                "Other.Helper".to_string(),
                "RuntimeException".to_string(),
            ]
        );
    }

    /// A `use` alias wins over the namespace rule, which is PHP's own
    /// precedence: the file names `RouteParser`, and the name it binds is the
    /// aliased one, not the same-namespace one.
    #[test]
    #[hardwon("#1713: a use alias failed to override the current namespace")]
    fn a_use_alias_shadows_the_same_namespace_name() {
        let names = imported_names(
            "<?php\nnamespace FastRoute;\n\nuse Other\\RouteParser;\n\nclass Collector {\n    public function build(RouteParser $parser): void {}\n}\n",
        );

        assert_eq!(names, vec!["Other.RouteParser".to_string()]);
    }

    /// A `use function` / `use const` clause names a declaration made in
    /// another file exactly as a class `use` does. A constant is stored under
    /// the module-constant identity its declaration carries.
    #[test]
    #[hardwon("#1713: function and constant use clauses were absent from import facts")]
    fn function_and_constant_use_clauses_are_imports() {
        let names = imported_names(
            "<?php\nnamespace FastRoute;\n\nuse function Other\\render;\nuse const Other\\LIMIT;\n\nclass Collector {}\n",
        );

        assert_eq!(
            names,
            vec![
                "Other._module_.LIMIT".to_string(),
                "Other.render".to_string()
            ]
        );
    }

    /// Each `namespace N { ... }` block carries its own namespace and its own
    /// aliases, so a bare name resolves against the block it is written in.
    #[test]
    #[hardwon("#1713: references leaked across braced namespace blocks")]
    fn scoped_namespace_blocks_resolve_against_their_own_namespace() {
        let names = imported_names(
            "<?php\nnamespace First {\n    class One {\n        public function run(Shared $value): void {}\n    }\n}\nnamespace Second {\n    class Two {\n        public function run(Shared $value): void {}\n    }\n}\n",
        );

        assert_eq!(
            names,
            vec!["First.Shared".to_string(), "Second.Shared".to_string()]
        );
    }
}

#[cfg(test)]
mod include_import_grammar_tests {
    use tree_sitter::Parser;

    #[test]
    fn each_php_include_form_has_one_named_expression_child() {
        let source =
            "<?php include 'a.php'; include_once 'b.php'; require 'c.php'; require_once 'd.php';";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("PHP parser language");
        let tree = parser.parse(source, None).expect("parse PHP fixture");
        let expected = [
            "include_expression",
            "include_once_expression",
            "require_expression",
            "require_once_expression",
        ];
        let mut found = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if expected.contains(&node.kind()) {
                found.push(node.kind());
                assert_eq!(
                    node.named_child_count(),
                    1,
                    "{} has one expression",
                    node.kind()
                );
            }
            for index in 0..node.child_count() {
                if let Some(child) = node.child(index) {
                    stack.push(child);
                }
            }
        }
        found.sort_unstable();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        assert_eq!(found, expected);
    }
}

#[cfg(test)]
mod source_fact_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::php_facts::{PhpDeclarationKind, PhpFieldWriteKind};
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
    use std::path::PathBuf;

    fn parsed(source: &str) -> ParsedFile {
        let tree = crate::aliases::parse_php_tree(source).expect("PHP source parses");
        let file = ProjectFile::new(std::env::temp_dir(), PathBuf::from("m4-php.php"));
        parse_php_file(&file, source, &tree)
    }

    #[test]
    fn primary_php_facts_share_declaration_and_structural_identity() {
        let source = r#"<?php
namespace App;
use Vendor\{Value as V, Other};
class Holder {
    public V $first, $second;
    public function __construct(public V $promoted) {
        $this->first = new V();
        $callback = function () { return new Other(); };
    }
}
"#;
        let parsed = parsed(source);
        let source_facts = parsed.source_facts.as_ref().unwrap();
        let php = source_facts.php.as_ref().unwrap();
        assert!(php.valid_links(&source_facts.occurrences, &source_facts.imports));
        assert_eq!(source_facts.imports.len(), 2);
        assert_eq!(parsed.imports.len(), 2);
        let properties = php
            .declarations
            .iter()
            .filter(|declaration| declaration.kind == PhpDeclarationKind::Property)
            .collect::<Vec<_>>();
        assert_eq!(properties.len(), 2);
        assert_ne!(properties[0].declaration, properties[1].declaration);
        for declaration in &php.declarations {
            if matches!(
                declaration.kind,
                PhpDeclarationKind::Property | PhpDeclarationKind::PromotedProperty
            ) {
                assert_eq!(
                    declaration.declared_type,
                    PhpDeclaredSourceType::Nominal(vec!["Vendor.Value".to_owned()])
                );
            }
        }
        for node in source_facts
            .structural
            .nodes()
            .iter()
            .filter(|node| matches!(node.kind, NormalizedKind::Class | NormalizedKind::Method))
        {
            assert!(parsed.source_declaration_units.iter().any(|(id, _)| {
                source_facts.occurrences.declaration(*id).occurrence == node.occurrence
            }));
        }
        assert!(
            source_facts
                .structural
                .nodes()
                .iter()
                .any(|node| node.kind == NormalizedKind::Lambda)
        );
        assert_eq!(
            source_facts
                .structural
                .nodes()
                .iter()
                .filter(|node| node.kind == NormalizedKind::Call)
                .count(),
            2
        );
        assert_eq!(php.writes.len(), 1);
        assert_eq!(php.writes[0].kind, PhpFieldWriteKind::Instance);
        assert!(php.writes[0].directly_in_constructor);
        assert_eq!(
            php.writes[0].value_type,
            PhpDeclaredSourceType::Nominal(vec!["Vendor.Value".to_owned()])
        );
    }

    #[test]
    fn primary_php_contexts_and_doc_types_keep_namespace_boundaries() {
        let parsed = parsed(
            r#"<?php
namespace One { use First\Value as V; /** @return V */ function first() {} }
namespace Two { use Second\Value as V; /** @return V */ function second() {} }
"#,
        );
        let source = parsed.source_facts.as_ref().unwrap();
        let facts = source.php.as_ref().unwrap();
        let functions = facts
            .declarations
            .iter()
            .filter(|declaration| declaration.kind == PhpDeclarationKind::Function)
            .collect::<Vec<_>>();
        assert_eq!(functions.len(), 2);
        assert_eq!(
            functions[0].doc_nominal_type.as_deref(),
            Some("First.Value")
        );
        assert_eq!(
            functions[1].doc_nominal_type.as_deref(),
            Some("Second.Value")
        );
        assert_ne!(functions[0].context, functions[1].context);
    }

    #[test]
    fn primary_php_keeps_source_only_nested_declarations_and_conflicting_writes() {
        let mut parsed = parsed(
            r#"<?php
class Value {}
class Holder {
    public $value;
    function __construct() { $this->value = new Value(); }
    function replace() { $this->value = unknown(); function hidden(): Value {} }
}
"#,
        );
        let units = parsed.take_declarations();
        assert!(!units.iter().any(|unit| unit.identifier() == "hidden"));
        let source = parsed.source_facts.as_ref().unwrap();
        let facts = source.php.as_ref().unwrap();
        assert!(
            facts
                .declarations
                .iter()
                .any(|declaration| declaration.kind == PhpDeclarationKind::Function)
        );
        assert_eq!(facts.writes.len(), 2);
        assert!(
            facts
                .writes
                .iter()
                .any(|write| !write.directly_in_constructor)
        );
        assert!(
            facts
                .writes
                .iter()
                .any(|write| write.value_type == PhpDeclaredSourceType::Unknown)
        );
    }
    #[test]
    fn primary_php_malformed_imports_preserve_structural_and_source_publication() {
        for source in [
            "<?php use ; class C {}",
            "<?php use Vendor\\Thing as ;",
            "<?php use Vendor\\{A, B,};",
            "<?php class { function broken( {}",
            "<html>Hi</html><?php use Vendor\\Thing; ?>tail",
        ] {
            let parsed = parsed(source);
            let source_facts = parsed.source_facts.as_ref().unwrap();
            assert!(
                source_facts
                    .php
                    .as_ref()
                    .unwrap()
                    .valid_links(&source_facts.occurrences, &source_facts.imports)
            );
            // #4288: the store zips the generic import list with the canonical
            // source imports by ordinal, so recovery shapes (a trailing-comma
            // group inserts a phantom clause with an empty name) must not
            // desync the two projections.
            assert_eq!(parsed.imports.len(), source_facts.imports.len());
            assert_eq!(parsed.imports.len(), source_facts.generic_imports.len());
        }
    }
}

#[cfg(test)]
mod declaration_regression_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn parsed(source: &str) -> ParsedFile {
        let tree = crate::aliases::parse_php_tree(source).unwrap();
        parse_php_file(
            &ProjectFile::new(std::env::temp_dir(), "qs9-a.php"),
            source,
            &tree,
        )
    }

    #[test]
    #[hardwon(
        "847cee536608: quicksilver round 9 on brokk-bifrost-php: declaration child attributes were omitted from property signatures"
    )]
    fn attributes_are_declaration_children() {
        let source =
            "<?php class C { #[Marker] #[Other] public int $x; #[Marker] public const Y = 2; }";
        let tree = crate::aliases::parse_php_tree(source).unwrap();
        for kind in ["property_declaration", "const_declaration"] {
            let node = php_find_named_descendant(tree.root_node(), kind).unwrap();
            let attributes = node.child_by_field_name("attributes").unwrap();
            assert_eq!(attributes.kind(), "attribute_list");
            assert!(!php_attribute_lines(node, source).is_empty());
        }
        let parsed = parsed(source);
        let signatures: Vec<_> = parsed
            .signatures
            .iter()
            .flat_map(|(u, texts)| {
                texts
                    .iter()
                    .map(move |text| (u.identifier().to_string(), text.clone()))
            })
            .collect();
        assert!(
            signatures
                .iter()
                .any(|(name, text)| name == "x" && text.contains("#[Marker] #[Other]")),
            "{signatures:?}"
        );
        assert!(
            signatures
                .iter()
                .any(|(name, text)| name == "Y" && text.contains("#[Marker]")),
            "{signatures:?}"
        );
    }

    #[test]
    #[hardwon(
        "847cee536608: quicksilver round 9 on brokk-bifrost-php: parameter label spans matched earlier string defaults"
    )]
    fn parameter_ranges_follow_name_nodes() {
        let source = "<?php function f($a = '$b', $b = null) {}";
        let parsed = parsed(source);
        let metadata = parsed
            .signature_metadata
            .values()
            .next()
            .unwrap()
            .first()
            .unwrap();
        let b = &metadata.parameters()[1];
        assert_eq!(b.label(), "$b");
        assert_eq!(b.start_byte(), "function f($a = '$b', ".len());
    }
}

#[cfg(test)]
mod declaration_publication_tests {
    use super::*;

    // The parser/producer boundary must agree about declaration admission,
    // namespaces, modifiers and dependency identities. Expected spellings are
    // enumerated independently of resolver construction.
    #[test]
    fn grammar_declaration_publication_table() {
        let source = r#"<?php
namespace N;
const X = 1;
#[\Vendor\Marker]
class C extends \Vendor\Base implements \Vendor\Contract {
    use \Vendor\Mixin;
    public readonly int $id;
    public static int $count = 0;
    public const Y = 2;
}
interface I {
    public function render(
        string $value
    ): void;
}
enum Good { case A; }
"#;
        let tree = crate::aliases::parse_php_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        for (container, target) in [
            ("base_clause", "\\Vendor\\Base"),
            ("class_interface_clause", "\\Vendor\\Contract"),
            ("use_declaration", "\\Vendor\\Mixin"),
            ("attribute", "\\Vendor\\Marker"),
        ] {
            let node = php_find_named_descendant(tree.root_node(), container).unwrap();
            let name = node.named_child(0).unwrap();
            assert_eq!(name.kind(), "qualified_name", "{container}");
            assert_eq!(php_node_text(name, source), target);
        }
        let constant = php_find_named_descendant(tree.root_node(), "const_element").unwrap();
        let name = constant.named_child(0).unwrap();
        assert_eq!(name.kind(), "name");
        assert_eq!(php_node_text(name, source), "X");
        for modifier in ["readonly_modifier", "static_modifier"] {
            let node = php_find_named_descendant(tree.root_node(), modifier).unwrap();
            assert_eq!(node.parent().unwrap().kind(), "property_declaration");
        }
        let file = ProjectFile::new(std::env::temp_dir(), "qs9-publication.php");
        let parsed = parse_php_file(&file, source, &tree);
        for dependency in [
            "Vendor.Marker",
            "Vendor.Base",
            "Vendor.Contract",
            "Vendor.Mixin",
        ] {
            assert!(
                parsed.type_identifiers.contains(dependency),
                "{dependency}: {:?}",
                parsed.type_identifiers
            );
        }
        for (fq, expected) in [
            ("N._module_.X", "const X = 1;"),
            ("N.C.Y", "public const Y = 2;"),
            ("N.C.id", "public readonly int $id;"),
            ("N.C.count", "public static int $count = 0;"),
            (
                "N.I.render",
                "public function render(\nstring $value\n): void;",
            ),
        ] {
            let signatures = parsed
                .signatures
                .iter()
                .find(|(unit, _)| unit.fq_name() == fq)
                .unwrap_or_else(|| panic!("missing {fq}: {:?}", parsed.signatures));
            assert_eq!(signatures.1, &[expected.to_string()], "{fq}");
        }
        for source in [
            "<?php namespace A; class First {} namespace B; class Second {}",
            "<?php namespace A { class First {} } namespace B { class Second {} }",
        ] {
            let tree = crate::aliases::parse_php_tree(source).unwrap();
            let parsed = parse_php_file(&file, source, &tree);
            assert_eq!(parsed.package_name, "");
            let units: Vec<_> = parsed.ranges.keys().map(CodeUnit::fq_name).collect();
            assert!(
                units.contains(&"A.First".to_string()) && units.contains(&"B.Second".to_string()),
                "{units:?}"
            );
        }
        // Missing outer delimiters withhold the recovered enum; a complete
        // control proves this is admission rather than missing enum support.
        for (source, admitted) in [
            ("<?php enum Good { case A; }", true),
            ("<?php enum Broken { case A;", false),
        ] {
            let tree = crate::aliases::parse_php_tree(source).unwrap();
            let parsed = parse_php_file(&file, source, &tree);
            assert_eq!(
                parsed.ranges.keys().any(CodeUnit::is_class),
                admitted,
                "{source}"
            );
        }
    }
}

#[cfg(test)]
mod field_modifier_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "847cee536608: quicksilver round 9 on brokk-bifrost-php: static property metadata was published as instance metadata"
    )]
    fn property_modifiers_have_ast_semantics() {
        let source = r#"<?php
class C {
    public static ?C $shared = null;
    public string $ordinary = 'static readonly';
    public readonly C $once;
    public function __construct(public C $promoted, public readonly C $promotedOnce) {}
}
readonly class R {
    public C $implicit;
    public function __construct(public C $promotedImplicit) {}
}
"#;
        let tree = crate::aliases::parse_php_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        let file = ProjectFile::new(std::env::temp_dir(), "qs9-field-modifiers.php");
        let parsed = parse_php_file(&file, source, &tree);
        let property = php_find_named_descendant(tree.root_node(), "property_declaration").unwrap();
        assert!(
            property
                .named_children(&mut property.walk())
                .any(|child| child.kind() == "static_modifier")
        );
        for (fq, expected) in [
            ("C.shared", (true, false)),
            ("C.ordinary", (false, false)),
            ("C.once", (false, true)),
            ("C.promoted", (false, false)),
            ("C.promotedOnce", (false, true)),
            ("R.implicit", (false, true)),
            ("R.promotedImplicit", (false, true)),
        ] {
            let metadata = parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.fq_name() == fq)
                .unwrap()
                .1
                .first()
                .unwrap();
            assert_eq!(
                (metadata.field_is_static(), metadata.field_is_final()),
                expected,
                "{fq}"
            );
        }
    }
}
