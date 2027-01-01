//! Kotlin declaration extraction (issue #1236).
//!
//! Walks the pinned `brokk-tree-sitter-kotlin` grammar
//! and produces the language-neutral [`ParsedFile`] model: packages, types,
//! callables, fields, ranges, ownership, and signatures.
//!
//! Identity rules: fully-qualified names are source-level — dotted package
//! segments, simple type names, member names. No compiler-generated JVM names
//! ever appear in an identity: no `FooKt` file facades, no `$` encodings, and
//! companion objects use their declared source name (default `Companion`)
//! joined with an ordinary dot. `.kts` scripts are indexed through the same
//! walk; top-level script *statements* are not declarations and are skipped.
//!
//! Name-resolution facts this walk records for issue #1237 live alongside the
//! declarations: structured imports (see [`crate::kotlin::imports`]) and the dotted
//! supertype paths of each class-like declaration (see [`crate::kotlin::supertypes`]).
//!
//! Boundaries owned by sibling issues: navigation (#1238), usage graphs
//! (#1239), RQL (#1240), CFG (#1241). Local functions, lambdas, and anonymous
//! objects inside bodies are deliberately not indexed as declarations in this
//! tier.

use crate::kotlin::structural::{KOTLIN_KIND_TABLE, KOTLIN_STRUCTURAL_SPEC};
use crate::kotlin::syntax::{
    kotlin_binding_type_components, kotlin_binding_type_node, kotlin_binding_type_text,
    kotlin_declared_return_type_components, kotlin_declared_return_type_text,
    kotlin_declared_type_parameter_names, kotlin_extension_receiver_components,
    kotlin_extension_receiver_text,
};
use brokk_bifrost_core::analyzer::common::{
    collapse_whitespace, node_source_text as node_text,
    node_source_text_trimmed as node_text_trimmed,
};
use brokk_bifrost_core::analyzer::fq_name::{
    FqName, SegmentKind, joined_segments, normalize_joined, segment_interner,
};
use brokk_bifrost_core::analyzer::model::ParseCompleteness;
use brokk_bifrost_core::analyzer::model::{
    CallableArity, CodeUnitType, ParameterMetadata, SignatureMetadata, StructuredTypeIdentity,
    StructuredTypeIdentityBuilder, StructuredTypeName, child_fq_base,
};
use brokk_bifrost_core::analyzer::parsed_file::{ParsedFile, ParsedSourceFacts, SourceImportFact};
use brokk_bifrost_core::analyzer::source_facts::{
    PrimarySourceFactCollector, SourceDeclarationId, SourceImportId,
};
use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollector;
use brokk_bifrost_core::analyzer::structural::recovered_words::attach_recovered_words;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::structural::spec::{CompiledKinds, StructuralSpec};
use brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes;
use brokk_bifrost_core::analyzer::tree_walk::{
    ParentIndex, first_named_child_of_kind as first_named_child, has_token_child,
    named_children as named_children_of,
};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use tree_sitter::{Node, Tree};

/// The declared name of an identifier node, with Kotlin's backtick quoting
/// removed.
///
/// Kotlin lets any identifier be written `` `like this` `` (routinely used for
/// test method names). The backticks are quoting syntax, not part of the name,
/// so they must not reach an interned segment — otherwise the declaration is
/// unreachable by its real spelling.
///
/// The stripping rule is shared with the selector side
/// ([`strip_backtick_quotes`]) so a client-typed `` pkg.`my test` `` normalizes
/// to the same segment text this walk interns (#2219).
pub fn kotlin_identifier_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    strip_backtick_quotes(node_text_trimmed(node, source))
}

/// Build the structured package prefix for a Kotlin declaration: each dotted
/// component of `package a.b.c` becomes a [`SegmentKind::Package`] segment.
fn kotlin_package_fq(package_name: &str) -> FqName {
    let mut fq = FqName::new();
    for component in joined_segments(package_name, ".") {
        fq.push(segment_interner().intern(component, SegmentKind::Package));
    }
    fq
}

pub fn parse_kotlin_file(file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
    let root = tree.root_node();
    let package_name = kotlin_package_name(root, source);
    let mut parsed = ParsedFile::new(package_name.clone());
    let visitor = KotlinVisitor {
        file,
        source,
        package_name: &package_name,
        parsed: &mut parsed,
        source_collector: PrimarySourceFactCollector::new(source),
        source_declaration_nodes: HashMap::default(),
        singleton_owners: HashSet::default(),
        pending_body_counts: HashMap::default(),
    };
    visitor.walk(root);
    parsed
}

/// The joined package name, normalized with [`normalize_joined`] so it agrees
/// with the [`FqName`] that [`kotlin_package_fq`] re-splits from it. A
/// backtick-quoted segment may contain a dot (`` package a.`x..y` ``, invalid
/// on the JVM but accepted by the grammar); without the normalization the
/// doubled dot survives here and is dropped there (#23448).
pub fn kotlin_package_name(root: Node<'_>, source: &str) -> String {
    let joined = kotlin_package_components(root, source).join(".");
    normalize_joined(&joined, ".").into_owned()
}

pub fn kotlin_package_components(root: Node<'_>, source: &str) -> Vec<String> {
    first_named_child(root, "package_header")
        .and_then(|header| first_named_child(header, "identifier"))
        .map(|identifier| {
            named_children_of(identifier)
                .into_iter()
                .filter(|child| child.kind() == "simple_identifier")
                .filter_map(|child| child.utf8_text(source.as_bytes()).ok())
                .filter(|component| !component.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn kotlin_nominal_type_identity(components: Option<Vec<String>>) -> Option<StructuredTypeIdentity> {
    let name = StructuredTypeName::new(components?, Vec::new(), false)?;
    let mut builder = StructuredTypeIdentityBuilder::default();
    let root = builder.named(name)?;
    builder.finish(root)
}

/// One container whose declaration-position children remain to be visited.
struct KotlinWork<'tree> {
    node: Node<'tree>,
    parent: Option<CodeUnit>,
}

struct KotlinVisitor<'a> {
    file: &'a ProjectFile,
    source: &'a str,
    package_name: &'a str,
    parsed: &'a mut ParsedFile,
    source_collector: PrimarySourceFactCollector<'a>,
    source_declaration_nodes: HashMap<(usize, Option<usize>), SourceDeclarationId>,
    /// The type declarations this file writes as singletons: `object` and
    /// `companion object`. A member of one is reached through the owner's own
    /// name (`Registry.register()`), not through a receiver value, which is
    /// what [`SignatureMetadata::with_callable_modifiers`] publishes as the
    /// static flag. Kotlin gives these owners no spelling marker of their own
    /// (unlike Scala's `$`-suffixed object names), so the walk that classifies
    /// the declaration is the only place the fact exists.
    singleton_owners: HashSet<CodeUnit>,
    pending_body_counts:
        HashMap<usize, Vec<(CodeUnit, brokk_bifrost_core::analyzer::model::Range)>>,
}

fn kotlin_body_skip(node: Node<'_>, body: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "line_comment" | "multiline_comment" | "string_content"
    ) || (matches!(node.kind(), "{" | "}" | "=")
        && body.kind() == "function_body"
        && node.parent().is_some_and(|parent| parent.id() == body.id()))
}

fn kotlin_body_atomic(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "character_literal" | "long_literal" | "unsigned_literal" => true,
        "interpolated_expression" => {
            let mut cursor = node.walk();
            let mut children = node
                .children(&mut cursor)
                .filter(|child| !matches!(child.kind(), "line_comment" | "multiline_comment"));
            let Some(first) = children.next() else {
                return false;
            };
            let mut last = first;
            let mut count = 1;
            let mut all_content = first.kind() == "string_content";
            for child in children {
                all_content &= child.kind() == "string_content";
                last = child;
                count += 1;
            }
            all_content
                || (count >= 2 && first.kind() == "'" && last.kind() == "'")
                || (count == 2
                    && matches!(
                        first.kind(),
                        "integer_literal" | "hex_literal" | "bin_literal"
                    )
                    && !last.is_named()
                    && source
                        .get(last.byte_range())
                        .is_some_and(|text| matches!(text, "L" | "u" | "U" | "uL" | "UL")))
        }
        "string_literal" => {
            let mut cursor = node.walk();
            !node.named_children(&mut cursor).any(|child| {
                matches!(
                    child.kind(),
                    "interpolated_expression" | "interpolated_identifier"
                )
            })
        }
        _ => false,
    }
}

impl<'a> KotlinVisitor<'a> {
    fn walk(mut self, root: Node<'a>) {
        let grammar = crate::kotlin::language::LANGUAGE.into();
        let kinds = CompiledKinds::compile(&grammar, KOTLIN_KIND_TABLE);
        let context = KOTLIN_STRUCTURAL_SPEC.call_site_context(root, self.source);
        let mut structural = StructuralFactCollector::new(
            &KOTLIN_STRUCTURAL_SPEC,
            self.source,
            &context,
            ParentIndex::new(root),
            usize::MAX,
            None,
        );
        // Only explicitly scheduled containers admit indexed declarations.
        // The full primary walk still observes bodies and recovery syntax for
        // structural facts and same-package reference candidates.
        let mut containers = HashMap::default();
        containers.insert(root.id(), None);
        let mut scheduled = Vec::new();
        let mut imports = Vec::new();
        let mut generic_imports = Vec::new();
        enum Frame<'tree> {
            Enter(Node<'tree>, Option<u32>),
            Exit(Node<'tree>),
        }
        let mut stack = vec![Frame::Enter(root, None)];
        let mut body_counts = brokk_bifrost_core::analyzer::tree_walk::ActiveBodyCounts::default();
        while let Some(frame) = stack.pop() {
            let (node, enclosing) = match frame {
                Frame::Enter(node, enclosing) => (node, enclosing),
                Frame::Exit(node) => {
                    body_counts.exit_node(node, &mut self.parsed.body_normalized_token_counts);
                    continue;
                }
            };
            if let Some(entries) = self.pending_body_counts.remove(&node.id()) {
                for (unit, range) in entries {
                    body_counts.register(node, node, unit, range);
                }
            }
            body_counts.enter_node(
                node,
                self.source,
                kotlin_body_skip,
                kotlin_body_atomic(node, self.source),
            );
            if let Some(parent) = node.parent()
                && let Some(owner) = containers.get(&parent.id()).cloned()
            {
                self.visit_declaration_candidate(node, owner.as_ref(), &mut scheduled);
                for work in scheduled.drain(..) {
                    assert!(containers.insert(work.node.id(), work.parent).is_none());
                }
            }
            match node.kind() {
                "type_identifier" => {
                    let text = kotlin_identifier_text(node, self.source);
                    if !text.is_empty() {
                        self.parsed.type_identifiers.insert(text.to_string());
                    }
                }
                "navigation_expression" => {
                    if let Some(receiver) = node.named_child(0)
                        && receiver.kind() == "simple_identifier"
                    {
                        let text = kotlin_identifier_text(receiver, self.source);
                        if !text.is_empty() {
                            self.parsed.type_identifiers.insert(text.to_string());
                        }
                    }
                }
                "import_header"
                    if node.parent().is_some_and(|parent| {
                        parent.kind() == "import_list" && parent.parent() == Some(root)
                    }) =>
                {
                    if let Some(import) =
                        crate::kotlin::imports::kotlin_import_info_from_node(node, self.source)
                    {
                        let declaration = self.source_collector.intern_node(node);
                        let target = (!import.is_wildcard)
                            .then(|| {
                                crate::kotlin::syntax::kotlin_import_header_segments(node)
                                    .into_iter()
                                    .rev()
                                    .find(|segment| {
                                        !kotlin_identifier_text(*segment, self.source).is_empty()
                                    })
                            })
                            .flatten()
                            .map(|target| self.source_collector.intern_node(target));
                        let alias = import
                            .alias
                            .as_ref()
                            .and_then(|_| {
                                first_named_child(node, "import_alias")
                                    .and_then(|alias| first_named_child(alias, "type_identifier"))
                            })
                            .map(|alias| self.source_collector.intern_node(alias));
                        generic_imports.push(
                            SourceImportId::try_from_index(imports.len())
                                .expect("Kotlin import count fits u32"),
                        );
                        imports.push(SourceImportFact::from_import(
                            import,
                            declaration,
                            target,
                            alias,
                            Vec::new(),
                        ));
                    }
                }
                _ => {}
            }
            let mut structural_parent = enclosing;
            if let Some(kind) = kinds.kind_of(&node)
                && KOTLIN_STRUCTURAL_SPEC.should_extract(node, kind)
            {
                let kind = KOTLIN_STRUCTURAL_SPEC.refine_kind(
                    node,
                    kind,
                    enclosing.map(|id| structural.normalized_kind(id)),
                    self.source,
                    &context,
                );
                let id = structural
                    .enter(node, kind, enclosing, &mut self.source_collector)
                    .expect("complete Kotlin collection is unbounded");
                let mut sink = structural.role_sink(&mut self.source_collector);
                KOTLIN_STRUCTURAL_SPEC.extract(node, kind, &mut sink);
                let parts = sink.into_parts();
                structural
                    .accept_roles(id, parts)
                    .expect("complete Kotlin collection is unbounded");
                structural_parent = Some(id);
            }
            stack.push(Frame::Exit(node));
            let mut cursor = node.walk();
            let mut children = Vec::new();
            if body_counts.has_active() {
                for child in node.children(&mut cursor) {
                    if child.is_named() {
                        children.push(child);
                    } else {
                        body_counts.visit_anonymous(child, self.source, kotlin_body_skip, |node| {
                            kotlin_body_atomic(node, self.source)
                        });
                    }
                }
            } else {
                children.extend(node.named_children(&mut cursor));
            }
            stack.extend(
                children
                    .into_iter()
                    .rev()
                    .map(|child| Frame::Enter(child, structural_parent)),
            );
        }
        let native = super::resolution::extract_kotlin_resolution(
            root,
            self.file,
            self.source,
            &mut self.source_collector,
            &self.source_declaration_nodes,
            &self.parsed.source_declaration_units,
        );
        self.parsed.resolution_facts = native.facts;
        let occurrences = self.source_collector.finish();
        self.parsed.imports = generic_imports
            .iter()
            .map(|id| imports[id.index()].import_info(&occurrences))
            .collect();
        self.parsed.source_facts = Some(ParsedSourceFacts {
            cpp: None,
            go: None,
            java: None,
            js_ts: None,
            php: None,
            scala: None,
            ruby: None,
            python: None,
            source_bytes: self.source.len(),
            occurrences,
            structural: attach_recovered_words(
                structural
                    .finish(root)
                    .expect("complete Kotlin collection is unbounded"),
                root,
                self.source,
                self.parsed.completeness == ParseCompleteness::Partial,
                None,
            )
            .expect("an uncancellable word walk completes"),
            native_site_occurrences: native.site_occurrences,
            native_declaration_sources: native.declaration_sources,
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

    fn record_source_declaration(
        &mut self,
        node: Node<'_>,
        name: Option<Node<'_>>,
        unit: &CodeUnit,
    ) {
        let declaration = self.source_collector.declare_node(node, name);
        let name_node_id = name.map(|name| name.id());
        assert!(
            self.source_declaration_nodes
                .insert((node.id(), name_node_id), declaration)
                .is_none()
        );
        self.parsed
            .source_declaration_units
            .push((declaration, unit.clone()));
    }

    fn add_metadata(&mut self, unit: CodeUnit, metadata: SignatureMetadata) {
        let (declaration, _) = self
            .parsed
            .source_declaration_units
            .last()
            .filter(|(_, owner)| owner == &unit)
            .expect("metadata immediately follows its source declaration");
        let declaration = *declaration;
        self.parsed
            .add_signature_with_source_declaration_metadata(declaration, unit, metadata);
    }

    /// Dispatch one declaration-position node. Non-declaration statements
    /// (script/expression code) are skipped; `ERROR` recovery containers are
    /// re-entered so declarations behind malformed code stay indexed.
    fn visit_declaration_candidate<'tree>(
        &mut self,
        node: Node<'tree>,
        parent: Option<&CodeUnit>,
        stack: &mut Vec<KotlinWork<'tree>>,
    ) {
        match node.kind() {
            "class_declaration" => self.visit_class(node, parent, stack),
            "object_declaration" => self.visit_object_like(node, parent, false, stack),
            "companion_object" => self.visit_object_like(node, parent, true, stack),
            "function_declaration" => self.visit_function(node, parent),
            "property_declaration" => self.visit_property(node, parent),
            "secondary_constructor" => self.visit_secondary_constructor(node, parent),
            "type_alias" => self.visit_type_alias(node, parent),
            "enum_entry" => self.visit_enum_entry(node, parent, stack),
            "ERROR" => stack.push(KotlinWork {
                node,
                parent: parent.cloned(),
            }),
            _ => {}
        }
    }

    fn declare(
        &mut self,
        kind: CodeUnitType,
        segment_kind: SegmentKind,
        name: &str,
        node: Node<'_>,
        name_node: Option<Node<'_>>,
        parent: Option<&CodeUnit>,
    ) -> CodeUnit {
        self.declare_with_signature(kind, segment_kind, name, None, node, name_node, parent)
    }

    #[allow(clippy::too_many_arguments)]
    fn declare_with_signature(
        &mut self,
        kind: CodeUnitType,
        segment_kind: SegmentKind,
        name: &str,
        signature: Option<String>,
        node: Node<'_>,
        name_node: Option<Node<'_>>,
        parent: Option<&CodeUnit>,
    ) -> CodeUnit {
        let short_name = match parent {
            Some(parent) => format!("{}.{name}", parent.short_name()),
            None => name.to_string(),
        };
        let fq = child_fq_base(parent, || kotlin_package_fq(self.package_name))
            .with_pushed(segment_interner().intern(name, segment_kind));
        let code_unit = CodeUnit::with_signature_and_fq(
            self.file.clone(),
            kind,
            self.package_name.to_string(),
            short_name,
            signature,
            false,
            fq,
        );
        self.parsed
            .add_code_unit(code_unit.clone(), node, self.source, parent.cloned(), None);
        self.record_source_declaration(node, name_node, &code_unit);
        code_unit
    }

    fn visit_class<'tree>(
        &mut self,
        node: Node<'tree>,
        parent: Option<&CodeUnit>,
        stack: &mut Vec<KotlinWork<'tree>>,
    ) {
        let Some(name_node) = first_named_child(node, "type_identifier") else {
            return;
        };
        let name = kotlin_identifier_text(name_node, self.source);
        if name.is_empty() {
            return;
        }
        let code_unit = self.declare(
            CodeUnitType::Class,
            SegmentKind::Type,
            name,
            node,
            Some(name_node),
            parent,
        );
        // The declaration's own parameter list is what canonical identity reads
        // as generic arity, so a class that writes none records a zero rather
        // than leaving the arity unread (#1651).
        self.add_metadata(
            code_unit.clone(),
            kotlin_class_like_metadata(node, self.source, parent.is_some()),
        );
        self.record_supertypes(&code_unit, node);

        if let Some(primary) = first_named_child(node, "primary_constructor") {
            self.visit_primary_constructor(primary, name, &code_unit);
        }

        if let Some(body) = first_named_child(node, "class_body")
            .or_else(|| first_named_child(node, "enum_class_body"))
        {
            stack.push(KotlinWork {
                node: body,
                parent: Some(code_unit),
            });
        }
    }

    fn visit_object_like<'tree>(
        &mut self,
        node: Node<'tree>,
        parent: Option<&CodeUnit>,
        companion: bool,
        stack: &mut Vec<KotlinWork<'tree>>,
    ) {
        let declared_name = first_named_child(node, "type_identifier")
            .map(|name_node| kotlin_identifier_text(name_node, self.source).to_string());
        let name = match declared_name {
            Some(name) if !name.is_empty() => name,
            // An unnamed companion object is spelled `Companion` in source
            // references (`Owner.Companion.member`); a plain `object` without
            // a name is an expression (`object_literal`), never this node.
            _ if companion => "Companion".to_string(),
            _ => return,
        };

        let code_unit = self.declare(
            CodeUnitType::Class,
            SegmentKind::Type,
            &name,
            node,
            first_named_child(node, "type_identifier"),
            parent,
        );
        self.singleton_owners.insert(code_unit.clone());
        // Sliced from source like a class header, so a declared supertype
        // (`object Catalog : Shelver`) survives and an anonymous companion
        // renders as written. The `Companion` identity default above is a
        // name-resolution rule and must not leak into rendered source text.
        // An `object` writes no type parameters, so this is always a recorded
        // zero; reading the list rather than assuming it keeps one rule for
        // every Kotlin type declaration.
        let metadata = kotlin_class_like_metadata(node, self.source, parent.is_some());
        if companion {
            // Companion-ness is not derivable from the indexed identity: a
            // companion and an ordinary nested `object` are both nested classes,
            // and the `Companion` name is a default a source file may override.
            // Publishing it here is what lets the usage graphs answer
            // "`Base.of()` and `Base.Companion.of()` are the same call" from the
            // index rather than by re-parsing the declaring file once per callee
            // owner.
            self.add_metadata(code_unit.clone(), metadata.with_companion_object(true));
        } else {
            self.add_metadata(code_unit.clone(), metadata);
        }
        self.record_supertypes(&code_unit, node);

        if let Some(body) = first_named_child(node, "class_body") {
            stack.push(KotlinWork {
                node: body,
                parent: Some(code_unit),
            });
        }
    }

    /// Record the dotted paths of what a class-like declaration extends or
    /// implements. The full header text is already the declaration's rendered
    /// signature, so only the resolvable paths are stored here.
    fn record_supertypes(&mut self, code_unit: &CodeUnit, node: Node<'_>) {
        let supertypes = super::supertypes::extract_kotlin_supertypes(node, self.source);
        if !supertypes.is_empty() {
            self.parsed
                .set_raw_supertypes(code_unit.clone(), supertypes);
        }
    }

    fn visit_function(&mut self, node: Node<'_>, parent: Option<&CodeUnit>) {
        let Some(name_node) = first_named_child(node, "simple_identifier") else {
            return;
        };
        let name = kotlin_identifier_text(name_node, self.source);
        if name.is_empty() {
            return;
        }

        let facts = first_named_child(node, "function_value_parameters")
            .map(|list| kotlin_function_parameter_facts(list, self.source))
            .unwrap_or_else(KotlinParameterFacts::empty);
        let signature_key = kotlin_signature_key(
            first_named_child(node, "type_parameters"),
            node.child_by_field_name("receiver"),
            &facts,
            self.source,
        );
        let code_unit = self.declare_with_signature(
            CodeUnitType::Function,
            SegmentKind::Member,
            name,
            Some(signature_key),
            node,
            Some(name_node),
            parent,
        );
        if !node.has_error()
            && !node.is_missing()
            && let Some(body) = first_named_child(node, "function_body")
            && !body.has_error()
            && !body.is_missing()
        {
            self.pending_body_counts
                .entry(body.id())
                .or_default()
                .push((
                    code_unit.clone(),
                    brokk_bifrost_core::analyzer::tree_walk::node_range(node),
                ));
        }
        let signature = kotlin_callable_header(node, self.source);
        // A `fun` is an instance member of the type scope that owns it, except
        // inside an `object` or `companion object`: those owners are
        // singletons, so their members are reached through the owner's own
        // name and bind no receiver value. Publishing the fact here is what
        // lets a consumer decide the declared receiver contract instead of
        // reporting "nobody looked" (#3453); the same gate is why JavaScript,
        // TypeScript (#2597), PHP, Ruby (#2912) and Python (#3451) record it.
        let metadata = kotlin_callable_signature_metadata(signature, facts, node, self.source)
            .with_declaration_only(first_named_child(node, "function_body").is_none())
            .with_callable_modifiers(
                parent.is_some_and(|owner| self.singleton_owners.contains(owner)),
                false,
                kotlin_callable_declared_visibility(node, self.source),
            );
        self.add_metadata(code_unit, metadata);
    }

    fn visit_primary_constructor(&mut self, primary: Node<'_>, class_name: &str, owner: &CodeUnit) {
        let parameters: Vec<Node<'_>> = named_children_of(primary)
            .into_iter()
            .filter(|child| child.kind() == "class_parameter")
            .collect();
        if !parameters.is_empty() {
            let facts = kotlin_class_parameter_facts(&parameters, self.source);
            let constructor = self.declare_constructor(primary, class_name, owner, &facts);
            let params_text = collapse_whitespace(node_text(primary, self.source));
            let signature = if params_text.starts_with('(') {
                format!("{class_name}{params_text}")
            } else {
                format!("{class_name} {params_text}")
            };
            self.add_constructor_metadata(constructor, signature, facts);
        }

        // `val`/`var` class parameters declare real properties.
        for parameter in parameters {
            let Some(binding) = kotlin_binding_keyword(parameter, self.source) else {
                continue;
            };
            let Some(name_node) = first_named_child(parameter, "simple_identifier") else {
                continue;
            };
            let name = kotlin_identifier_text(name_node, self.source);
            if name.is_empty() {
                continue;
            }
            let field = self.declare(
                CodeUnitType::Field,
                SegmentKind::Member,
                name,
                parameter,
                Some(name_node),
                Some(owner),
            );
            let type_text = kotlin_declared_type_text(parameter, self.source)
                .map(|text| format!(": {text}"))
                .unwrap_or_default();
            // A `val`/`var` constructor parameter is a property, and what it
            // declares is the type a receiver of it has. Publishing that here
            // (issue #1345) is what lets a consumer type `d.base.greet()`
            // without re-parsing this file.
            self.add_metadata(
                field,
                SignatureMetadata::new(format!("{binding} {name}{type_text}"), Vec::new())
                    .with_return_type_text(kotlin_binding_type_text(parameter, self.source))
                    .with_return_type_identity(kotlin_nominal_type_identity(
                        kotlin_binding_type_components(parameter, self.source),
                    )),
            );
        }
    }

    fn visit_secondary_constructor(&mut self, node: Node<'_>, parent: Option<&CodeUnit>) {
        // A secondary constructor is only meaningful inside a class body. All
        // of a class's constructors are named after the class (`Owner.Owner`,
        // the Scala precedent) and, like ordinary overloads sharing a
        // spelling, are told apart by their signature key.
        let Some(owner) = parent else {
            return;
        };
        let class_name = owner.identifier().to_string();
        let parameter_list = first_named_child(node, "function_value_parameters");
        let facts = parameter_list
            .map(|list| kotlin_function_parameter_facts(list, self.source))
            .unwrap_or_else(KotlinParameterFacts::empty);
        let code_unit = self.declare_constructor(node, &class_name, owner, &facts);
        if !node.has_error() && !node.is_missing() {
            if let Some(body) = first_named_child(node, "statements") {
                if !body.has_error() && !body.is_missing() {
                    self.pending_body_counts
                        .entry(body.id())
                        .or_default()
                        .push((
                            code_unit.clone(),
                            brokk_bifrost_core::analyzer::tree_walk::node_range(node),
                        ));
                }
            } else {
                let mut cursor = node.walk();
                let mut saw_open = false;
                let mut saw_close = false;
                for child in node.children(&mut cursor) {
                    saw_open |= child.kind() == "{";
                    saw_close |= child.kind() == "}";
                }
                if saw_open && saw_close {
                    self.parsed.body_normalized_token_counts.insert(
                        (
                            code_unit.clone(),
                            brokk_bifrost_core::analyzer::tree_walk::node_range(node),
                        ),
                        0,
                    );
                }
            }
        }
        let header_end = parameter_list
            .map(|parameters| parameters.end_byte())
            .unwrap_or(node.end_byte());
        let signature = collapse_whitespace(
            self.source
                .get(node.start_byte()..header_end)
                .unwrap_or_default(),
        );
        self.add_constructor_metadata(code_unit, signature, facts);
    }

    fn declare_constructor(
        &mut self,
        node: Node<'_>,
        class_name: &str,
        owner: &CodeUnit,
        facts: &KotlinParameterFacts,
    ) -> CodeUnit {
        let constructor = CodeUnit::with_signature_and_fq(
            self.file.clone(),
            CodeUnitType::Function,
            self.package_name.to_string(),
            format!("{}.{class_name}", owner.short_name()),
            Some(kotlin_signature_key(None, None, facts, self.source)),
            false,
            owner
                .fq()
                .clone()
                .with_pushed(segment_interner().intern(class_name, SegmentKind::Member)),
        );
        self.parsed.add_code_unit(
            constructor.clone(),
            node,
            self.source,
            Some(owner.clone()),
            None,
        );
        self.record_source_declaration(node, None, &constructor);
        constructor
    }

    fn add_constructor_metadata(
        &mut self,
        constructor: CodeUnit,
        signature: String,
        facts: KotlinParameterFacts,
    ) {
        self.add_metadata(
            constructor,
            kotlin_signature_metadata(signature, facts).with_callable_constructor(),
        );
    }

    fn visit_property(&mut self, node: Node<'_>, parent: Option<&CodeUnit>) {
        // `binding_pattern_kind` is mandatory on a well-formed
        // `property_declaration`; its absence means recovery produced
        // something that is not actually a property, so skip rather than
        // guessing a keyword and publishing a wrong signature.
        let Some(binding) = kotlin_binding_keyword(node, self.source) else {
            return;
        };
        let receiver = node
            .child_by_field_name("receiver")
            .map(|receiver| node_text_trimmed(receiver, self.source).to_string());

        let mut variables = Vec::new();
        if let Some(variable) = first_named_child(node, "variable_declaration") {
            variables.push(variable);
        } else if let Some(multi) = first_named_child(node, "multi_variable_declaration") {
            variables.extend(
                named_children_of(multi)
                    .into_iter()
                    .filter(|child| child.kind() == "variable_declaration"),
            );
        }

        for variable in variables {
            let Some(name_node) = first_named_child(variable, "simple_identifier") else {
                continue;
            };
            let name = kotlin_identifier_text(name_node, self.source);
            if name.is_empty() {
                continue;
            }
            let code_unit = self.declare(
                CodeUnitType::Field,
                SegmentKind::Member,
                name,
                node,
                Some(name_node),
                parent,
            );
            let type_text = kotlin_declared_type_text(variable, self.source)
                .map(|text| format!(": {text}"))
                .unwrap_or_default();
            let receiver_prefix = receiver
                .as_deref()
                .map(|receiver| format!("{receiver}."))
                .unwrap_or_default();
            let prefix = kotlin_modifier_prefix(node, self.source);
            // The written type and, for an extension property, the receiver it
            // extends are published rather than left to be recovered by a
            // re-read of this file (issue #1345). The receiver comes from the
            // `property_declaration`'s `receiver` field; the type from the
            // individual `variable_declaration`, because a destructuring
            // `val (a, b) = pair` types each name separately.
            self.add_metadata(
                code_unit,
                SignatureMetadata::new(
                    format!("{prefix}{binding} {receiver_prefix}{name}{type_text}"),
                    Vec::new(),
                )
                .with_return_type_text(kotlin_binding_type_text(variable, self.source))
                .with_return_type_identity(kotlin_nominal_type_identity(
                    kotlin_binding_type_components(variable, self.source),
                ))
                .with_extension_receiver_type(kotlin_extension_receiver_text(node, self.source))
                .with_extension_receiver_type_identity(
                    kotlin_nominal_type_identity(kotlin_extension_receiver_components(
                        node,
                        self.source,
                    )),
                ),
            );
        }
    }

    /// A `typealias` declares a type, so it mints the way every other Kotlin
    /// type declaration does: a [`CodeUnitType::Class`] carrying a
    /// [`SegmentKind::Type`] segment, exactly what [`Self::visit_class`] and
    /// [`Self::visit_object_like`] pass to [`Self::declare`].
    ///
    /// It used to mint a `Field`/`Member` unit, which is byte-for-byte what
    /// [`Self::visit_property`] mints for a `val` of the same name in the same
    /// owner. `declaration_id` hashes segment kinds, so
    /// `typealias MaxVal = Int` beside `val MaxVal = 1` produced one CodeUnit
    /// instead of two and the `val` was unreachable (#2892).
    fn visit_type_alias(&mut self, node: Node<'_>, parent: Option<&CodeUnit>) {
        let Some(name_node) = first_named_child(node, "type_identifier") else {
            return;
        };
        let name = kotlin_identifier_text(name_node, self.source);
        if name.is_empty() {
            return;
        }
        let code_unit = self.declare(
            CodeUnitType::Class,
            SegmentKind::Type,
            name,
            node,
            Some(name_node),
            parent,
        );
        self.add_metadata(
            code_unit.clone(),
            SignatureMetadata::new(
                collapse_whitespace(node_text(node, self.source)),
                Vec::new(),
            )
            .with_recorded_type_parameters(kotlin_declared_type_parameter_names(node, self.source)),
        );
        self.parsed.mark_type_alias(code_unit);
    }

    fn visit_enum_entry<'tree>(
        &mut self,
        node: Node<'tree>,
        parent: Option<&CodeUnit>,
        stack: &mut Vec<KotlinWork<'tree>>,
    ) {
        let Some(owner) = parent else {
            return;
        };
        let Some(name_node) = first_named_child(node, "simple_identifier") else {
            return;
        };
        let name = kotlin_identifier_text(name_node, self.source);
        if name.is_empty() {
            return;
        }
        let code_unit = self.declare(
            CodeUnitType::Field,
            SegmentKind::Member,
            name,
            node,
            Some(name_node),
            parent,
        );
        let arguments = first_named_child(node, "value_arguments")
            .map(|arguments| collapse_whitespace(node_text(arguments, self.source)))
            .unwrap_or_default();
        let owner_name = StructuredTypeName::new(
            owner
                .fq()
                .segments()
                .iter()
                .map(|segment| segment_interner().resolve(*segment).0.to_string())
                .collect(),
            Vec::new(),
            true,
        )
        .expect("an enum owner has a nonempty source identity");
        let mut owner_type = StructuredTypeIdentityBuilder::default();
        let owner_root = owner_type
            .named(owner_name)
            .expect("enum owner type fits arena");
        self.add_metadata(
            code_unit,
            SignatureMetadata::new(format!("{name}{arguments}"), Vec::new())
                .with_return_type_text(Some(owner.fq_name()))
                .with_return_type_identity(owner_type.finish(owner_root)),
        );

        // Members declared in an entry's body are owned by the enum class:
        // the entry itself is a Field, and Fields do not own children in the
        // shared declaration model.
        if let Some(body) = first_named_child(node, "class_body") {
            stack.push(KotlinWork {
                node: body,
                parent: Some(owner.clone()),
            });
        }
    }
}

/// The tree-sitter node kinds that declare a Kotlin class-like type.
pub const KOTLIN_CLASS_LIKE_KINDS: &[&str] = &[
    "class_declaration",
    "object_declaration",
    "companion_object",
];

/// What a Kotlin class-like declaration actually declares.
///
/// Kotlin spells all of these with one of three node kinds, so the distinction
/// lives in the tokens inside the node (`interface`, `enum class`) or in a
/// `class_modifier` (`annotation class`), never in the node kind alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KotlinClassLikeKind {
    Class,
    Interface,
    Enum,
    Annotation,
    Object,
}

/// Classify a class-like declaration node, or `None` when the node does not
/// declare a type.
pub fn kotlin_class_like_kind(node: Node<'_>) -> Option<KotlinClassLikeKind> {
    match node.kind() {
        "object_declaration" | "companion_object" => Some(KotlinClassLikeKind::Object),
        "class_declaration" => {
            if has_token_child(node, "interface") {
                return Some(KotlinClassLikeKind::Interface);
            }
            if has_token_child(node, "enum") {
                return Some(KotlinClassLikeKind::Enum);
            }
            if kotlin_has_modifier(node, "annotation") {
                return Some(KotlinClassLikeKind::Annotation);
            }
            Some(KotlinClassLikeKind::Class)
        }
        _ => None,
    }
}

/// Whether a class declaration carries Kotlin's `data` class modifier token.
pub fn kotlin_is_data_class(node: Node<'_>, source: &str) -> bool {
    node.kind() == "class_declaration"
        && first_named_child(node, "modifiers").is_some_and(|modifiers| {
            named_children_of(modifiers).into_iter().any(|modifier| {
                modifier.kind() == "class_modifier" && node_text_trimmed(modifier, source) == "data"
            })
        })
}

/// The visibility a Kotlin declaration declares, defaulting to `public`.
///
/// Kotlin has no package-private tier: an unmarked declaration is visible
/// everywhere its containing declaration is, and `internal` restricts a
/// declaration to its own compilation module — which, from the perspective of
/// anything consuming a published artifact, is as invisible as `private`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KotlinDeclaredVisibility {
    Public,
    Protected,
    Internal,
    Private,
}

pub fn kotlin_declared_visibility(node: Node<'_>, source: &str) -> KotlinDeclaredVisibility {
    let Some(modifiers) = first_named_child(node, "modifiers") else {
        return KotlinDeclaredVisibility::Public;
    };
    for modifier in named_children_of(modifiers) {
        if modifier.kind() != "visibility_modifier" {
            continue;
        }
        return match node_text_trimmed(modifier, source) {
            "private" => KotlinDeclaredVisibility::Private,
            "internal" => KotlinDeclaredVisibility::Internal,
            "protected" => KotlinDeclaredVisibility::Protected,
            _ => KotlinDeclaredVisibility::Public,
        };
    }
    KotlinDeclaredVisibility::Public
}

/// The same fact in the language-neutral vocabulary the persisted callable
/// metadata states. Kotlin's four tiers map one-to-one: it has no
/// package-private tier, and `internal` is a module-scoped restriction rather
/// than the compilation-unit one `Private` states.
fn kotlin_callable_declared_visibility(node: Node<'_>, source: &str) -> DeclaredVisibility {
    match kotlin_declared_visibility(node, source) {
        KotlinDeclaredVisibility::Public => DeclaredVisibility::Public,
        KotlinDeclaredVisibility::Protected => DeclaredVisibility::Protected,
        KotlinDeclaredVisibility::Internal => DeclaredVisibility::Internal,
        KotlinDeclaredVisibility::Private => DeclaredVisibility::Private,
    }
}

/// Whether the declaration's `modifiers` list contains `keyword` as a modifier
/// node (not as an annotation argument or an identifier that merely spells the
/// same soft keyword elsewhere in the header).
pub fn kotlin_has_modifier(node: Node<'_>, keyword: &str) -> bool {
    let Some(modifiers) = first_named_child(node, "modifiers") else {
        return false;
    };
    named_children_of(modifiers)
        .into_iter()
        .any(|modifier| has_token_child(modifier, keyword))
}

/// The `val`/`var` binding keyword of a property-like node.
///
/// `binding_pattern_kind` is mandatory on `property_declaration` and optional
/// on `class_parameter` (a plain constructor parameter has none, and is not a
/// property). Absence is therefore meaningful, never a parse artifact to guess
/// around.
fn kotlin_binding_keyword<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    first_named_child(node, "binding_pattern_kind")
        .map(|binding| node_text_trimmed(binding, source))
}

/// The declared type of a `variable_declaration`/`class_parameter`: the type
/// node following its `:` token, when the declaration is explicitly typed.
fn kotlin_declared_type_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mut seen_colon = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !child.is_named() {
            if child.kind() == ":" {
                seen_colon = true;
            } else if child.kind() == "=" {
                break;
            }
            continue;
        }
        if seen_colon && crate::kotlin::syntax::KOTLIN_TYPE_NODE_KINDS.contains(&child.kind()) {
            return Some(node_text_trimmed(child, source));
        }
    }
    None
}

/// Non-annotation modifier keywords (`private sealed data ...`) as a signature
/// prefix with a trailing space, or an empty string.
fn kotlin_modifier_prefix(node: Node<'_>, source: &str) -> String {
    let Some(modifiers) = first_named_child(node, "modifiers") else {
        return String::new();
    };
    let mut parts = Vec::new();
    let mut cursor = modifiers.walk();
    for modifier in modifiers.children(&mut cursor) {
        if modifier.kind() == "annotation" {
            continue;
        }
        let text = node_text_trimmed(modifier, source);
        if text.is_empty() {
            continue;
        }
        parts.push(text.to_string());
    }
    crate::format_modifier_prefix(parts)
}

/// Class/interface signature: the source header (modifiers through primary
/// constructor and supertype list) with whitespace collapsed, opened with `{`
/// to pair with the skeleton renderer's closing `}`.
fn kotlin_class_signature(node: Node<'_>, source: &str) -> String {
    let body_start = first_named_child(node, "class_body")
        .or_else(|| first_named_child(node, "enum_class_body"))
        .map(|body| body.start_byte())
        .unwrap_or(node.end_byte());
    format!(
        "{} {{",
        crate::source_header(source, node.start_byte(), body_start)
    )
}

/// `nested` is whether the declaration has an owning class-like declaration.
/// The declaration walk indexes class-like declarations only at top level and
/// in class-like bodies, never in function bodies, so a nested declaration is
/// always a member.
fn kotlin_class_like_metadata(node: Node<'_>, source: &str, nested: bool) -> SignatureMetadata {
    // Only an `inner class` holds the enclosing instance. Every other nested
    // class-like declaration, including every `object` and `companion object`,
    // compiles to a JVM static nested class and does not see the enclosing
    // class's type parameters. Published-signature consumers read this instead
    // of re-parsing the declaring file to find that boundary.
    let holds_no_enclosing_instance = nested && !kotlin_has_modifier(node, "inner");
    // Interface-ness follows the JVM shape Java records: an `interface`, a
    // `fun interface` and an `annotation class` all compile to interfaces.
    let is_interface = matches!(
        kotlin_class_like_kind(node),
        Some(KotlinClassLikeKind::Interface | KotlinClassLikeKind::Annotation)
    );
    SignatureMetadata::new(kotlin_class_signature(node, source), Vec::new())
        .with_recorded_type_parameters(kotlin_declared_type_parameter_names(node, source))
        .with_class_like_static(holds_no_enclosing_instance)
        .with_source_declared_visibility(kotlin_callable_declared_visibility(node, source))
        .with_class_like_interface(is_interface)
}

/// Callable signature: the function header (modifiers, `fun`, receiver, name,
/// parameters, return type) with the body elided.
fn kotlin_callable_header(node: Node<'_>, source: &str) -> String {
    let body_start = first_named_child(node, "function_body")
        .map(|body| body.start_byte())
        .unwrap_or(node.end_byte());
    crate::source_header(source, node.start_byte(), body_start)
}

struct KotlinParameterFacts {
    overload_tokens: Vec<String>,
    metadata: Vec<ParameterMetadata>,
    /// The written type of each parameter, `vararg`-prefixed where declared:
    /// what tells same-named overloads apart (see `kotlin_signature_key`).
    key_types: Vec<String>,
    required: usize,
    repeated: bool,
}

impl KotlinParameterFacts {
    fn empty() -> Self {
        kotlin_parameter_facts_from(Vec::new(), Vec::new(), 0, false)
    }
}

/// Overload-discriminating key stored on Kotlin callable `CodeUnit`s (the
/// `scala_method_signature_key` shape): extension receiver, generic arity and
/// the written type of every value parameter, e.g. `extension (Int)[1](T, String?)`.
/// Same-named overloads must be distinct `CodeUnit`s, or every per-overload
/// fact (range, signature, the definition a resolved call projects to)
/// collapses onto the first overload.
fn kotlin_signature_key(
    type_parameters: Option<Node<'_>>,
    receiver: Option<Node<'_>>,
    facts: &KotlinParameterFacts,
    source: &str,
) -> String {
    let mut key = String::new();
    if let Some(receiver) = receiver {
        key.push_str("extension (");
        key.push_str(&collapse_whitespace(node_text(receiver, source)));
        key.push(')');
    }
    let generic_arity = type_parameters.map_or(0, |parameters| {
        named_children_of(parameters)
            .into_iter()
            .filter(|child| child.kind() == "type_parameter")
            .count()
    });
    if generic_arity > 0 {
        key.push_str(&format!("[{generic_arity}]"));
    }
    key.push('(');
    key.push_str(&facts.key_types.join(", "));
    key.push(')');
    key
}

fn kotlin_parameter_key_type(parameter: Node<'_>, vararg: bool, source: &str) -> String {
    let type_text = kotlin_binding_type_node(parameter)
        .map(|type_node| collapse_whitespace(node_text(type_node, source)))
        .unwrap_or_else(|| collapse_whitespace(node_text(parameter, source)));
    if vararg {
        format!("vararg {type_text}")
    } else {
        type_text
    }
}

/// Whether a parameter's modifier list marks it `vararg`.
pub fn kotlin_modifiers_mark_vararg(modifiers: Node<'_>, source: &str) -> bool {
    has_token_child(modifiers, "vararg")
        || named_children_of(modifiers)
            .into_iter()
            .any(|modifier| node_text_trimmed(modifier, source) == "vararg")
}

fn kotlin_parameter_metadata(parameter: Node<'_>, source: &str) -> ParameterMetadata {
    let metadata = ParameterMetadata::new(
        collapse_whitespace(node_text(parameter, source)),
        parameter.start_byte(),
        parameter.end_byte(),
    );
    match first_named_child(parameter, "simple_identifier") {
        Some(name) => metadata.with_name(kotlin_identifier_text(name, source)),
        None => metadata,
    }
}

fn kotlin_parameter_facts_from(
    metadata: Vec<ParameterMetadata>,
    key_types: Vec<String>,
    optional: usize,
    repeated: bool,
) -> KotlinParameterFacts {
    KotlinParameterFacts {
        overload_tokens: Vec::new(),
        required: metadata.len().saturating_sub(optional),
        metadata,
        key_types,
        repeated,
    }
}

fn kotlin_overload_parameter_tokens(ty: Option<Node<'_>>, source: &str) -> Vec<String> {
    use brokk_bifrost_core::analyzer::tree_walk::{
        canonical_type_tokens_redirecting, overload_parameter_tokens,
    };
    let Some(ty) = ty else {
        return overload_parameter_tokens(None, source);
    };
    let mut tokens = vec!["<parameter>".to_owned()];
    tokens.extend(canonical_type_tokens_redirecting(ty, source, &|node| {
        (node.kind() == "parameter")
            .then(|| kotlin_binding_type_node(node))
            .flatten()
    }));
    tokens
}

/// Parameter facts for a `function_value_parameters` list.
///
/// The grammar's `_function_value_parameter` is a *hidden* rule
/// (`parameter_modifiers? parameter ('=' expression)?`), so tree-sitter inlines
/// its parts: both the modifiers and the `=` of a default are direct children
/// of the list, as siblings of the `parameter` they belong to. This therefore
/// walks the list's children in order, attributing each modifier run to the
/// parameter that follows it.
fn kotlin_function_parameter_facts(list: Node<'_>, source: &str) -> KotlinParameterFacts {
    let mut metadata = Vec::new();
    let mut overload_tokens = Vec::new();
    let mut key_types = Vec::new();
    let mut optional = 0usize;
    let mut repeated = false;
    let mut pending_vararg = false;
    let mut cursor = list.walk();
    for child in list.children(&mut cursor) {
        if child.is_named() && child.kind() == "parameter_modifiers" {
            pending_vararg = kotlin_modifiers_mark_vararg(child, source);
        } else if child.is_named() && child.kind() == "parameter" {
            if pending_vararg {
                repeated = true;
                // A `vararg` parameter accepts zero arguments, so it is not
                // required.
                optional += 1;
            }
            if pending_vararg {
                overload_tokens.push("<vararg>".to_owned());
            }
            overload_tokens.extend(kotlin_overload_parameter_tokens(
                kotlin_binding_type_node(child),
                source,
            ));
            key_types.push(kotlin_parameter_key_type(child, pending_vararg, source));
            pending_vararg = false;
            metadata.push(kotlin_parameter_metadata(child, source));
        } else if !child.is_named() && child.kind() == "=" {
            optional += 1;
        }
    }
    let mut facts = kotlin_parameter_facts_from(metadata, key_types, optional, repeated);
    facts.overload_tokens = overload_tokens;
    facts
}

/// Parameter facts for a `primary_constructor`'s `class_parameter` list.
///
/// Unlike a function parameter list, `class_parameter` is a *visible* rule that
/// owns its own modifiers and its own `("=" expression)?` default. Nothing
/// belonging to a parameter appears as a sibling, so each parameter must be
/// inspected individually — scanning the list's own children for `=` (as the
/// function form does) would never find a default and would report every
/// defaulted constructor parameter as required.
fn kotlin_class_parameter_facts(parameters: &[Node<'_>], source: &str) -> KotlinParameterFacts {
    let mut metadata = Vec::new();
    let mut overload_tokens = Vec::new();
    let mut key_types = Vec::new();
    let mut optional = 0usize;
    let mut repeated = false;
    for parameter in parameters {
        let vararg = first_named_child(*parameter, "modifiers")
            .or_else(|| first_named_child(*parameter, "parameter_modifiers"))
            .is_some_and(|modifiers| kotlin_modifiers_mark_vararg(modifiers, source));
        // The default's `=` is a token child of the parameter itself.
        if vararg || has_token_child(*parameter, "=") {
            optional += 1;
            repeated |= vararg;
        }
        if vararg {
            overload_tokens.push("<vararg>".to_owned());
        }
        overload_tokens.extend(kotlin_overload_parameter_tokens(
            kotlin_binding_type_node(*parameter),
            source,
        ));
        key_types.push(kotlin_parameter_key_type(*parameter, vararg, source));
        metadata.push(kotlin_parameter_metadata(*parameter, source));
    }
    let mut facts = kotlin_parameter_facts_from(metadata, key_types, optional, repeated);
    facts.overload_tokens = overload_tokens;
    facts
}

fn kotlin_signature_metadata(signature: String, facts: KotlinParameterFacts) -> SignatureMetadata {
    let arity = CallableArity::new(facts.required, facts.metadata.len(), facts.repeated);
    SignatureMetadata::new(signature, facts.metadata)
        .with_callable_arity(arity)
        .with_overload_discriminator(Some(
            brokk_bifrost_core::analyzer::tree_walk::overload_discriminator(facts.overload_tokens),
        ))
}

/// Arity values for one callable identity, or an empty set when one overload
/// has unknown arity and therefore remains a possible match for any call.
pub fn kotlin_callable_arities_from_metadata(
    metadata: &[SignatureMetadata],
) -> HashSet<CallableArity> {
    if metadata.is_empty()
        || metadata
            .iter()
            .any(|entry| entry.callable_arity().is_none())
    {
        return HashSet::default();
    }
    metadata
        .iter()
        .filter_map(SignatureMetadata::callable_arity)
        .collect()
}

/// Whether one recorded Kotlin callable overload can accept `arity` arguments.
pub fn kotlin_callable_metadata_accepts_arity(
    metadata: &[SignatureMetadata],
    arity: usize,
) -> bool {
    let arities = kotlin_callable_arities_from_metadata(metadata);
    arities.is_empty() || arities.iter().any(|recorded| recorded.accepts(arity))
}

fn kotlin_callable_signature_metadata(
    signature: String,
    mut facts: KotlinParameterFacts,
    node: Node<'_>,
    source: &str,
) -> SignatureMetadata {
    // Publishing the written return type and extension receiver here is what
    // keeps a consumer from having to re-read and re-parse the declaring file to
    // learn them (issue #1345). Both are recorded as *spelled*: resolution
    // belongs to the consumer and its scope, because a spelled type means
    // whatever the file that wrote it says it means.
    if let Some(receiver) = node.child_by_field_name("receiver") {
        facts.overload_tokens.push("<receiver>".to_owned());
        facts.overload_tokens.extend(
            brokk_bifrost_core::analyzer::tree_walk::canonical_type_tokens(receiver, source),
        );
    }
    kotlin_signature_metadata(signature, facts)
        .with_return_type_text(kotlin_declared_return_type_text(node, source))
        .with_return_type_identity(kotlin_nominal_type_identity(
            kotlin_declared_return_type_components(node, source),
        ))
        .with_extension_receiver_type(kotlin_extension_receiver_text(node, source))
        .with_extension_receiver_type_identity(kotlin_nominal_type_identity(
            kotlin_extension_receiver_components(node, source),
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    fn parse(source: &str) -> (ProjectFile, ParsedFile) {
        let file = ProjectFile::new(
            std::env::temp_dir().join("kotlin-declarations-tests"),
            "sample/Sample.kt",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&crate::kotlin::language::LANGUAGE.into())
            .expect("load Kotlin grammar");
        let tree = parser.parse(source, None).expect("parse Kotlin source");
        let parsed = parse_kotlin_file(&file, source, &tree);
        (file, parsed)
    }

    fn fq_names(parsed: &ParsedFile) -> Vec<String> {
        let mut names: Vec<String> = parsed
            .declarations()
            .iter()
            .map(|unit| unit.fq_name())
            .collect();
        names.sort();
        names
    }

    // Grammar/adapter boundary: package identifiers are distinct segments;
    // object_declaration and companion_object carry different authored roles.
    #[test]
    fn kotlin_callable_body_counts_cover_literals_and_bodies() {
        fn count(source: &str, name: &str) -> Option<u32> {
            let (_, parsed) = parse(source);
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
        assert_eq!(count("fun f() {}", "f"), Some(0));
        assert_eq!(count("fun f() = run { 1 }", "f"), Some(4));
        for literal in ["1", "1L", "1u", "1uL", "0x10L", "0b10u"] {
            assert_eq!(count(&format!("fun f() = {literal}"), "f"), Some(1));
        }
        let literal_interp = count(r#"fun f() = "${1}""#, "f");
        assert!(literal_interp.is_some());
        for expression in [
            "1L",
            "1u",
            "1uL",
            "0x10L",
            "0b10u",
            "'a'",
            "'\\n'",
            r#""hello""#,
            r#"""""hello"""""#,
            r#""""#,
            "/* c */ 1L",
        ] {
            assert_eq!(
                count(&format!("fun f() = \"${{{expression}}}\""), "f"),
                literal_interp,
                "{expression}"
            );
        }
        assert!(count(r#"fun f(x: Int) = "${"a$x"}""#, "f").unwrap() > literal_interp.unwrap());
        let interp = count(r#"fun f(x: Int) = "$x""#, "f");
        assert!(interp.is_some());
        assert_eq!(interp, count(r#"fun f(x: Int) = "prefix $x suffix""#, "f"));
        assert_eq!(
            interp,
            count("fun f(x: Int) = \"\"\"prefix $x suffix\"\"\"", "f")
        );
        assert!(count("class C { constructor(x: Int) { f(x) } }", "C").is_some_and(|n| n > 0));
        assert_eq!(
            count("class C { constructor(x: Int) { /* note */ } }", "C"),
            Some(0)
        );
        assert_eq!(
            count("class C(x: Int) { constructor() : this(1) }", "C"),
            None
        );

        assert!(count("fun f() { val x = { 1 + 2 } }", "f").unwrap() > 0);
        assert_eq!(count("fun f() = \"unterminated", "f"), None);

        let a = count("fun f(x: Int) = g(x, 1)", "f");
        let b = count("fun f(longName: Int) = g(\n longName, 123,\n)", "f");
        assert!(a.is_some_and(|n| n > 0));
        assert_eq!(a, b);
        assert_eq!(
            count("fun f() = \"short\"", "f"),
            count("fun f() = \"longer text\"", "f")
        );
        assert_eq!(
            count("fun f(x: Int) = \"short $x\"", "f"),
            count("fun f(y: Int) = \"much longer $y\"", "f")
        );
        let simple = count("fun f(x: Int) = \"short $x\"", "f").unwrap();
        let complex = count("fun f(x: Int) = \"prefix ${x + 1}\"", "f").unwrap();
        assert!(complex > simple);
        assert_eq!(count("fun f() { val x = (1 + ) }", "f"), None);
        assert!(count("class C { constructor(x: Int) {} }", "C").is_some());
        assert_eq!(
            count("abstract class C { abstract fun f(): Int }", "f"),
            None
        );
    }

    #[test]
    fn declaration_shape_grammar_boundary() {
        let source = r#"package a.b.c
object Registry
class _Cache {
    object Named
    companion object Factory
    class `odd name`
}
class Host { companion object }
val String.wordCount: Int get() = length
val count: Int = 0
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut stack = vec![tree.root_node()];
        let mut grammar_shapes = Vec::new();
        let mut receivers = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "property_declaration"
                && let Some(receiver) = node.child_by_field_name("receiver")
            {
                receivers.push(&source[receiver.byte_range()]);
            }
            if matches!(
                node.kind(),
                "class_declaration" | "object_declaration" | "companion_object"
            ) {
                let name = first_named_child(node, "type_identifier")
                    .map(|name| &source[name.byte_range()]);
                grammar_shapes.push((node.kind(), name));
            }
            let mut cursor = node.walk();
            stack.extend(
                node.named_children(&mut cursor)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev(),
            );
        }
        assert_eq!(receivers, ["String"]);
        assert_eq!(
            grammar_shapes,
            [
                ("object_declaration", Some("Registry")),
                ("class_declaration", Some("_Cache")),
                ("object_declaration", Some("Named")),
                ("companion_object", Some("Factory")),
                ("class_declaration", Some("`odd name`")),
                ("class_declaration", Some("Host")),
                ("companion_object", None),
            ]
        );
        let (_, parsed) = parse(source);
        let expected = [
            ("Registry", vec!["Registry"], false, None),
            ("_Cache", vec!["_Cache"], false, None),
            ("Named", vec!["_Cache", "Named"], false, None),
            ("Factory", vec!["_Cache", "Factory"], true, None),
            ("odd name", vec!["_Cache", "odd name"], false, None),
            ("Host", vec!["Host"], false, None),
            ("Companion", vec!["Host", "Companion"], true, None),
            ("wordCount", vec!["wordCount"], false, Some("String")),
            ("count", vec!["count"], false, None),
        ];
        assert_eq!(parsed.declarations().len(), expected.len());
        for (name, suffix, companion, receiver) in expected {
            let unit = parsed
                .declarations()
                .iter()
                .find(|unit| unit.identifier() == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            let mut segments = vec!["a", "b", "c"];
            segments.extend(suffix);
            assert_eq!(unit.fq_segment_texts(), segments, "{name}");
            assert_eq!(
                &unit.fq_segments_debug()[..3],
                &[
                    ("Package", "a".into()),
                    ("Package", "b".into()),
                    ("Package", "c".into())
                ]
            );
            let metadata = &parsed.signature_metadata[unit][0];
            assert_eq!(metadata.is_companion_object(), companion, "{name}");
            assert_eq!(metadata.extension_receiver_type(), receiver, "{name}");
            if name == "wordCount" {
                assert_eq!(metadata.return_type_text(), Some("Int"));
                assert_eq!(
                    metadata
                        .extension_receiver_type_identity()
                        .unwrap()
                        .nominal_name()
                        .unwrap()
                        .path(),
                    &["String"]
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#2602: Kotlin constructor metadata was missing from usage-scan candidates and caused a timeout"
    )]
    fn constructor_signatures_record_constructor_metadata() {
        let source = r#"package constructors

class Widget(val value: Int) {
    constructor() : this(0)
}
"#;
        let (_, parsed) = parse(source);
        let mut constructors: Vec<_> = parsed
            .declarations()
            .iter()
            .filter(|unit| unit.fq_name() == "constructors.Widget.Widget")
            .collect();
        constructors.sort_by_key(|unit| unit.signature());
        assert_eq!(
            constructors
                .iter()
                .map(|unit| unit.signature())
                .collect::<Vec<_>>(),
            [Some("()"), Some("(Int)")],
            "primary and secondary constructors are distinct overloads"
        );
        for constructor in constructors {
            let metadata = parsed
                .signature_metadata
                .get(constructor)
                .expect("constructors publish signature metadata");
            assert_eq!(metadata.len(), 1);
            assert!(metadata[0].callable_is_constructor());
        }
    }

    #[test]
    #[hardwon(
        "#7097: Kotlin overloads collapsed into one CodeUnit, so definitions showed the first overload"
    )]
    fn overloads_are_distinct_units_keyed_by_written_signature() {
        let source = r#"package sample
object Sinks {
    fun sink(value: Int) {}
    fun sink(value: String?) {}
    fun sink(vararg values: Int) {}
    fun <T> sink(value: T, other: List<T>) {}
    fun Int.sink() {}
}
"#;
        let (_, parsed) = parse(source);
        let mut keys: Vec<_> = parsed
            .declarations()
            .iter()
            .filter(|unit| unit.fq_name() == "sample.Sinks.sink")
            .map(|unit| {
                unit.signature()
                    .expect("Kotlin callables carry a signature key")
            })
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "(Int)",
                "(String?)",
                "(vararg Int)",
                "[1](T, List<T>)",
                "extension (Int)()"
            ]
        );
    }

    #[test]
    fn malformed_source_recovers_surrounding_declarations() {
        let source = r#"package broken

fun ok(): Int = 1

fun bad(value: Int): Int = when (value) {
    0 ->
    else -> value
}

class Survivor {
    fun still(): Int = 2
}
"#;
        let (_, parsed) = parse(source);
        let names = fq_names(&parsed);
        assert!(names.iter().any(|name| name == "broken.ok"));
        assert!(names.iter().any(|name| name == "broken.Survivor"));
        assert!(names.iter().any(|name| name == "broken.Survivor.still"));
    }

    #[test]
    fn canonical_source_links_preserve_overloads_and_destructuring() {
        let source = r#"package sample
class Box(val seed: Int) {
    constructor() : this(0)
    fun run(): Int = seed
    fun run(value: Int): Int = value
}
val (first, second) = pair()
"#;
        let (_, parsed) = parse(source);
        let facts = parsed
            .source_facts
            .as_ref()
            .expect("canonical Kotlin facts");
        for (declaration, unit) in &parsed.source_declaration_units {
            let declaration = facts.occurrences.declaration(*declaration);
            let occurrence = facts.occurrences.occurrence(declaration.occurrence);
            assert!(parsed.declaration_ranges(unit).contains(&occurrence.range));
            if unit.is_class() || unit.is_function() {
                assert!(
                    facts
                        .structural
                        .nodes()
                        .iter()
                        .any(|node| node.occurrence == declaration.occurrence),
                    "display and structural declarations must share source identity: {unit:?}"
                );
            }
        }
        let bindings: Vec<_> = parsed
            .source_declaration_units
            .iter()
            .filter(|(_, unit)| matches!(unit.identifier(), "first" | "second"))
            .map(|(id, _)| facts.occurrences.declaration(*id))
            .collect();
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].occurrence, bindings[1].occurrence);
        assert_ne!(bindings[0].name, bindings[1].name);
        let overloads: Vec<_> = parsed
            .source_declaration_metadata
            .iter()
            .filter(|link| link.unit.identifier() == "run")
            .collect();
        assert_eq!(overloads.len(), 2);
        assert_ne!(overloads[0].declaration, overloads[1].declaration);
        assert_ne!(overloads[0].unit, overloads[1].unit);
    }

    #[test]
    fn canonical_walk_retains_body_syntax_without_indexing_local_declarations() {
        use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
        let source = "fun outer() { fun local() = Target.build(); local() }";
        let (_, parsed) = parse(source);
        assert_eq!(fq_names(&parsed), ["outer"]);
        assert!(parsed.type_identifiers.contains("Target"));
        let facts = parsed
            .source_facts
            .as_ref()
            .expect("canonical Kotlin facts");
        assert_eq!(
            facts
                .structural
                .nodes()
                .iter()
                .filter(|node| node.kind == NormalizedKind::Call)
                .count(),
            2
        );
        assert!(facts.structural.nodes().iter().any(|node| {
            let range = facts.occurrences.occurrence(node.occurrence).range;
            source[range.start_byte..range.end_byte].starts_with("fun local")
        }));
    }

    #[test]
    fn canonical_imports_keep_alias_and_wildcard_binder_spans() {
        let source = "package sample\nimport a.Widget as Alias\nimport b.*\nfun use() {}";
        let (_, parsed) = parse(source);
        let facts = parsed
            .source_facts
            .as_ref()
            .expect("canonical Kotlin facts");
        assert_eq!(parsed.imports.len(), 2);
        for (import, id) in parsed.imports.iter().zip(&facts.generic_imports) {
            assert_eq!(
                *import,
                facts.imports[id.index()].import_info(&facts.occurrences)
            );
        }
        let alias = parsed.imports[0].binder_span.expect("alias binder");
        assert_eq!(&source[alias.start_byte..alias.end_byte], "Alias");
        assert!(parsed.imports[1].binder_span.is_none());
    }

    #[test]
    fn callable_arity_tracks_defaults_and_vararg() {
        let source = r#"package arity

fun spread(vararg parts: String): String = parts.joinToString()
fun mixed(a: Int, b: Int = 2, c: String = "x"): Int = a + b
"#;
        let (_, parsed) = parse(source);
        let arity_of = |fq: &str| {
            parsed
                .declarations()
                .iter()
                .find(|unit| unit.fq_name() == fq)
                .and_then(|unit| parsed.signature_metadata.get(unit))
                .and_then(|entries| entries.first())
                .and_then(SignatureMetadata::callable_arity)
                .expect("callable arity")
        };
        let spread = arity_of("arity.spread");
        assert!(spread.accepts(0) && spread.accepts(5));
        let mixed = arity_of("arity.mixed");
        assert!(mixed.accepts(1) && mixed.accepts(3) && !mixed.accepts(0) && !mixed.accepts(4));
    }

    #[test]
    fn parameter_names_and_enum_owner_types_are_primary_metadata() {
        let (_, parsed) = parse(
            "package sample\nclass Box(val seed: Int) {\nfun run(vararg `odd name`: String) {}\n}\nenum class Mode { FAST }\n",
        );
        let metadata = |name: &str| {
            parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.fq_name() == name)
                .expect("declaration metadata")
                .1
        };
        assert_eq!(
            metadata("sample.Box.Box")[0].parameters()[0].name(),
            Some("seed")
        );
        assert_eq!(
            metadata("sample.Box.run")[0].parameters()[0].name(),
            Some("odd name")
        );
        let owner = metadata("sample.Mode.FAST")[0]
            .return_type_identity()
            .and_then(StructuredTypeIdentity::nominal_name)
            .expect("enum owner type");
        assert_eq!(owner.path(), &["sample", "Mode"]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2912: Kotlin receiver metadata distinguishes extension, instance, companion, and object callables"
    )]
    fn callable_metadata_records_kotlin_receiver_contracts_structurally() {
        let source = r#"package contracts

fun free(value: Int): Int = value

private fun hidden(value: Int): Int = value

internal fun module(value: Int): Int = value

fun Int.shifted(by: Int): Int = this + by

interface Drawable {
    fun draw(): String
}

class Widget {
    fun render(target: String): String = target

    companion object {
        fun build(spec: String): String = spec
    }
}

object Registry {
    fun register(name: String): String = name
}
"#;
        let (_, parsed) = parse(source);
        let entry = |fq_name: &str| {
            parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.fq_name() == fq_name)
                .unwrap_or_else(|| {
                    panic!(
                        "missing Kotlin declaration {fq_name}; recorded {:?}",
                        parsed
                            .signature_metadata
                            .keys()
                            .map(CodeUnit::fq_name)
                            .collect::<Vec<_>>()
                    )
                })
        };
        let modifiers = |fq_name: &str| {
            let (_, entries) = entry(fq_name);
            let metadata = entries
                .first()
                .unwrap_or_else(|| panic!("{fq_name} carries no signature metadata"));
            assert!(
                metadata.callable_modifiers_recorded(),
                "{fq_name} must record that the walk read its modifier nodes"
            );
            (
                metadata.callable_is_static(),
                metadata.callable_is_constructor(),
                metadata.callable_declared_visibility(),
            )
        };

        assert_eq!(
            modifiers("contracts.free"),
            (false, false, Some(DeclaredVisibility::Public)),
            "a top-level function is reached by its package path, not a receiver"
        );
        assert_eq!(
            modifiers("contracts.hidden"),
            (false, false, Some(DeclaredVisibility::Private))
        );
        assert_eq!(
            modifiers("contracts.module"),
            (false, false, Some(DeclaredVisibility::Internal))
        );
        assert_eq!(
            modifiers("contracts.Drawable.draw"),
            (false, false, Some(DeclaredVisibility::Public)),
            "an interface member is dispatched through a receiver value"
        );
        assert_eq!(
            modifiers("contracts.Widget.render"),
            (false, false, Some(DeclaredVisibility::Public)),
            "a class member is an instance member"
        );
        assert_eq!(
            modifiers("contracts.Widget.Companion.build"),
            (true, false, Some(DeclaredVisibility::Public)),
            "a companion object is a singleton: `Widget.build()` binds no receiver"
        );
        assert_eq!(
            modifiers("contracts.Registry.register"),
            (true, false, Some(DeclaredVisibility::Public)),
            "an object is a singleton: `Registry.register()` binds no receiver"
        );
        assert_eq!(
            modifiers("contracts.shifted"),
            (false, false, Some(DeclaredVisibility::Public)),
            "an extension function's receiver is the extended value, not its owner"
        );
        let (_, extension_entries) = entry("contracts.shifted");
        assert!(
            extension_entries
                .first()
                .expect("signature metadata")
                .extension_receiver_type()
                .is_some(),
            "the extended type stays the published extension fact"
        );
    }

    #[test]
    fn kts_scripts_index_declarations_but_not_statements() {
        let source = r#"val greeting = "hello"

fun shoutGreeting(): String = greeting.uppercase()

class ScriptHelper {
    fun help(): String = shoutGreeting()
}

println(shoutGreeting())
"#;
        let (_, parsed) = parse(source);
        let names = fq_names(&parsed);
        assert!(names.iter().any(|name| name == "greeting"));
        assert!(names.iter().any(|name| name == "shoutGreeting"));
        assert!(names.iter().any(|name| name == "ScriptHelper.help"));
        // The trailing println statement is script code, not a declaration.
        assert!(!names.iter().any(|name| name.contains("println")));
    }

    /// Published-signature consumers stop an enclosing type-parameter walk at
    /// a declaration that holds no enclosing instance, and tell an `inner
    /// class` from a nested one, without re-parsing the declaring file. The
    /// local class and the anonymous object are not declarations, so they
    /// publish no flag that a consumer could misread.
    #[test]
    fn nested_class_likes_publish_whether_they_hold_an_enclosing_instance() {
        let source = r#"
package p

class Outer<T> {
    class Nested
    inner class Inner {
        class NestedInInner
        inner class InnerInInner
    }
    private inner class PrivateInner
    object Singleton {
        class InSingleton
    }
    companion object {
        class InCompanion
    }
    interface Port {
        class InPort
    }
    enum class Mode {
        ON;
        class InMode
    }
    annotation class Marker
    data class Row(val v: Int)
    value class Id(val raw: Int)
    sealed class Shape
    fun local() {
        class Local
        object : Port {}
    }
}

object TopLevelObject
interface TopLevelPort
"#;
        let (_, parsed) = parse(source);
        let mut flags: Vec<(String, bool)> = parsed
            .declarations()
            .iter()
            .filter(|unit| unit.is_class())
            .map(|unit| {
                let [metadata] = parsed.signature_metadata[unit].as_slice() else {
                    panic!("{unit:?} has one metadata row");
                };
                (
                    unit.short_name().to_string(),
                    metadata.class_like_is_static(),
                )
            })
            .collect();
        flags.sort();
        let expected: Vec<(String, bool)> = [
            ("Outer", false),
            ("Outer.Companion", true),
            ("Outer.Companion.InCompanion", true),
            ("Outer.Id", true),
            ("Outer.Inner", false),
            ("Outer.Inner.InnerInInner", false),
            ("Outer.Inner.NestedInInner", true),
            ("Outer.Marker", true),
            ("Outer.Mode", true),
            ("Outer.Mode.InMode", true),
            ("Outer.Nested", true),
            ("Outer.Port", true),
            ("Outer.Port.InPort", true),
            ("Outer.PrivateInner", false),
            ("Outer.Row", true),
            ("Outer.Shape", true),
            ("Outer.Singleton", true),
            ("Outer.Singleton.InSingleton", true),
            ("TopLevelObject", false),
            ("TopLevelPort", false),
        ]
        .into_iter()
        .map(|(name, flag)| (name.to_string(), flag))
        .collect();
        assert_eq!(flags, expected);
    }
}

#[cfg(test)]
mod type_parameter_metadata_tests {
    use super::*;
    use tree_sitter::Parser;

    /// A Kotlin type declaration records its own type-parameter list, so a
    /// nongeneric class is a proven zero rather than the unread list an empty
    /// `type_parameters` used to mean (#1651). An `object` and a `companion
    /// object` cannot be generic, and record that as the zero it is.

    #[test]
    fn kotlin_type_declarations_record_their_type_parameters() {
        let source = r#"package com.example

class Foo
class Box<T>(val value: T)
interface Pair<K, V>
object Registry
typealias Rows<T> = List<T>

fun <T> identity(value: T): T = value
"#;
        let file = ProjectFile::new(
            std::env::temp_dir().join("kotlin-type-parameter-metadata-tests"),
            "sample/Sample.kt",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&crate::kotlin::language::LANGUAGE.into())
            .expect("load Kotlin grammar");
        let tree = parser.parse(source, None).expect("parse Kotlin source");
        let parsed = parse_kotlin_file(&file, source, &tree);

        crate::test_support::assert_recorded_type_parameter_counts(
            &parsed,
            &[
                ("Box", 1),
                ("Foo", 0),
                ("Pair", 2),
                ("Registry", 0),
                ("Rows", 1),
            ],
        );
    }
}

#[cfg(test)]
mod class_like_visibility_tests {
    use super::*;
    use tree_sitter::Parser;

    /// Java's member-type and wildcard-import lookups read a Kotlin type's
    /// declared visibility and interface-ness from its published signature.
    /// The visibility is the type's own modifier, never its constructor's, and
    /// `fun interface` and `annotation class` are JVM interfaces as in Java.
    #[test]
    fn class_like_visibility_and_interface_kind() {
        use DeclaredVisibility::*;

        let source = r#"package pkg
class Host {
    protected class Nested
    private inner class Inner
    private companion object {}
}
internal class Module
private class Hidden
internal object Registry {}
interface Contract
fun interface Action { fun run() }
annotation class Marker
enum class Color { RED }
sealed interface Closed
data class Record(val x: Int)
class C private constructor(x: Int)
"#;
        let file = ProjectFile::new(
            std::env::temp_dir().join("kotlin-class-like-visibility-tests"),
            "sample/Sample.kt",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&crate::kotlin::language::LANGUAGE.into())
            .expect("load Kotlin grammar");
        let tree = parser.parse(source, None).expect("parse Kotlin source");
        let parsed = parse_kotlin_file(&file, source, &tree);

        let mut actual = parsed
            .declarations()
            .iter()
            .filter(|unit| unit.is_class())
            .map(|unit| {
                let [metadata] = parsed.signature_metadata[unit].as_slice() else {
                    panic!("{unit:?} has one metadata row");
                };
                (
                    unit.short_name(),
                    metadata.callable_declared_visibility(),
                    metadata.class_like_is_interface(),
                )
            })
            .collect::<Vec<_>>();
        actual.sort_unstable_by_key(|row| row.0);
        assert_eq!(
            actual,
            [
                ("Action", Some(Public), true),
                ("C", Some(Public), false),
                ("Closed", Some(Public), true),
                ("Color", Some(Public), false),
                ("Contract", Some(Public), true),
                ("Hidden", Some(Private), false),
                ("Host", Some(Public), false),
                ("Host.Companion", Some(Private), false),
                ("Host.Inner", Some(Private), false),
                ("Host.Nested", Some(Protected), false),
                ("Marker", Some(Public), true),
                ("Module", Some(Internal), false),
                ("Record", Some(Public), false),
                ("Registry", Some(Internal), false),
            ]
        );
    }
}
