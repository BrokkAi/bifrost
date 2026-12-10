use crate::imports::parse_ruby_load_syntax;
use crate::local_bindings::PrimaryLocalBindings;
use crate::mixins::{
    RubyConstantPath, RubySuperclass, encode_mixin_relation, encode_superclass_relation,
    is_constant_path, mixin_specs_for_call,
};
use crate::structural::{RUBY_STRUCTURAL_SPEC, is_nested_scope_root, is_value_read_position};
use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::model::{
    CodeUnitType, DispatchExtensibility, RubyMethodDispatchMode, SignatureMetadata,
};
use brokk_bifrost_core::analyzer::parsed_file::{
    ParsedFile, ParsedSourceFacts, SourceDeclarationMetadataLink, SourceImportFact,
};
use brokk_bifrost_core::analyzer::ruby_facts::{RubyLoadFact, RubySourceFacts};
use brokk_bifrost_core::analyzer::rust_facts::RustItemSourceFacts;
use brokk_bifrost_core::analyzer::source_facts::{
    PrimarySourceFactCollector, SourceDeclarationId, SourceImportId,
};
use brokk_bifrost_core::analyzer::structural::callable::CallSiteContext;
use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollector;
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_core::analyzer::structural::materialization::{
    GenerationKind, MaterializationRecord,
};
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::structural::spec::{CompiledKinds, StructuralSpec};
use brokk_bifrost_core::analyzer::tree_walk::{
    ParentIndex, first_named_descendant_of_kind_inclusive, node_range,
};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::borrow::Cow;
use tree_sitter::{Node, Parser, Tree};

/// Build the structured type/namespace chain for a sequence of Ruby class/
/// module name segments (already atomic AST-derived strings — see
/// [`extract_name_segments`], which walks `scope_resolution` nodes rather than
/// splitting `A::B` text). Ruby's `package_name` is always empty and its legacy
/// `short_name` joins EVERY namespace segment with a literal `$` (see this
/// module's doc comment on [`RubyVisitor`]): `module A; class B` yields `A$B`.
/// [`SegmentKind::Nested`] is the tag whose join renders a leading
/// `$` regardless of the previous segment's kind, and the very first segment of
/// a qualified name never gets a leading separator at all (there is no
/// preceding segment) — so tagging every namespace segment `Companion`
/// reproduces the `$`-joined chain exactly, including its first element.
fn ruby_type_chain_fq(segments: &[String]) -> FqName {
    let mut fq = FqName::new();
    for segment in segments {
        fq.push(segment_interner().intern(segment, SegmentKind::Nested));
    }
    fq
}

/// Extends a type/namespace chain with one trailing `Member` segment — the
/// structured counterpart of [`member_short_name`], which appends `.name`
/// after the `$`-joined chain.
fn ruby_member_fq(type_segments: &[String], name: &str) -> FqName {
    ruby_type_chain_fq(type_segments)
        .with_pushed(segment_interner().intern(name, SegmentKind::Member))
}

/// Parses Ruby source into a tree-sitter tree, or `None` if parsing fails.
pub fn parse_ruby_tree(source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_ruby::LANGUAGE.into())
        .expect("failed to load ruby parser");
    parser.parse(source, None)
}

/// Reads the source text backing a tree-sitter node.
pub use brokk_bifrost_core::analyzer::common::node_source_text as ruby_node_text;

/// Walks a Ruby file and emits its declarations into `parsed`.
///
/// Ruby symbol identity follows the shared `CodeUnit` scheme used by every
/// bifrost analyzer: `package_name` is empty, nested namespaces/types are joined
/// in `short_name` with `$`, and a type's members are appended after a `.`. So
/// `module A; class B; def c` yields `A$B` (class) and `A$B.c` (method), which
/// `CodeUnit::identifier` resolves back to `B` and `c`.
pub struct RubyVisitor<'a> {
    pub file: &'a ProjectFile,
    pub source: &'a str,
    pub parsed: &'a mut ParsedFile,
    pub source_facts: PrimarySourceFactCollector<'a>,
    pub imports: Vec<SourceImportFact>,
    pub import_by_node: HashMap<usize, SourceImportId>,
    pub generic_imports: Vec<SourceImportId>,
    pub ruby: RubySourceFacts,
    pub field_contexts: HashMap<usize, usize>,
    pub field_owners: Vec<RubyFieldContext>,
    pub current_module: Option<usize>,
    pub module_functions: HashMap<usize, RubyModuleFunctions>,
    pub pending_dispatch: Vec<RubyPendingDispatch>,
    pub mixin_roots: HashMap<usize, usize>,
    pub mixin_containers: Vec<RubyMixinContainer>,
}

/// A pending traversal step: visit `node` as a statement within the enclosing
/// type's `segments`/`parent` context. The visitor uses an explicit stack of
/// these instead of native recursion so deeply nested input cannot overflow the
/// call stack (per AGENTS.md, and mirroring the Python visitor).
struct RubyWork<'tree> {
    node: Node<'tree>,
    segments: Vec<String>,
    parent: Option<CodeUnit>,
}

/// The per-subtree state the declaration walk carries from a node to its
/// children. [`RubyVisitor::descend`] computes the lexical, mixin and module
/// transitions on entry; `fields` changes only after the node's own statement
/// has been visited, because that visit registers the field contexts.
#[derive(Clone, Copy, Default)]
struct RubyBodyContext {
    /// The field-declaring context assignments under this node belong to.
    fields: Option<usize>,
    /// Index into the walk's [`RubyLexicalScopes`].
    lexical_scope: usize,
    /// The innermost directly enclosing module, until a class, a method or a
    /// `module_function` call cuts it.
    module: Option<usize>,
    /// The mixin container whose `include`/`extend` calls this node may add to.
    mixin: Option<usize>,
}

/// The declaration walk's lexical scope table. Entry 0 is the top level; each
/// other entry is one `class`/`module` body: the segments of the namespace it
/// opens and the index of the entry that encloses it.
struct RubyLexicalScopes(Vec<(Vec<String>, usize)>);

impl RubyLexicalScopes {
    fn segments(&self, scope: usize) -> &[String] {
        &self.0[scope].0
    }

    fn push(&mut self, segments: Vec<String>, enclosing: usize) -> usize {
        self.0.push((segments, enclosing));
        self.0.len() - 1
    }

    /// `Module.nesting` inside `scope`: each enclosing body's `$`-joined
    /// namespace, innermost first.
    fn nesting(&self, mut scope: usize) -> Vec<String> {
        let mut nesting = Vec::new();
        while scope != 0 {
            let (segments, enclosing) = &self.0[scope];
            nesting.push(segments.join("$"));
            scope = *enclosing;
        }
        nesting
    }
}

#[derive(Default)]
pub struct RubyMixinContainer {
    owner: Option<(CodeUnit, Vec<(String, String)>)>,
    relations: Vec<(String, String)>,
    children: Vec<usize>,
}

#[derive(Default)]
pub struct RubyModuleFunctions {
    bare_start: Option<usize>,
    names: HashSet<String>,
}

pub struct RubyPendingDispatch {
    unit: CodeUnit,
    module: Option<usize>,
    name: String,
    start: usize,
    mode: RubyMethodDispatchMode,
}

#[derive(Clone)]
pub struct RubyFieldContext {
    segments: Vec<String>,
    parent: Option<CodeUnit>,
    scope: RubyFieldScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RubyFieldScope {
    Instance,
    ClassVariable,
    SingletonClass,
}

/// Pushes a node's named children as statement work items. Children are pushed
/// in reverse so the stack pops them in source order.
fn push_named_children<'tree>(
    node: Node<'tree>,
    segments: &[String],
    parent: Option<&CodeUnit>,
    stack: &mut Vec<RubyWork<'tree>>,
) {
    brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed_as(node, stack, |node| {
        RubyWork {
            node,
            segments: segments.to_vec(),
            parent: parent.cloned(),
        }
    });
}

impl RubyVisitor<'_> {
    pub fn visit_program(mut self, root: Node<'_>) {
        self.ruby.has_parse_errors = root.has_error();
        let spec = &RUBY_STRUCTURAL_SPEC;
        let kinds = CompiledKinds::compile(&tree_sitter_ruby::LANGUAGE.into(), spec.kind_table());
        let context = CallSiteContext::default();
        let mut bindings = PrimaryLocalBindings::default();
        let root_bindings = bindings.enter_scope(self.source, root, None);
        let mut structural = StructuralFactCollector::new(
            spec,
            self.source,
            &context,
            ParentIndex::new(root),
            usize::MAX,
            None,
        );
        let mut pending = Vec::new();
        push_named_children(root, &[], None, &mut pending);
        let mut statements: HashMap<usize, RubyWork<'_>> = pending
            .drain(..)
            .map(|work| (work.node.id(), work))
            .collect();
        let mut lexical_scopes = RubyLexicalScopes(vec![(Vec::new(), 0)]);
        let mut walk = vec![(root, None, root_bindings, RubyBodyContext::default())];
        while let Some((node, parent, inherited_bindings, enclosing)) = walk.pop() {
            let mut body = self.descend(node, enclosing, &mut lexical_scopes);
            let load_syntax = parse_ruby_load_syntax(node, self.source);
            self.ruby.has_parse_errors |= node.is_error() || node.is_missing();
            if let Some(boundary) = crate::diagnostics::runtime_boundary_for_node(
                node,
                self.source,
                load_syntax.as_ref(),
            ) {
                // Preserve the old right-to-left preorder boundary selection:
                // later sibling extents win, and an ancestor precedes its children.
                let range = node_range(node);
                if self.ruby.runtime_boundary.is_none_or(|(occurrence, _)| {
                    let previous = self.source_facts.occurrence(occurrence).range;
                    (range.end_byte, std::cmp::Reverse(range.start_byte))
                        > (previous.end_byte, std::cmp::Reverse(previous.start_byte))
                }) {
                    self.ruby.runtime_boundary =
                        Some((self.source_facts.intern_node(node), boundary));
                }
            }
            if let Some(syntax) = load_syntax {
                let import = SourceImportId::try_from_index(self.imports.len())
                    .expect("Ruby import ids fit u32");
                let declaration = self.source_facts.intern_node(node);
                let target = self.source_facts.intern_node(syntax.target);
                self.imports.push(SourceImportFact::from_import(
                    syntax.import,
                    declaration,
                    Some(target),
                    None,
                    Vec::new(),
                ));
                self.import_by_node.insert(node.id(), import);
                self.ruby.loads.push(RubyLoadFact {
                    import,
                    kind: syntax.kind,
                    has_receiver: syntax.has_receiver,
                    autoload_constant: syntax.constant.map(|constant| {
                        let mut name = lexical_scopes.segments(body.lexical_scope).to_vec();
                        name.push(constant);
                        name
                    }),
                });
            }
            let binding_scope = if node != root && is_nested_scope_root(node) {
                bindings.enter_scope(self.source, node, Some(inherited_bindings))
            } else {
                inherited_bindings
            };
            bindings.observe(self.source, binding_scope, node);
            if matches!(node.kind(), "identifier" | "constant") {
                let text = ruby_node_text(node, self.source).trim();
                if !text.is_empty() {
                    self.parsed.type_identifiers.insert(text.to_owned());
                }
            }
            let mut structural_parent = parent;
            if let Some(raw_kind) = kinds.kind_of(&node)
                && spec.should_extract(node, raw_kind)
            {
                let kind = if node.kind() == "identifier"
                    && is_value_read_position(node)
                    && !bindings.is_active(
                        binding_scope,
                        ruby_node_text(node, self.source),
                        node.start_byte(),
                    ) {
                    NormalizedKind::Call
                } else {
                    spec.refine_kind(
                        node,
                        raw_kind,
                        parent.map(|id| structural.normalized_kind(id)),
                        self.source,
                        &context,
                    )
                };
                let fact = structural
                    .enter(node, kind, parent, &mut self.source_facts)
                    .expect("Ruby structural collection is unbounded");
                let mut sink = structural.role_sink(&mut self.source_facts);
                spec.extract(node, kind, &mut sink);
                let parts = sink.into_parts();
                structural
                    .accept_roles(fact, parts)
                    .expect("Ruby structural roles are unbounded");
                structural_parent = Some(fact);
            }
            if matches!(
                node.kind(),
                "class" | "module" | "method" | "singleton_method" | "singleton_class"
            ) {
                body.fields = None;
            }
            let field_assignment = matches!(node.kind(), "assignment" | "operator_assignment")
                && body.fields.is_some();
            if let Some(index) = body.fields.filter(|_| field_assignment) {
                let context = self.field_owners[index].clone();
                self.visit_assignment(
                    node,
                    &context.segments,
                    context.parent.as_ref(),
                    Some(context.scope),
                );
            }
            if let Some(work) = statements.remove(&node.id()) {
                if !field_assignment {
                    // A superclass is evaluated outside the class body it names.
                    let outer_nesting = if node.kind() == "class" {
                        lexical_scopes.nesting(enclosing.lexical_scope)
                    } else {
                        Vec::new()
                    };
                    self.visit_statement(
                        node,
                        &work.segments,
                        work.parent.as_ref(),
                        &outer_nesting,
                        &mut pending,
                    );
                }
                statements.extend(pending.drain(..).map(|work| (work.node.id(), work)));
            }
            if let Some(context) = self.field_contexts.remove(&node.id()) {
                body.fields = Some(context);
            }
            // A field assignment is one declaration; its expression children
            // do not introduce additional field declarations in this projection.
            if matches!(node.kind(), "assignment" | "operator_assignment") {
                body.fields = None;
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed_as(
                node,
                &mut walk,
                |child| (child, structural_parent, binding_scope, body),
            );
        }
        assert!(
            statements.is_empty(),
            "Ruby statement admission must follow primary nodes"
        );
        // A class or module reopened in this file is one declaration with one
        // container per block, so its relations are the union of its blocks',
        // in source order. Ruby ignores a repeated `include` of one module, and
        // a reopened block may repeat its superclass; exact repeats are kept
        // once.
        let mut relations_by_owner: Vec<(CodeUnit, Vec<(String, String)>)> = Vec::new();
        let mut owner_slots: HashMap<CodeUnit, usize> = HashMap::default();
        for root in 0..self.mixin_containers.len() {
            let Some((owner, mut relations)) = self.mixin_containers[root].owner.take() else {
                continue;
            };
            if !self.parsed.contains_declaration(&owner) {
                continue;
            }
            let mut pending = vec![root];
            while let Some(container) = pending.pop() {
                relations.append(&mut self.mixin_containers[container].relations);
                pending.extend(self.mixin_containers[container].children.iter().copied());
            }
            let slot = *owner_slots.entry(owner.clone()).or_insert_with(|| {
                relations_by_owner.push((owner, Vec::new()));
                relations_by_owner.len() - 1
            });
            let owned = &mut relations_by_owner[slot].1;
            for relation in relations {
                if !owned.contains(&relation) {
                    owned.push(relation);
                }
            }
        }
        for (owner, relations) in relations_by_owner {
            if relations.is_empty() {
                self.parsed.raw_supertypes.remove(&owner);
                self.parsed.supertype_lookup_paths.remove(&owner);
            } else {
                self.parsed.set_raw_supertypes(
                    owner.clone(),
                    relations.iter().map(|(raw, _)| raw.clone()).collect(),
                );
                self.parsed.set_supertype_lookup_paths(
                    owner,
                    relations.into_iter().map(|(_, encoded)| encoded).collect(),
                );
            }
        }
        for pending in self.pending_dispatch {
            if !self.parsed.contains_declaration(&pending.unit) {
                continue;
            }
            let mode = if pending
                .module
                .and_then(|module| self.module_functions.get(&module))
                .is_some_and(|facts| {
                    facts.names.contains(&pending.name)
                        || facts.bare_start.is_some_and(|start| start < pending.start)
                }) {
                RubyMethodDispatchMode::ModuleFunction
            } else {
                pending.mode
            };
            self.parsed
                .set_ruby_method_dispatch_mode(pending.unit, mode);
        }
        let occurrences = self.source_facts.finish();
        self.parsed.imports = self
            .generic_imports
            .iter()
            .map(|id| self.imports[id.index()].import_info(&occurrences))
            .collect();
        self.parsed.source_facts = Some(ParsedSourceFacts {
            cpp: None,
            go: None,
            java: None,
            js_ts: None,
            ruby: Some(self.ruby),
            php: None,
            scala: None,
            python: None,
            source_bytes: self.source.len(),
            occurrences,
            structural: structural
                .finish(root)
                .expect("Ruby structural collection must finish"),
            native_site_occurrences: Vec::new(),
            native_declaration_sources: Vec::new(),
            declaration_visibilities: None,
            rust_declaration_properties: Vec::new(),
            rust_modules: None,
            rust_types: Vec::new(),
            rust_items: RustItemSourceFacts::default(),
            generic_imports: self.generic_imports,
            imports: self.imports,
            rust_import_contexts: Vec::new(),
        });
    }

    /// The body context `node` and its children see, given the context its
    /// parent passed down. Records a `module_function` it finds on the way.
    fn descend(
        &mut self,
        node: Node<'_>,
        enclosing: RubyBodyContext,
        lexical_scopes: &mut RubyLexicalScopes,
    ) -> RubyBodyContext {
        let mut body = enclosing;
        if matches!(node.kind(), "class" | "module")
            && let Some(name) = node.child_by_field_name("name")
        {
            let path = extract_name_path(name, self.source);
            let mut segments = if path.absolute {
                Vec::new()
            } else {
                lexical_scopes.segments(body.lexical_scope).to_vec()
            };
            segments.extend(path.segments);
            body.lexical_scope = lexical_scopes.push(segments, body.lexical_scope);
        }
        if let Some(root) = self.mixin_roots.remove(&node.id()) {
            body.mixin = Some(root);
        } else if let Some(container) = body.mixin {
            body.mixin = if node.kind() == "call" {
                let specs = if crate::mixins::is_mixin_call(node, self.source) {
                    let nesting = lexical_scopes.nesting(body.lexical_scope);
                    mixin_specs_for_call(node, self.source, &nesting)
                } else {
                    Vec::new()
                };
                self.mixin_containers[container]
                    .relations
                    .extend(specs.into_iter().map(|spec| {
                        let encoded = encode_mixin_relation(&spec);
                        (spec.path.joined(), encoded)
                    }));
                namespace_call_block(node, self.source)
                    .is_some()
                    .then(|| self.child_mixin_container(container))
            } else if is_descendable_container(node.kind()) {
                Some(self.child_mixin_container(container))
            } else {
                None
            };
        }
        // A method declared directly at this node belongs to the module that
        // encloses it, before this node's own kind cuts or opens one.
        self.current_module = body.module;
        match node.kind() {
            "module" => body.module = Some(node.id()),
            "class" | "method" | "singleton_method" => body.module = None,
            _ => {}
        }
        if let Some(owner) = body.module {
            let names = if node.kind() == "call"
                && node.child_by_field_name("method").is_some_and(|method| {
                    ruby_node_text(method, self.source).trim() == "module_function"
                }) {
                Some(module_function_names(node, self.source).collect::<Vec<_>>())
            } else if node.kind() == "identifier"
                && ruby_node_text(node, self.source).trim() == "module_function"
            {
                Some(Vec::new())
            } else {
                None
            };
            if let Some(names) = names {
                let facts = self.module_functions.entry(owner).or_default();
                if names.is_empty() && crate::syntax::ruby_first_call_argument(node).is_none() {
                    facts.bare_start = Some(
                        facts
                            .bare_start
                            .map_or(node.start_byte(), |start| start.min(node.start_byte())),
                    );
                } else {
                    facts.names.extend(names);
                }
                body.module = None;
            }
        }
        body
    }

    fn child_mixin_container(&mut self, parent: usize) -> usize {
        let child = self.mixin_containers.len();
        self.mixin_containers.push(RubyMixinContainer::default());
        self.mixin_containers[parent].children.push(child);
        child
    }

    fn record_declaration(
        &mut self,
        node: Node<'_>,
        name: Option<Node<'_>>,
        unit: CodeUnit,
    ) -> SourceDeclarationId {
        let declaration = self.source_facts.declare_node(node, name);
        self.parsed
            .source_declaration_units
            .push((declaration, unit));
        declaration
    }

    fn visit_statement<'tree>(
        &mut self,
        node: Node<'tree>,
        segments: &[String],
        parent: Option<&CodeUnit>,
        outer_nesting: &[String],
        stack: &mut Vec<RubyWork<'tree>>,
    ) {
        match node.kind() {
            "class" => self.visit_class_like(node, segments, parent, outer_nesting, false, stack),
            "module" => self.visit_class_like(node, segments, parent, outer_nesting, true, stack),
            "singleton_class" => {
                // `class << self` — its methods belong to the enclosing type.
                if let Some(body) = node.child_by_field_name("body") {
                    push_named_children(body, segments, parent, stack);
                }
            }
            "method" | "singleton_method" => self.visit_method(node, segments, parent),
            "assignment" | "operator_assignment" => {
                self.visit_assignment(node, segments, parent, None)
            }
            "call" => {
                self.visit_call(node, segments, parent);
                if let Some(block) = namespace_call_block(node, self.source) {
                    push_named_children(block, segments, parent, stack);
                }
            }
            kind if is_descendable_container(kind) => {
                push_named_children(node, segments, parent, stack);
            }
            _ => {}
        }
    }

    fn visit_class_like<'tree>(
        &mut self,
        node: Node<'tree>,
        segments: &[String],
        parent: Option<&CodeUnit>,
        outer_nesting: &[String],
        is_module: bool,
        stack: &mut Vec<RubyWork<'tree>>,
    ) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name_path = extract_name_path(name_node, self.source);
        if name_path.segments.is_empty() {
            return;
        }

        let parent = if name_path.absolute { None } else { parent };
        let mut new_segments = if name_path.absolute {
            Vec::new()
        } else {
            segments.to_vec()
        };
        new_segments.extend(name_path.segments);
        let short_name = new_segments.join("$");

        let kind = if is_module {
            CodeUnitType::Module
        } else {
            CodeUnitType::Class
        };
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            kind,
            String::new(),
            short_name,
            ruby_type_chain_fq(&new_segments),
        );
        // Ruby classes and modules are open: a second `module M` block in the
        // same file adds to the first one's namespace. Merge the occurrence
        // (one more range, the same unit and children) instead of replacing
        // the unit, which would drop everything the earlier block declared.
        self.parsed
            .add_code_unit(code_unit.clone(), node, self.source, parent.cloned(), None);
        self.record_declaration(node, Some(name_node), code_unit.clone());
        self.parsed
            .add_signature(code_unit.clone(), first_line(node, self.source));

        let owner_relations = ruby_superclass(node, self.source, outer_nesting)
            .into_iter()
            .map(|(raw, superclass)| (raw, encode_superclass_relation(&superclass)))
            .collect();
        let root = self.mixin_containers.len();
        self.mixin_containers.push(RubyMixinContainer {
            owner: Some((code_unit.clone(), owner_relations)),
            ..Default::default()
        });
        if let Some(body) = node.child_by_field_name("body") {
            self.mixin_roots.insert(body.id(), root);
        }

        self.field_contexts
            .insert(node.id(), self.field_owners.len());
        self.field_owners.push(RubyFieldContext {
            segments: new_segments.clone(),
            parent: Some(code_unit.clone()),
            scope: RubyFieldScope::SingletonClass,
        });
        if let Some(body) = node.child_by_field_name("body") {
            push_named_children(body, &new_segments, Some(&code_unit), stack);
        }
    }

    fn visit_method(&mut self, node: Node<'_>, segments: &[String], parent: Option<&CodeUnit>) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = ruby_node_text(name_node, self.source).trim();
        if name.is_empty() {
            return;
        }
        let short_name = member_short_name(segments, name);
        let signature = node
            .child_by_field_name("parameters")
            .map(|params| ruby_node_text(params, self.source).trim().to_string());
        let code_unit = CodeUnit::with_signature_and_fq(
            self.file.clone(),
            CodeUnitType::Function,
            String::new(),
            short_name,
            signature,
            false,
            ruby_member_fq(segments, name),
        );
        self.parsed
            .replace_code_unit(code_unit.clone(), node, self.source, parent.cloned(), None);
        let declaration = self.record_declaration(node, Some(name_node), code_unit.clone());
        self.pending_dispatch.push(RubyPendingDispatch {
            unit: code_unit.clone(),
            module: (node.kind() == "method")
                .then_some(self.current_module)
                .flatten(),
            name: name.to_owned(),
            start: node.start_byte(),
            mode: ruby_method_dispatch_mode(node),
        });
        let metadata_ordinal = self.parsed.add_signature_with_metadata(
            code_unit.clone(),
            ruby_signature_metadata(first_line(node, self.source), node, self.source),
        );
        self.parsed
            .source_declaration_metadata
            .push(SourceDeclarationMetadataLink {
                declaration,
                unit: code_unit,
                metadata_ordinal,
            });
        // Method bodies are otherwise leaves for declaration purposes, but Ruby
        // instance/class variables are declarations even when first assigned in
        // methods.
        self.field_contexts
            .insert(node.id(), self.field_owners.len());
        self.field_owners.push(RubyFieldContext {
            segments: segments.to_vec(),
            parent: parent.cloned(),
            scope: ruby_method_field_scope(node),
        });
    }

    fn visit_assignment(
        &mut self,
        node: Node<'_>,
        segments: &[String],
        parent: Option<&CodeUnit>,
        field_scope: Option<RubyFieldScope>,
    ) {
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        if let Some(field_scope) = ruby_field_scope_for_assignment_left(left, segments, field_scope)
        {
            self.visit_variable_field_assignment(node, left, segments, parent, field_scope);
            return;
        }
        // Only constant assignments are declarations; locals are lowercase.
        if !matches!(left.kind(), "constant" | "scope_resolution") {
            return;
        }
        let name_path = extract_name_path(left, self.source);
        if name_path.segments.is_empty() {
            return;
        }
        // Resolve a qualified head against namespaces already declared in this
        // file, before appending the remaining structured path. In particular,
        // a root A and a lexical N::A must remain distinct.
        // When the head is not declared locally, retain the legacy projection.
        // Binding an owner introduced by another file needs resolver evidence.
        let mut assignment_scope = if name_path.segments.len() > 2 {
            &segments[..0]
        } else {
            segments
        };
        if !name_path.absolute && name_path.segments.len() > 1 {
            for depth in (0..=segments.len()).rev() {
                let mut candidate = segments[..depth].to_vec();
                candidate.push(name_path.segments[0].clone());
                let candidate = candidate.join("$");
                if self.parsed.ranges.keys().any(|unit| {
                    (unit.is_class() || unit.is_module()) && unit.short_name() == candidate
                }) {
                    assignment_scope = &segments[..depth];
                    break;
                }
            }
        }
        let (name, owner_segments) = assignment_constant_owner(assignment_scope, &name_path)
            .expect("nonempty constant path has a terminal name");
        let owner_name = owner_segments.join("$");
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            CodeUnitType::Field,
            String::new(),
            member_short_name(&owner_segments, name),
            ruby_member_fq(&owner_segments, name),
        );
        let parent = parent
            .filter(|unit| unit.short_name() == owner_name)
            .cloned()
            .or_else(|| {
                self.parsed
                    .ranges
                    .keys()
                    .find(|unit| {
                        (unit.is_class() || unit.is_module()) && unit.short_name() == owner_name
                    })
                    .cloned()
            });
        self.record_assignment_declaration(node, left, code_unit, parent.as_ref());
    }

    fn visit_variable_field_assignment(
        &mut self,
        node: Node<'_>,
        left: Node<'_>,
        segments: &[String],
        parent: Option<&CodeUnit>,
        field_scope: RubyFieldScope,
    ) {
        let Some(short_name) = ruby_field_short_name(segments, left, self.source, field_scope)
        else {
            return;
        };
        let fq = ruby_field_fq(segments, left, self.source, field_scope).unwrap_or_default();
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            CodeUnitType::Field,
            String::new(),
            short_name,
            fq,
        );
        if self
            .parsed
            .first_range_start(&code_unit)
            .is_some_and(|start| start <= node.start_byte())
        {
            return;
        }
        self.record_assignment_declaration(node, left, code_unit, parent);
    }

    fn record_assignment_declaration(
        &mut self,
        node: Node<'_>,
        left: Node<'_>,
        code_unit: CodeUnit,
        parent: Option<&CodeUnit>,
    ) {
        self.parsed
            .replace_code_unit(code_unit.clone(), node, self.source, parent.cloned(), None);
        self.record_declaration(node, Some(left), code_unit.clone());
        self.parsed.add_signature(
            code_unit,
            ruby_node_text(node, self.source).trim().to_string(),
        );
    }

    fn visit_call(&mut self, node: Node<'_>, segments: &[String], parent: Option<&CodeUnit>) {
        let Some(method) = node.child_by_field_name("method") else {
            return;
        };
        let method_name = ruby_node_text(method, self.source).trim();
        match method_name {
            "require" | "require_relative" | "load" | "autoload" => {
                if let Some(import) = self.import_by_node.get(&node.id()) {
                    self.generic_imports.push(*import);
                }
            }
            "attr_accessor" | "attr_reader" | "attr_writer" => {
                self.visit_attr_macro(node, method_name, segments, parent);
            }
            "alias_method" => {
                self.visit_alias_method(node, segments, parent);
            }
            _ => {}
        }
    }

    fn visit_attr_macro(
        &mut self,
        node: Node<'_>,
        method_name: &str,
        segments: &[String],
        parent: Option<&CodeUnit>,
    ) {
        // `attr_accessor` and friends only declare members inside a type body.
        let Some(parent) = parent else {
            return;
        };
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let mut cursor = arguments.walk();
        let mut dynamic_argument_seen = false;
        for arg in arguments.named_children(&mut cursor) {
            let Some(name) = literal_symbol_or_string_name(arg, self.source) else {
                // A non-literal argument generates *something* the analyzer
                // cannot name. The site record is what keeps the generated
                // set explicitly unknown rather than silently empty.
                dynamic_argument_seen = true;
                continue;
            };
            let member_name = attr_field_member_name(node, &name);
            let field_name = format!("@{name}");
            let code_unit = CodeUnit::new_fq(
                self.file.clone(),
                CodeUnitType::Field,
                String::new(),
                member_short_name(segments, &member_name),
                ruby_scoped_field_fq(segments, &field_name, method_is_singleton_context(node)),
            );
            self.parsed.replace_code_unit(
                code_unit.clone(),
                node,
                self.source,
                Some(parent.clone()),
                None,
            );
            self.record_declaration(node, Some(arg), code_unit.clone());
            self.parsed
                .record_materialization(MaterializationRecord::GeneratedDeclaration {
                    site: node_range(node),
                    argument: node_range(arg),
                    kind: GenerationKind::AccessorMacro,
                    unit: code_unit.clone(),
                });
            self.parsed.add_signature(
                code_unit,
                ruby_node_text(node, self.source).trim().to_string(),
            );
            if matches!(method_name, "attr_accessor" | "attr_reader") {
                self.add_member_function(
                    node,
                    arg,
                    segments,
                    parent,
                    &name,
                    GenerationKind::AccessorMacro,
                );
            }
            if matches!(method_name, "attr_accessor" | "attr_writer") {
                self.add_member_function(
                    node,
                    arg,
                    segments,
                    parent,
                    &format!("{name}="),
                    GenerationKind::AccessorMacro,
                );
            }
        }
        if dynamic_argument_seen {
            self.parsed
                .record_materialization(MaterializationRecord::DynamicGenerationSite {
                    site: node_range(node),
                    kind: GenerationKind::AccessorMacro,
                });
        }
    }

    fn visit_alias_method(
        &mut self,
        node: Node<'_>,
        segments: &[String],
        parent: Option<&CodeUnit>,
    ) {
        let Some(parent) = parent else {
            return;
        };
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let mut cursor = arguments.walk();
        let Some(alias_arg) = arguments.named_children(&mut cursor).next() else {
            return;
        };
        let Some(alias_name) = literal_symbol_or_string_name(alias_arg, self.source) else {
            // A dynamic alias name generates a method the analyzer cannot
            // name; record the site so the generated set stays explicitly
            // unknown.
            self.parsed
                .record_materialization(MaterializationRecord::DynamicGenerationSite {
                    site: node_range(node),
                    kind: GenerationKind::AliasMacro,
                });
            return;
        };
        self.add_member_function(
            node,
            alias_arg,
            segments,
            parent,
            &alias_name,
            GenerationKind::AliasMacro,
        );
    }

    fn add_member_function(
        &mut self,
        signature_node: Node<'_>,
        range_node: Node<'_>,
        segments: &[String],
        parent: &CodeUnit,
        name: &str,
        generation: GenerationKind,
    ) {
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            CodeUnitType::Function,
            String::new(),
            member_short_name(segments, name),
            ruby_member_fq(segments, name),
        );
        self.parsed.replace_code_unit(
            code_unit.clone(),
            range_node,
            self.source,
            Some(parent.clone()),
            None,
        );
        self.record_declaration(range_node, Some(range_node), code_unit.clone());
        self.parsed
            .record_materialization(MaterializationRecord::GeneratedDeclaration {
                site: node_range(signature_node),
                argument: node_range(range_node),
                kind: generation,
                unit: code_unit.clone(),
            });
        self.pending_dispatch.push(RubyPendingDispatch {
            unit: code_unit.clone(),
            module: None,
            name: name.to_owned(),
            start: signature_node.start_byte(),
            mode: ruby_method_dispatch_mode(signature_node),
        });
        self.parsed.add_signature(
            code_unit,
            ruby_node_text(signature_node, self.source)
                .trim()
                .to_string(),
        );
    }
}

/// Builds a member's `short_name` from its enclosing type segments and own name.
fn member_short_name(segments: &[String], name: &str) -> String {
    if segments.is_empty() {
        name.to_string()
    } else {
        format!("{}.{}", segments.join("$"), name)
    }
}

fn attr_field_member_name(node: Node<'_>, name: &str) -> String {
    if method_is_singleton_context(node) {
        format!("$singleton.@{name}")
    } else {
        format!("@{name}")
    }
}

pub fn ruby_variable_field_name(node: Node<'_>, source: &str) -> Option<String> {
    if !matches!(node.kind(), "instance_variable" | "class_variable") {
        return None;
    }
    let name = ruby_node_text(node, source).trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// The rendered member tail shared by [`ruby_field_short_name`] and
/// [`ruby_field_fq`]. Singleton-scoped fields retain the established
/// `$singleton.@field` spelling, while [`ruby_field_fq`] records `$singleton`
/// and the field itself as distinct scope/member segments.
fn ruby_field_member_name(node: Node<'_>, source: &str, scope: RubyFieldScope) -> Option<String> {
    let name = ruby_variable_field_name(node, source)?;
    Some(match scope {
        RubyFieldScope::Instance | RubyFieldScope::ClassVariable => name,
        RubyFieldScope::SingletonClass => format!("$singleton.{name}"),
    })
}

pub fn ruby_field_short_name(
    segments: &[String],
    node: Node<'_>,
    source: &str,
    scope: RubyFieldScope,
) -> Option<String> {
    if segments.is_empty() {
        return None;
    }
    let member = ruby_field_member_name(node, source, scope)?;
    Some(member_short_name(segments, &member))
}

/// The structured counterpart of [`ruby_field_short_name`].
fn ruby_field_fq(
    segments: &[String],
    node: Node<'_>,
    source: &str,
    scope: RubyFieldScope,
) -> Option<FqName> {
    if segments.is_empty() {
        return None;
    }
    let name = ruby_variable_field_name(node, source)?;
    Some(ruby_scoped_field_fq(
        segments,
        &name,
        scope == RubyFieldScope::SingletonClass,
    ))
}

/// Builds the structured identity for a Ruby field. `$singleton` is a real
/// synthetic owner scope, not part of the terminal field identifier.
fn ruby_scoped_field_fq(segments: &[String], name: &str, singleton: bool) -> FqName {
    let mut fq = ruby_type_chain_fq(segments);
    if singleton {
        fq.push(segment_interner().intern("$singleton", SegmentKind::Package));
    }
    fq.push(segment_interner().intern(name, SegmentKind::Member));
    fq
}

pub fn ruby_field_scope_for_assignment_left(
    left: Node<'_>,
    segments: &[String],
    current_scope: Option<RubyFieldScope>,
) -> Option<RubyFieldScope> {
    if segments.is_empty() {
        return None;
    }
    match left.kind() {
        "class_variable" => Some(RubyFieldScope::ClassVariable),
        "instance_variable" => Some(current_scope.unwrap_or(RubyFieldScope::SingletonClass)),
        _ => None,
    }
}

fn ruby_method_field_scope(node: Node<'_>) -> RubyFieldScope {
    if method_is_singleton_context(node) {
        RubyFieldScope::SingletonClass
    } else {
        RubyFieldScope::Instance
    }
}

fn ruby_method_dispatch_mode(node: Node<'_>) -> RubyMethodDispatchMode {
    if method_is_singleton_context(node) {
        RubyMethodDispatchMode::Singleton
    } else {
        RubyMethodDispatchMode::Instance
    }
}

fn method_is_singleton_context(node: Node<'_>) -> bool {
    if node.kind() == "singleton_method" {
        return true;
    }
    let mut parent = node.parent();
    while let Some(current) = parent {
        if current.kind() == "singleton_class" {
            return true;
        }
        if matches!(current.kind(), "class" | "module") {
            break;
        }
        parent = current.parent();
    }
    false
}

fn module_function_names<'a>(node: Node<'_>, source: &'a str) -> impl Iterator<Item = String> + 'a {
    let mut names = Vec::new();
    if let Some(arguments) = node.child_by_field_name("arguments") {
        let mut cursor = arguments.walk();
        for arg in arguments.named_children(&mut cursor) {
            if let Some(name) = literal_symbol_or_string_name(arg, source) {
                names.push(name);
            }
        }
    }
    names.into_iter()
}

fn assignment_constant_owner<'a>(
    lexical_segments: &'a [String],
    name_path: &'a RubyNamePath,
) -> Option<(&'a str, Cow<'a, [String]>)> {
    let (name, owner_segments) = name_path.segments.split_last()?;
    let resolved_owner = if name_path.absolute || lexical_segments.is_empty() {
        Cow::Borrowed(owner_segments)
    } else if owner_segments.is_empty() {
        Cow::Borrowed(lexical_segments)
    } else {
        let mut resolved = Vec::with_capacity(lexical_segments.len() + owner_segments.len());
        resolved.extend_from_slice(lexical_segments);
        resolved.extend_from_slice(owner_segments);
        Cow::Owned(resolved)
    };
    Some((name, resolved_owner))
}

pub struct RubyNamePath {
    pub segments: Vec<String>,
    pub absolute: bool,
}

/// Extracts the namespace segments from a class/module name node by walking the
/// AST (not by string-splitting `::`). A plain `(constant)` yields one segment;
/// a `(scope_resolution)` like `A::B` walks its `scope` and `name` fields to
/// yield `["A", "B"]`.
pub fn extract_name_segments(name_node: Node<'_>, source: &str) -> Vec<String> {
    extract_name_path(name_node, source).segments
}

pub fn extract_name_path(name_node: Node<'_>, source: &str) -> RubyNamePath {
    let mut path = RubyNamePath {
        segments: Vec::new(),
        absolute: false,
    };
    let mut stack = vec![name_node];
    while let Some(node) = stack.pop() {
        if node.kind() == "scope_resolution" {
            if let Some(name) = node.child_by_field_name("name") {
                stack.push(name);
            }
            if let Some(scope) = node.child_by_field_name("scope") {
                stack.push(scope);
            } else if path.segments.is_empty() {
                path.absolute = true;
            }
        } else {
            let text = ruby_node_text(node, source).trim();
            if !text.is_empty() {
                path.segments.push(text.to_owned());
            }
        }
    }
    path
}

/// A class's true superclass, written in `outer_nesting`, with its persisted
/// `raw_supertypes` text. Ruby mixins are intentionally not type hierarchy
/// ancestors; they are modeled separately for method lookup.
fn ruby_superclass(
    node: Node<'_>,
    source: &str,
    outer_nesting: &[String],
) -> Option<(String, RubySuperclass)> {
    let superclass = node.child_by_field_name("superclass")?;
    let mut cursor = superclass.walk();
    let expr = superclass.named_children(&mut cursor).next()?;
    let raw = extract_name_segments(expr, source).join("$");
    if raw.is_empty() {
        return None;
    }
    let path = is_constant_path(expr)
        .then(|| RubyConstantPath::from_node(expr, source, outer_nesting))
        .flatten();
    let superclass = match path {
        Some(path) => RubySuperclass::Path(path),
        None => RubySuperclass::Expression(ruby_node_text(expr, source).trim().to_owned()),
    };
    Some((raw, superclass))
}

/// Extracts the bare name from a literal `attr_*`/`alias_method` argument,
/// which is usually a symbol (`:name`) or string (`"name"`).
fn literal_symbol_or_string_name(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "simple_symbol" => crate::imports::ruby_symbol_name(node, source),
        "string" => RUBY_STRUCTURAL_SPEC
            .string_literal_value(node, source)
            .filter(|name| !name.is_empty()),
        _ => None,
    }
}

/// First non-blank line of a node's source, used as a one-line signature.
fn first_line(node: Node<'_>, source: &str) -> String {
    ruby_node_text(node, source)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default()
        .to_string()
}

/// The one place Ruby builds callable signature metadata for a `def`, so no
/// declaration path can record parameter labels and forget the modifier facts
/// that make the callable keyable for procedure-summary binding (#2912):
/// `receiver_contract_of` refuses to answer for a callable whose adapter never
/// inspected modifiers.
///
/// A `singleton_method` (`def self.name`) and a `method` inside a
/// `class << self` body bind no instance receiver, which is what the receiver
/// contract calls static; [`method_is_singleton_context`] reads exactly those
/// two shapes. An ordinary `method` in a class or module body takes `self`. A
/// `def` at file scope is an instance method of `Object`, so it is not static
/// either; it has no type owner, and the contract falls out of that. Ruby has
/// no constructor declaration shape (`initialize` is an ordinary instance
/// method) and spells visibility as a method call rather than a modifier node,
/// so those two facts stay `false` and `Unknown`.
fn ruby_signature_metadata(signature: String, node: Node<'_>, source: &str) -> SignatureMetadata {
    let labels = match node.child_by_field_name("parameters") {
        Some(parameters_node) => {
            let mut cursor = parameters_node.walk();
            parameters_node
                .named_children(&mut cursor)
                .filter_map(|child| ruby_parameter_label_node(child))
                .map(|label_node| ruby_node_text(label_node, source).trim().to_string())
                .filter(|label| !label.is_empty())
                .collect()
        }
        None => Vec::new(),
    };
    SignatureMetadata::with_parameter_labels(signature, labels)
        .with_dispatch_extensibility(DispatchExtensibility::Open)
        .with_callable_modifiers(
            method_is_singleton_context(node),
            false,
            DeclaredVisibility::Unknown,
        )
}

fn ruby_parameter_label_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" => Some(node),
        "optional_parameter"
        | "keyword_parameter"
        | "splat_parameter"
        | "hash_splat_parameter"
        | "block_parameter" => node
            .child_by_field_name("name")
            .or_else(|| first_named_descendant_of_kind_inclusive(node, "identifier")),
        _ => None,
    }
}

// These bodies either run later as a callable or execute with a different
// self. Their declarations and mixins do not belong to the lexical namespace.
fn namespace_call_block<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let block = node.child_by_field_name("block")?;
    let method = node.child_by_field_name("method")?;
    let method = ruby_node_text(method, source);
    // ActiveSupport::Concern's included, class_methods, prepended and
    // concerning DSL blocks evaluate their bodies on the including class, so
    // their defs have no lexical owner here. This is a closed list in the
    // engine: packs cannot express declaration ownership.
    if matches!(
        method,
        "included"
            | "class_methods"
            | "prepended"
            | "concerning"
            | "define_method"
            | "define_singleton_method"
            | "proc"
            | "lambda"
            | "class_eval"
            | "module_eval"
            | "instance_eval"
            | "class_exec"
            | "module_exec"
            | "instance_exec"
    ) {
        return None;
    }
    if method == "new"
        && let Some(receiver) = node.child_by_field_name("receiver")
        && matches!(receiver.kind(), "constant" | "scope_resolution")
    {
        let path = extract_name_path(receiver, source);
        if matches!(path.segments.as_slice(), [name] if matches!(name.as_str(), "Class" | "Module"))
        {
            return None;
        }
    }
    Some(block)
}

/// Container node kinds the visitor recurses through to find conditionally
/// declared symbols (e.g. a `def` inside an `if`). Excludes `method`/
/// `singleton_method`, whose bodies are treated as leaves.
pub fn is_descendable_container(kind: &str) -> bool {
    matches!(
        kind,
        "if" | "unless"
            | "elsif"
            | "else"
            | "while"
            | "until"
            | "for"
            | "case"
            | "case_match"
            | "when"
            | "in_clause"
            | "begin"
            | "body_statement"
            | "do"
            | "do_block"
            | "block"
            | "block_body"
            | "then"
            | "ensure"
            | "rescue"
            | "parenthesized_statements"
            | "begin_block"
            | "end_block"
    )
}

#[cfg(test)]
mod callable_modifier_tests {
    use super::*;
    use crate::adapter::parse_ruby_file;
    use brokk_bifrost_test_macros::hardwon;

    /// The Ruby half of #2912. `def self.name` and a `def` inside
    /// `class << self` bind no instance receiver; an ordinary `def` in a class
    /// or module body, `initialize` included, binds one; a `def` at file scope
    /// is an instance method of `Object` and is not static either. Every `def`
    /// states that the walk read its declaration shape.
    #[test]
    #[hardwon("#2912: Ruby callable receiver metadata was missing, preventing procedure keys")]
    fn callable_metadata_records_ruby_singleton_structurally() {
        let source = "def top_level(value)\n  value\nend\n\nclass Widget\n  def initialize(spec)\n    @spec = spec\n  end\n\n  def self.build(spec)\n    new(spec)\n  end\n\n  def render(target)\n    target\n  end\n\n  class << self\n    def measure(target)\n      target\n    end\n  end\nend\n\nmodule Helpers\n  def helper\n  end\nend\n";
        let file = ProjectFile::new(std::env::temp_dir(), "widget.rb");
        let tree = parse_ruby_tree(source).expect("parse Ruby fixture");
        let parsed = parse_ruby_file(&file, source, &tree);

        let modifiers = |fq_name: &str| {
            let metadata = parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.fq_name() == fq_name)
                .and_then(|(_, metadata)| metadata.first())
                .unwrap_or_else(|| {
                    panic!(
                        "missing Ruby callable {fq_name}; recorded {:?}",
                        parsed
                            .signature_metadata
                            .keys()
                            .map(CodeUnit::fq_name)
                            .collect::<Vec<_>>()
                    )
                });
            assert!(
                metadata.callable_modifiers_recorded(),
                "{fq_name} must record that the walk read its declaration shape"
            );
            (
                metadata.callable_is_static(),
                metadata.callable_is_constructor(),
                metadata.parameters().len(),
            )
        };

        assert_eq!(modifiers("top_level"), (false, false, 1));
        assert_eq!(modifiers("Widget.initialize"), (false, false, 1));
        assert_eq!(modifiers("Widget.build"), (true, false, 1));
        assert_eq!(modifiers("Widget.render"), (false, false, 1));
        assert_eq!(modifiers("Widget.measure"), (true, false, 1));
        assert_eq!(modifiers("Helpers.helper"), (false, false, 0));
    }
}

#[cfg(test)]
mod declaration_boundary_tests {
    use super::*;
    use crate::adapter::parse_ruby_file;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "826c41013fe0: quicksilver round 10 on brokk-bifrost-ruby: absolute and nested relative declarations had wrong owners"
    )]
    fn ruby_declaration_ownership() {
        let source = "module Global; end\nmodule N\n Global::EXTERNAL = 3\n ::ROOT = 1\n module A\n module B; end\n end\n A::B::LEAF = 2\n class ::Top; end\nend\n";
        let tree = parse_ruby_tree(source).unwrap();
        let file = ProjectFile::new(std::env::temp_dir(), "ownership.rb");
        let parsed = parse_ruby_file(&file, source, &tree);
        let mut names = parsed
            .source_declaration_units
            .iter()
            .map(|(_, unit)| unit.short_name().to_owned())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            [
                "Global",
                "Global.EXTERNAL",
                "N",
                "N$A",
                "N$A$B",
                "N$A$B.LEAF",
                "ROOT",
                "Top"
            ]
        );
        assert!(
            parsed
                .top_level_declarations
                .iter()
                .any(|unit| unit.short_name() == "ROOT")
        );
    }

    #[test]
    #[hardwon(
        "826c41013fe0: quicksilver round 10 on brokk-bifrost-ruby: executing blocks lost declarations and interpolated accessor names were fabricated"
    )]
    fn ruby_executing_blocks_and_dynamic_names() {
        let source = r##"module BlockReview
  1.times { def made_in_block; end; attr_writer :block_value }
  module_function "#{ENV.fetch('FUNCTION')}"
  def stays_instance; end
  proc { def deferred; end }
  define_method(:lazy) { def deferred_method_body; end }
  Class.new { def anonymous; end }
  Module.new.module_eval { def different_self; end }
  attr_reader "#{ENV.fetch('FIELD')}"
  alias_method "#{ENV.fetch('ALIAS')}", :made_in_block
end
"##;
        let tree = parse_ruby_tree(source).unwrap();
        let file = ProjectFile::new(std::env::temp_dir(), "blocks.rb");
        let parsed = parse_ruby_file(&file, source, &tree);
        let mut names = parsed
            .source_declaration_units
            .iter()
            .map(|(_, unit)| unit.short_name().to_owned())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            [
                "BlockReview",
                "BlockReview.@block_value",
                "BlockReview.block_value=",
                "BlockReview.made_in_block",
                "BlockReview.stays_instance"
            ]
        );
        let (_, mode) = parsed
            .ruby_method_dispatch_modes
            .iter()
            .find(|(unit, _)| unit.short_name() == "BlockReview.stays_instance")
            .unwrap();
        assert_eq!(*mode, RubyMethodDispatchMode::Instance);
        assert_eq!(
            parsed
                .materialization_records
                .iter()
                .filter(|record| matches!(
                    record,
                    MaterializationRecord::DynamicGenerationSite { .. }
                ))
                .count(),
            2
        );
    }
}
