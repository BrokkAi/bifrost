use super::{
    Access, BindingId, BindingKind, BindingOrigin, Coverage, Document, Event, EventKind,
    LoadContext, ModuleLoadKind, NameId, Names, PRODUCER_WORK_LIMIT, PathId, PathNode,
    PatternDestination, PatternEntry, PatternId, Position, Root, Scope, ScopeEnvironment, ScopeId,
    UseContext,
};
use crate::imports::{js_ts_module_identity, require_call_module_specifier};
use crate::syntax::*;
use std::collections::HashMap;
use tree_sitter::Node;

// Test-only count of structural extraction steps, excluding binder construction
// and source bytes. Name bytes are processed once per source occurrence.
#[cfg(test)]
thread_local! { static EXTRACTION_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
fn extraction_steps(n: usize) {
    EXTRACTION_STEPS.with(|steps| steps.set(steps.get() + n));
}

fn specifier(value: &str) -> Option<String> {
    js_ts_module_identity(value).map(|identity| identity.specifier.to_owned())
}
fn access(value: JsTsRuntimeAccessKey, names: &mut Names) -> Access {
    match value {
        JsTsRuntimeAccessKey::Property(name) => Access::Named(names.intern(&name)),
        JsTsRuntimeAccessKey::Index(index) => Access::Index(index),
        JsTsRuntimeAccessKey::Dynamic => Access::Dynamic,
        JsTsRuntimeAccessKey::Unsupported => Access::Unsupported,
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum AccessKey {
    Named(NameId),
    Index(u32),
    Dynamic,
    Unsupported,
}
impl From<&Access> for AccessKey {
    fn from(a: &Access) -> Self {
        match a {
            Access::Named(s) => Self::Named(*s),
            Access::Index(n) => Self::Index(*n),
            Access::Dynamic => Self::Dynamic,
            Access::Unsupported => Self::Unsupported,
        }
    }
}
type CachedPath = (PathId, bool, bool);

struct EscapeOffsets(Vec<u32>);
impl EscapeOffsets {
    fn new(source: &str, tree_end: usize) -> Self {
        Self(
            source
                .bytes()
                .take(tree_end)
                .enumerate()
                .filter(|(_, byte)| *byte == b'\\')
                .map(|(offset, _)| u32::try_from(offset).expect("tree-sitter offsets fit u32"))
                .collect(),
        )
    }
    fn has_escape(&self, start: usize, end: usize) -> bool {
        let first = self.0.partition_point(|offset| (*offset as usize) < start);
        self.0
            .get(first)
            .is_some_and(|offset| (*offset as usize) < end)
    }
}

struct Extractor<'a> {
    source: &'a str,
    escapes: EscapeOffsets,
    lexical: &'a JsTsLexicalBindingIndex,
    imports: &'a JsTsImportBinder,
    document: Document,
    scopes: HashMap<JsTsLexicalBindingScope, ScopeId>,
    bindings: HashMap<usize, BindingId>,
    patterns: HashMap<usize, PatternId>,
    path_cache: HashMap<usize, CachedPath>,
    root_ids: HashMap<usize, PathId>,
    path_intern: HashMap<(PathId, AccessKey), PathId>,
    statement_starts: HashMap<usize, (usize, Option<usize>)>,
    activation_ends: HashMap<String, Vec<usize>>,
    require_shadow: HashMap<JsTsLexicalBindingScope, bool>,
    initializer_bindings: HashMap<(usize, usize), Vec<BindingId>>,
    exact_cache: HashMap<(String, Option<JsTsLexicalBindingScope>, usize), Option<BindingId>>,
    work: usize,
    next_binding: BindingId,
    binding_ranges: Vec<(
        BindingId,
        brokk_bifrost_core::analyzer::Range,
        Option<brokk_bifrost_core::analyzer::Range>,
    )>,
}
impl Extractor<'_> {
    fn has_escape(&self, node: Node<'_>) -> bool {
        #[cfg(test)]
        extraction_steps(1);
        self.escapes.has_escape(node.start_byte(), node.end_byte())
    }

    fn scope(&mut self, scope: JsTsLexicalBindingScope) -> ScopeId {
        if let Some(id) = self.scopes.get(&scope) {
            return *id;
        }
        let id = self.document.scopes.len() as ScopeId;
        let environment = match scope.environment {
            JsTsBindingEnvironment::NamedExpressionSelf => ScopeEnvironment::NamedExpressionSelf,
            JsTsBindingEnvironment::FunctionParameters => ScopeEnvironment::FunctionParameters,
            JsTsBindingEnvironment::FunctionBody => ScopeEnvironment::FunctionBody,
            JsTsBindingEnvironment::Ordinary => ScopeEnvironment::Ordinary,
        };
        self.document.scopes.push(Scope {
            environment,
            complete: scope.is_complete(),
        });
        self.scopes.insert(scope, id);
        id
    }
    fn statement_start(&self, byte: usize) -> Option<usize> {
        self.statement_starts
            .get(&byte)
            .and_then(|(_, value)| *value)
    }
    fn emit(&mut self, node: Node<'_>, kind: EventKind) {
        let statement_start = self.statement_start(node.start_byte());
        if self.work > PRODUCER_WORK_LIMIT {
            return;
        }
        self.document.events.push(Event {
            position: Position {
                range: node_source_range(node),
                statement_start,
            },
            kind,
        });
    }
    fn root_value(&mut self, node: Node<'_>) -> Root {
        if let Some(value) =
            require_call_module_specifier(node, self.source).and_then(|s| specifier(&s))
        {
            return Root::Require {
                specifier: self.document.names.intern(&value),
            };
        }
        if !matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            return Root::Other;
        }
        let name = slice(node, self.source).to_owned();
        let scope = self
            .lexical
            .binding_scope_at(&name, node.start_byte())
            .map(|s| self.scope(s));
        // Resolution is invariant within a lexical scope and an interval
        // between initializer completions. Cache it to avoid re-walking all
        // same-name assignments at every reference.
        let binder_scope = self
            .imports
            .lexical_bindings()
            .and_then(|lexical| lexical.binding_scope_at(&name, node.start_byte()));
        let phase = self.activation_ends.get(&name).map_or(0, |ends| {
            ends.partition_point(|end| *end <= node.start_byte())
        });
        let key = (name.clone(), binder_scope, phase);
        let exact_import = if let Some(cached) = self.exact_cache.get(&key) {
            *cached
        } else {
            let resolved = match self.imports.binding_at(&name, node.start_byte()) {
                JsTsImportBindingResolution::Exact(binding) => {
                    self.bindings.get(&(binding as *const _ as usize)).copied()
                }
                _ => None,
            };
            self.exact_cache.insert(key, resolved);
            resolved
        };
        Root::Identifier {
            name: self.document.names.intern(&name),
            scope,
            exact_import,
        }
    }
    fn root_id(&mut self, node: Node<'_>) -> PathId {
        if let Some(id) = self.root_ids.get(&node.id()) {
            return *id;
        }
        let root = self.root_value(node);
        let id = self.document.paths.len() as PathId;
        self.document.paths.push(PathNode::Root(root));
        self.root_ids.insert(node.id(), id);
        id
    }
    fn path(&mut self, node: Node<'_>) -> CachedPath {
        let mut pending: Vec<(Node<'_>, Option<Access>, bool)> = Vec::new();
        let mut current = node;
        let mut result = loop {
            #[cfg(test)]
            extraction_steps(1);
            if let Some(result) = self.path_cache.get(&current.id()) {
                break *result;
            }
            if current.kind() == "parenthesized_expression"
                && let Some(child) = current.named_child(0)
            {
                pending.push((current, None, false));
                current = child;
                continue;
            }
            if matches!(
                current.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) || require_call_module_specifier(current, self.source).is_some()
            {
                break (self.root_id(current), true, self.has_escape(current));
            }
            let next = match current.kind() {
                "member_expression" => current.child_by_field_name("property").and_then(|key| {
                    current.child_by_field_name("object").map(|object| {
                        let access = static_member_property(current, self.source)
                            .map_or(Access::Dynamic, |(_, name)| {
                                Access::Named(self.document.names.intern(&name))
                            });
                        (object, access, self.has_escape(key))
                    })
                }),
                "subscript_expression" => current.child_by_field_name("index").and_then(|key| {
                    current.child_by_field_name("object").map(|object| {
                        (
                            object,
                            access(
                                runtime_subscript_access(key, self.source).1,
                                &mut self.document.names,
                            ),
                            self.has_escape(key),
                        )
                    })
                }),
                _ => None,
            };
            let Some((object, access, escaped)) = next else {
                break (self.root_id(current), false, false);
            };
            pending.push((current, Some(access), escaped));
            current = object;
        };
        self.path_cache.insert(current.id(), result);
        while let Some((node, access, escaped)) = pending.pop() {
            #[cfg(test)]
            extraction_steps(1);
            if result.1
                && let Some(access) = access
            {
                let key = (result.0, AccessKey::from(&access));
                let id = if let Some(id) = self.path_intern.get(&key) {
                    *id
                } else {
                    let id = self.document.paths.len() as PathId;
                    self.document.paths.push(PathNode::Member {
                        parent: result.0,
                        access,
                    });
                    self.path_intern.insert(key, id);
                    id
                };
                result.0 = id;
                result.2 |= escaped;
            }
            self.path_cache.insert(node.id(), result);
        }
        result
    }
    fn plain(&self, node: Node<'_>) -> bool {
        matches!(
            node.kind(),
            "identifier"
                | "property_identifier"
                | "shorthand_property_identifier_pattern"
                | "string"
        ) && !self.has_escape(node)
    }
    fn pattern(&mut self, pattern: Node<'_>, value: Node<'_>) {
        let id = self.patterns[&value.id()];
        let (path, path_ok, escaped_path) = self.path(value);
        let exported = pattern.parent().is_some_and(exported_declarator);
        let mut cursor = pattern.walk();
        let children: Vec<_> = pattern.named_children(&mut cursor).collect();
        #[cfg(test)]
        extraction_steps(children.len() * 3);
        let unsupported = escaped_path
            || children.iter().any(|entry| match entry.kind() {
                "rest_pattern" => true,
                "shorthand_property_identifier_pattern" => !self.plain(*entry),
                "pair_pattern" => {
                    !entry
                        .child_by_field_name("key")
                        .is_some_and(|key| self.plain(key))
                        || entry
                            .child_by_field_name("value")
                            .is_some_and(|value| self.has_escape(value))
                }
                _ => false,
            });
        let escape_free_shape = children.iter().all(|entry| match entry.kind() {
            "shorthand_property_identifier_pattern" => self.plain(*entry),
            "pair_pattern" => {
                entry
                    .child_by_field_name("key")
                    .is_some_and(|key| self.plain(key))
                    && entry
                        .child_by_field_name("value")
                        .is_some_and(|value| value.kind() == "identifier" && self.plain(value))
            }
            _ => false,
        });
        let mut entries = Vec::new();
        for entry in object_pattern_entries(pattern) {
            let key = if entry.key.kind() == "shorthand_property_identifier_pattern" {
                Access::Named(self.document.names.intern(slice(entry.key, self.source)))
            } else {
                static_property_name(entry.key, self.source).map_or(Access::Dynamic, |(_, name)| {
                    Access::Named(self.document.names.intern(&name))
                })
            };
            let destination = match entry.binder {
                None => PatternDestination::MissingBinder,
                Some(binder) => match self.lexical.binding_scope_for_binder(binder) {
                    None => PatternDestination::MissingScope,
                    Some(scope) => PatternDestination::Bound {
                        name: self.document.names.intern(slice(binder, self.source)),
                        scope: self.scope(scope),
                    },
                },
            };
            entries.push(PatternEntry {
                key,
                key_plain: self.plain(entry.key),
                value_plain: entry.binder.is_some_and(|b| self.plain(b)),
                destination,
            });
        }
        self.emit(
            pattern,
            EventKind::Pattern {
                id,
                path,
                path_ok,
                escaped_path,
                exported,
                unsupported,
                escape_free_shape,
                entries,
            },
        );
    }
}

/// Extract one owner-independent document from the selected parsed file.
pub fn extract(
    root: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
    imports: &JsTsImportBinder,
) -> Document {
    #[cfg(test)]
    EXTRACTION_STEPS.with(|steps| steps.set(0));
    let mut ex = Extractor {
        source,
        escapes: EscapeOffsets::new(source, root.end_byte()),
        lexical,
        imports,
        document: Document {
            coverage: if root.has_error() {
                Coverage::IncompleteSyntax
            } else {
                Coverage::Complete
            },
            names: Names::default(),
            scopes: Vec::new(),
            paths: Vec::new(),
            events: Vec::new(),
        },
        scopes: HashMap::new(),
        bindings: HashMap::new(),
        patterns: HashMap::new(),
        path_cache: HashMap::new(),
        root_ids: HashMap::new(),
        path_intern: HashMap::new(),
        statement_starts: HashMap::new(),
        activation_ends: HashMap::new(),
        require_shadow: HashMap::new(),
        initializer_bindings: HashMap::new(),
        exact_cache: HashMap::new(),
        work: 0,
        next_binding: 0,
        binding_ranges: Vec::new(),
    };
    let mut nodes = Vec::new();
    // Each named syntax node contributes one content-determined work unit.
    let mut stack = vec![(root, 0usize, None)];
    while let Some((node, depth, inherited)) = stack.pop() {
        #[cfg(test)]
        extraction_steps(1);
        ex.work += 1;
        if ex.work > PRODUCER_WORK_LIMIT {
            ex.document.coverage = Coverage::FixedCap;
            return ex.document;
        }
        let mut order = if depth == 1 {
            Some(node.start_byte())
        } else {
            inherited
        };
        if module_order_boundary(node.kind()) {
            order = None;
        }
        if node.kind() == "export_statement" {
            let mut cursor = node.walk();
            if node
                .named_children(&mut cursor)
                .any(|child| child.kind() == "export_clause")
            {
                order = None;
            }
        }
        if node.end_byte() > node.start_byte() {
            let slot = ex
                .statement_starts
                .entry(node.start_byte())
                .or_insert((depth, order));
            if depth > slot.0 {
                *slot = (depth, order);
            }
        }
        nodes.push(node);
        let mut cursor = node.walk();
        if node.named_child_count() > PRODUCER_WORK_LIMIT.saturating_sub(ex.work) {
            ex.document.coverage = Coverage::FixedCap;
            return ex.document;
        }
        stack.extend(
            node.named_children(&mut cursor)
                .map(|child| (child, depth + 1, order)),
        );
    }
    for node in &nodes {
        if node.kind() == "variable_declarator"
            && let Some(pattern) = node.child_by_field_name("name")
            && pattern.kind() == "object_pattern"
            && let Some(value) = node.child_by_field_name("value")
        {
            let id = ex.patterns.len() as PatternId;
            ex.patterns.insert(value.id(), id);
        }
    }
    let mut bindings = Vec::new();
    for record in imports.all_binding_records() {
        bindings.push(record);
    }
    bindings.sort_by_key(|(name, record)| {
        (
            record.provenance.order,
            *name,
            record.provenance.declaration_range.end_byte,
        )
    });
    for (name, record) in bindings {
        if let Some(range) = record.provenance.initializer_range {
            ex.activation_ends
                .entry(name.to_owned())
                .or_default()
                .push(range.end_byte);
        }
        let Some(specifier) = specifier(&record.binding.module_specifier) else {
            continue;
        };
        let specifier = ex.document.names.intern(&specifier);
        let name_id = ex.document.names.intern(name);
        let imported_name = record
            .binding
            .imported_name
            .as_deref()
            .map(|n| ex.document.names.intern(n));
        let id = ex.next_binding;
        ex.next_binding += 1;
        ex.bindings.insert(record as *const _ as usize, id);
        let scope = record
            .provenance
            .declaration_scope
            .map(|scope| ex.scope(scope));
        let kind = match record.binding.kind {
            ImportKind::Namespace => BindingKind::Namespace,
            ImportKind::Default => BindingKind::Default,
            ImportKind::CommonJsRequire => BindingKind::CommonJs,
            ImportKind::Named => BindingKind::Named,
            ImportKind::Glob => BindingKind::Glob,
        };
        let origin = if record.is_static && record.provenance.initializer_range.is_some() {
            BindingOrigin::TypeArgument
        } else {
            BindingOrigin::Import
        };
        let range = record.provenance.declaration_range;
        ex.binding_ranges
            .push((id, range, record.provenance.initializer_range));
        if let Some(initializer) = record.provenance.initializer_range {
            ex.initializer_bindings
                .entry((initializer.start_byte, initializer.end_byte))
                .or_default()
                .push(id);
        }
        let statement_start = ex.statement_start(range.start_byte);
        if ex.work > PRODUCER_WORK_LIMIT {
            ex.document.coverage = Coverage::FixedCap;
            return ex.document;
        }
        ex.document.events.push(Event {
            position: Position {
                range,
                statement_start,
            },
            kind: EventKind::Binding {
                id,
                name: name_id,
                scope,
                specifier,
                kind,
                origin,
                imported_name,
            },
        });
    }
    for ends in ex.activation_ends.values_mut() {
        ends.sort_unstable();
        ends.dedup();
    }
    for &node in &nodes {
        #[cfg(test)]
        extraction_steps(1);
        if ex.work > PRODUCER_WORK_LIMIT {
            ex.document.coverage = Coverage::FixedCap;
            return ex.document;
        }
        if matches!(
            node.kind(),
            "identifier"
                | "property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) && ex.has_escape(node)
        {
            ex.emit(node, EventKind::EscapedIdentifier);
        }
        if node.kind() == "call_expression"
            && let Some(specifier) =
                require_call_module_specifier(node, source).and_then(|s| specifier(&s))
        {
            let specifier = ex.document.names.intern(&specifier);
            ex.emit(node, EventKind::ModulePresence { specifier });
        }
        if let Some((name, scope, import_clause, value)) =
            module_require_binding(node, root, source, lexical)
            && let Some(specifier) = specifier(&value)
        {
            let name = ex.document.names.intern(&name);
            let specifier = ex.document.names.intern(&specifier);
            let id = ex.next_binding;
            ex.next_binding += 1;
            // Synthetic scoped bindings occupy IDs after the binder's records.
            let scope = Some(ex.scope(scope));
            ex.emit(
                node,
                EventKind::Binding {
                    id,
                    name,
                    scope,
                    specifier,
                    kind: BindingKind::CommonJs,
                    origin: if import_clause {
                        BindingOrigin::ImportEquals
                    } else {
                        BindingOrigin::ScopedRequire
                    },
                    imported_name: None,
                },
            );
            if import_clause {
                ex.emit(node, EventKind::ModulePresence { specifier });
            }
        }
        if node.kind() == "variable_declarator"
            && let Some(pattern) = node.child_by_field_name("name")
            && pattern.kind() == "object_pattern"
            && let Some(value) = node.child_by_field_name("value")
        {
            ex.pattern(pattern, value);
        }
    }
    for &node in &nodes {
        #[cfg(test)]
        extraction_steps(1);
        if ex.work > PRODUCER_WORK_LIMIT {
            ex.document.coverage = Coverage::FixedCap;
            return ex.document;
        }
        if node.kind() == "import_statement"
            && let Some(value) =
                js_ts_statement_module_specifier(node, source).and_then(|s| specifier(&s))
        {
            let value = ex.document.names.intern(&value);
            ex.emit(
                node,
                EventKind::ModuleLoad {
                    kind: ModuleLoadKind::StaticImport,
                    specifier: value,
                    binding_ids: {
                        let start = ex
                            .binding_ranges
                            .partition_point(|(_, range, _)| range.start_byte < node.start_byte());
                        let end = ex
                            .binding_ranges
                            .partition_point(|(_, range, _)| range.start_byte < node.end_byte());
                        ex.binding_ranges[start..end]
                            .iter()
                            .filter(|(_, range, _)| range.end_byte <= node.end_byte())
                            .map(|(id, _, _)| *id)
                            .collect()
                    },
                    context: LoadContext::Other,
                },
            );
        }
        let require_shadowed = if node.kind() == "call_expression"
            && let Some(callee) = node.child_by_field_name("function")
            && callee.kind() == "identifier"
            && slice(callee, source) == "require"
        {
            lexical
                .binding_scope_at("require", callee.start_byte())
                .is_some_and(|scope| {
                    *ex.require_shadow.entry(scope).or_insert_with(|| {
                        scope.is_complete()
                            && !lexical.binding_ranges_in_scope("require", scope).is_empty()
                    })
                })
        } else {
            false
        };
        if node.kind() == "call_expression"
            && let Some(load) =
                module_value_load_with_shadow(node, source, lexical, require_shadowed)
            && let Some(specifier) = specifier(&load.specifier)
        {
            let specifier = ex.document.names.intern(&specifier);
            let kind = match load.kind {
                crate::syntax::ModuleLoadKind::RequireTracked => ModuleLoadKind::RequireTracked,
                crate::syntax::ModuleLoadKind::RequireUntracked => ModuleLoadKind::RequireUntracked,
                crate::syntax::ModuleLoadKind::DynamicImport => ModuleLoadKind::DynamicImport,
            };
            let context = if load.commonly_followed {
                LoadContext::CommonlyFollowed
            } else if node.parent().is_some_and(|p| p.kind() == "spread_element") {
                LoadContext::Spread
            } else if let Some(id) = ex.patterns.get(&node.id()) {
                LoadContext::PatternValue(*id)
            } else {
                LoadContext::Other
            };
            ex.emit(
                node,
                EventKind::ModuleLoad {
                    kind,
                    specifier,
                    binding_ids: ex
                        .initializer_bindings
                        .get(&(node.start_byte(), node.end_byte()))
                        .cloned()
                        .unwrap_or_default(),
                    context,
                },
            );
        }
        let target = match node.kind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                node.child_by_field_name("left")
            }
            "update_expression" => node.child_by_field_name("argument"),
            "for_in_statement" | "for_of_statement" => node.child_by_field_name("left"),
            "unary_expression" => node
                .child(0)
                .filter(|n| slice(*n, source) == "delete")
                .and_then(|_| node.child_by_field_name("argument")),
            _ => None,
        };
        if let Some(target) = target {
            let mut budget = JsTsRuntimeTraversalBudget {
                nodes: NodeBudget::new(PRODUCER_WORK_LIMIT),
                facts_truncated: false,
            };
            let targets = runtime_write_targets(target, &mut budget);
            if budget.nodes.exhausted() {
                ex.document.coverage = Coverage::FixedCap;
                return ex.document;
            }
            for target in targets {
                let (path, path_ok, _) = ex.path(target);
                let (fallback_root, fallback_access) = if !path_ok
                    && matches!(target.kind(), "member_expression" | "subscript_expression")
                {
                    let object = target.child_by_field_name("object").map(|n| ex.root_id(n));
                    let key = if target.kind() == "member_expression" {
                        Some(
                            static_member_property(target, source)
                                .map_or(Access::Dynamic, |(_, name)| {
                                    Access::Named(ex.document.names.intern(&name))
                                }),
                        )
                    } else {
                        Some(target.child_by_field_name("index").map_or(
                            Access::Unsupported,
                            |index| {
                                access(
                                    runtime_subscript_access(index, source).1,
                                    &mut ex.document.names,
                                )
                            },
                        ))
                    };
                    (object, key)
                } else {
                    (None, None)
                };
                ex.emit(
                    target,
                    EventKind::Write {
                        path,
                        path_ok,
                        fallback_root,
                        fallback_access,
                    },
                );
            }
        }
        let object_identifier = matches!(
            node.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        );
        let named_identifier =
            matches!(node.kind(), "identifier" | "shorthand_property_identifier");
        if object_identifier
            || named_identifier
            || matches!(node.kind(), "member_expression" | "subscript_expression")
        {
            let context = match node.parent() {
                Some(parent)
                    if parent.kind() == "variable_declarator"
                        && parent.child_by_field_name("name") == Some(node) =>
                {
                    UseContext::Declaration
                }
                Some(parent)
                    if parent.kind() == "variable_declarator"
                        && parent.child_by_field_name("value") == Some(node)
                        && ex.patterns.contains_key(&node.id()) =>
                {
                    UseContext::PatternValue(ex.patterns[&node.id()])
                }
                Some(parent)
                    if matches!(
                        parent.kind(),
                        "namespace_import" | "import_clause" | "import_require_clause"
                    ) =>
                {
                    UseContext::Import
                }
                Some(parent) if parent.kind() == "import_specifier" => UseContext::ImportSpecifier,
                Some(parent) if matches!(parent.kind(), "object_pattern" | "pair_pattern") => {
                    UseContext::PatternOther
                }
                Some(parent)
                    if matches!(parent.kind(), "member_expression" | "subscript_expression")
                        && parent.child_by_field_name("object") == Some(node) =>
                {
                    UseContext::MemberObject
                }
                Some(parent)
                    if parent.kind() == "call_expression"
                        && parent.child_by_field_name("function") == Some(node) =>
                {
                    UseContext::DirectCallee
                }
                Some(parent)
                    if matches!(
                        parent.kind(),
                        "assignment_expression"
                            | "augmented_assignment_expression"
                            | "update_expression"
                    ) && parent
                        .child_by_field_name("left")
                        .or_else(|| parent.child_by_field_name("argument"))
                        == Some(node) =>
                {
                    UseContext::AssignmentTarget
                }
                _ => UseContext::Value,
            };
            let (path, path_ok, _) = ex.path(node);
            ex.emit(
                node,
                EventKind::Use {
                    path,
                    path_ok,
                    context,
                    object_identifier,
                    named_identifier,
                },
            );
        }
    }
    if ex.work > PRODUCER_WORK_LIMIT {
        ex.document.coverage = Coverage::FixedCap;
    }
    ex.document
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(source: &str) -> Document {
        let tree = crate::test_support::parse_typescript(source);
        let root = tree.root_node();
        let binder = compute_import_binder_for_root(source, root);
        extract(root, source, binder.lexical_bindings().unwrap(), &binder)
    }

    #[test]
    fn projection_preserves_workspace_mutation_answers_and_rejects_corruption() {
        let doc = document(
            "import * as ns from 'pkg'; const {a: x} = ns; ns.b = 1; require('pkg').c = 2;",
        );
        let encoded = super::super::encode_projection(&doc).unwrap();
        assert!(!encoded.contains("position"));
        let decoded = super::super::decode_projection(&encoded).unwrap();
        for owner in ["pkg", "other"] {
            for member in ["a", "b", "c", "missing"] {
                for fold in [
                    super::super::fold_base as fn(&Document, &str) -> super::super::FoldOutcome,
                    super::super::fold_nested,
                ] {
                    let classify = |doc: &Document| {
                        matches!(
                            fold(doc, owner).writes.mutation(member),
                            Some(
                                JsTsModuleMemberMutation::Write(_)
                                    | JsTsModuleMemberMutation::Escape(_)
                            )
                        )
                    };
                    assert_eq!(classify(&doc), classify(&decoded), "{owner} {member}");
                }
            }
        }
        assert!(
            super::super::decode_projection(&encoded.replace("\"version\":1", "\"version\":2"))
                .is_err()
        );
        assert!(super::super::decode_projection(r#"{"version":1,"coverage":"a","names":[],"scopes":[],"paths":[{"b":{"g":0,"h":"c"}}],"events":[]}"#).is_err());
        assert!(
            super::super::decode_projection(
                r#"{"version":1,"coverage":"a","names":[],"scopes":[],"paths":[],"events":["Unknown"]}"#
            )
            .is_err()
        );
        assert!(super::super::decode_projection(r#"{"version":1,"coverage":"a","names":[],"scopes":[],"paths":[{"a":{"b":{"f":0}}}],"events":[]}"#).is_err());
        assert!(super::super::decode_projection(r#"{"version":1,"coverage":"a","names":["x","x"],"scopes":[],"paths":[],"events":[]}"#).is_err());
    }

    #[test]
    fn escape_offsets_respect_half_open_span_boundaries() {
        let no_escapes = EscapeOffsets::new("ordinary source", 15);
        assert!(no_escapes.0.is_empty());
        assert!(!no_escapes.has_escape(0, 15));
        let source = "a\\b\\c";
        let escapes = EscapeOffsets::new(source, source.len());
        assert!(escapes.0 == [1, 3]);
        for (start, end, expected) in [
            (0, 0, false),
            (0, 1, false),
            (1, 2, true),
            (2, 3, false),
            (2, 4, true),
            (4, 5, false),
            (0, 5, true),
            (5, 5, false),
        ] {
            assert_eq!(escapes.has_escape(start, end), expected, "{start}..{end}");
        }
    }

    #[test]
    fn deeply_nested_shapes_have_linear_document_and_fold_work() {
        fn measure(n: usize) -> (usize, usize, usize, usize, std::time::Duration) {
            let root = "r".repeat(n);
            let member = "m".repeat(n);
            let mut edges = String::new();
            use std::fmt::Write;
            for i in 0..n {
                let source = if i == 0 {
                    "ns".to_owned()
                } else {
                    format!("a{}", i - 1)
                };
                write!(edges, "const {{p: a{i}}} = {source};").unwrap();
            }
            let source = format!(
                "import * as ns from 'pkg'; const {root} = ns; consume({}a{}); consume(ns{}); const {}x{} = ns; consume({root}.{member}{}); {edges}",
                "a[".repeat(n),
                "]".repeat(n),
                ".x".repeat(n),
                "{x:".repeat(n),
                "}".repeat(n),
                ".x".repeat(n),
            );
            let tree = crate::test_support::parse_typescript(&source);
            let syntax = tree.root_node();
            let binder = compute_import_binder_for_root(&source, syntax);
            let started = std::time::Instant::now();
            let doc = extract(syntax, &source, binder.lexical_bindings().unwrap(), &binder);
            let extraction_work = EXTRACTION_STEPS.with(|steps| steps.get());
            assert_eq!(doc.coverage, Coverage::Complete);
            let base = super::super::fold_base(&doc, "pkg");
            let nested = super::super::fold_nested(&doc, "pkg");
            let elapsed = started.elapsed();
            assert!(elapsed < std::time::Duration::from_secs(30));
            (
                doc.retained_heap_bytes(),
                base.work_units + nested.work_units,
                source.len(),
                extraction_work,
                elapsed,
            )
        }
        let small = measure(300);
        let large = measure(600);
        assert!(large.0 <= small.0 * 3, "document: {small:?} {large:?}");
        assert!(large.1 <= small.1 * 3, "fold work: {small:?} {large:?}");
        assert!(large.2 <= small.2 * 3);
        assert!(
            large.3 <= small.3 * 3,
            "extraction work: {small:?} {large:?}"
        );
        assert!(
            large.4 <= small.4 * 5 + std::time::Duration::from_millis(500),
            "elapsed: {small:?} {large:?}"
        );
    }

    #[test]
    fn long_chain_stores_its_long_root_once_per_source_occurrence() {
        let name = "x".repeat(16_384);
        let source = format!(
            "const {name} = require('pkg'); consume({name}{});",
            ".a".repeat(600)
        );
        let doc = document(&source);
        assert_eq!(doc.coverage, Coverage::Complete);
        let roots = doc.paths.iter().filter(|path| matches!(path, PathNode::Root(Root::Identifier { name: root, .. }) if doc.names.text(*root) == name)).count();
        assert_eq!(roots, 2, "one declaration and one chain-root occurrence");
        assert!(
            doc.retained_heap_bytes() < source.len() * 20,
            "root text must not be copied for every prefix"
        );
    }

    fn root_for(doc: &Document, mut path: PathId) -> &Root {
        loop {
            match &doc.paths[path as usize] {
                PathNode::Root(root) => return root,
                PathNode::Member { parent, .. } => path = *parent,
            }
        }
    }
    fn last_access(doc: &Document, path: PathId) -> Option<&Access> {
        match &doc.paths[path as usize] {
            PathNode::Root(_) => None,
            PathNode::Member { access, .. } => Some(access),
        }
    }

    #[test]
    fn extraction_keeps_distinct_module_evidence_and_positions() {
        let source =
            "import * as ns from 'node:pkg/'; const {a: x} = ns; ns.b = 1; require('pkg').c = 2;";
        let first = document(source);
        assert_eq!(first, document(source));
        assert_eq!(first.coverage, Coverage::Complete);
        assert!(first.events.iter().any(|event| matches!(&event.kind, EventKind::Binding { specifier, kind: BindingKind::Namespace, .. } if first.names.text(*specifier) == "pkg")));
        assert!(first.events.iter().any(
            |event| matches!(&event.kind, EventKind::Pattern { entries, .. } if entries.len() == 1)
        ));
        assert!(first.events.iter().any(|event| matches!(&event.kind, EventKind::Write { path, .. } if last_access(&first, *path) == Some(&Access::Named(first.names.get("b").unwrap())))));
        assert!(first.events.iter().any(|event| matches!(&event.kind, EventKind::ModulePresence { specifier } if first.names.text(*specifier) == "pkg")));
        assert!(
            first
                .events
                .iter()
                .all(|event| event.position.range.end_byte <= source.len())
        );
    }
    #[test]
    fn extraction_distinguishes_shadowed_require_from_presence() {
        let doc = document("function f(require: any) { return require('pkg'); }");
        assert!(doc.events.iter().any(|event| matches!(&event.kind, EventKind::ModulePresence { specifier } if doc.names.text(*specifier) == "pkg")));
        assert!(!doc.events.iter().any(|event| matches!(
            &event.kind,
            EventKind::ModuleLoad {
                kind: ModuleLoadKind::RequireTracked,
                ..
            }
        )));
    }

    #[test]
    fn extraction_keeps_type_import_and_recovers_syntax() {
        let doc = document("import type { T } from 'pkg'; let x = ;");
        assert_eq!(doc.coverage, Coverage::IncompleteSyntax);
        assert!(doc.events.iter().any(|event| matches!(&event.kind, EventKind::ModuleLoad { kind: ModuleLoadKind::StaticImport, specifier, .. } if doc.names.text(*specifier) == "pkg")));
        assert!(doc.events.iter().any(|event| matches!(&event.kind, EventKind::Binding { specifier, .. } if doc.names.text(*specifier) == "pkg")));
    }

    #[test]
    fn module_fold_caps_assignment_heavy_document() {
        for (count, base_budget, nested_budget) in [
            (14_284, false, false),
            (24_999, false, true),
            (25_000, true, true),
        ] {
            let source = format!(
                "import * as ns from 'pkg';\n{}",
                "ns.x = 1;\n".repeat(count)
            );
            let doc = document(&source);
            assert_eq!(doc.coverage, Coverage::Complete);
            for (fold, budget) in [
                (
                    super::super::fold_base as fn(&Document, &str) -> _,
                    base_budget,
                ),
                (super::super::fold_nested, nested_budget),
            ] {
                let result = fold(&doc, "pkg");
                assert_eq!(
                    matches!(
                        result.writes.mutation("x"),
                        Some(crate::syntax::JsTsModuleMemberMutation::Budget)
                    ),
                    budget,
                    "count {count}, work {}",
                    result.work_units
                );
                if !budget {
                    assert!(result.writes.mutation("x").is_some());
                }
            }
        }
    }

    #[test]
    fn extraction_caps_large_files_independently_of_owner() {
        let source = "let x = 1;\n".repeat(PRODUCER_WORK_LIMIT / 2);
        let doc = document(&source);
        assert_eq!(doc.coverage, Coverage::FixedCap);
        let encoded = super::super::encode_projection(&doc).unwrap();
        let decoded = super::super::decode_projection(&encoded).unwrap();
        assert_eq!(decoded.coverage, Coverage::FixedCap);
        assert!(matches!(
            super::super::fold_base(&decoded, "pkg")
                .writes
                .mutation("x"),
            Some(JsTsModuleMemberMutation::Budget)
        ));
    }
    #[test]
    fn extraction_records_load_and_access_families() {
        let doc = document(
            "import d, {x as y} from 'node:node:fs'; import 'side'; const ns = require('pkg'); const {a, b: c, ...rest} = ns; ns.a = 1; ns[k]++; delete ns[0]; consume(ns.a); import('other');",
        );
        assert_eq!(doc.coverage, Coverage::Complete);
        assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::Binding { specifier, kind: BindingKind::Named, imported_name: Some(name), .. } if doc.names.text(*specifier) == "node:fs" && doc.names.text(*name) == "x")));
        assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::ModuleLoad { kind: ModuleLoadKind::StaticImport, specifier, binding_ids, .. } if doc.names.text(*specifier) == "side" && binding_ids.is_empty())));
        assert!(doc.events.iter().any(|e| matches!(
            &e.kind,
            EventKind::ModuleLoad {
                kind: ModuleLoadKind::RequireTracked,
                context: LoadContext::CommonlyFollowed,
                ..
            }
        )));
        assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::ModuleLoad { kind: ModuleLoadKind::DynamicImport, specifier, .. } if doc.names.text(*specifier) == "other")));
        assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::Pattern { unsupported: true, entries, .. } if entries.len() == 2)));
        for expected in [
            Access::Named(doc.names.get("a").unwrap()),
            Access::Dynamic,
            Access::Index(0),
        ] {
            assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::Write { path, .. } if last_access(&doc, *path) == Some(&expected))), "missing {expected:?}");
        }
        assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::Use { path, context: UseContext::Value, .. } if last_access(&doc, *path) == Some(&Access::Named(doc.names.get("a").unwrap())))));
    }
    #[test]
    fn extraction_preserves_alias_graph_and_escaped_evidence() {
        let doc = document(
            "import q = require('pkg'); const {a: first} = q; const {b: second} = first; const { [key]: alias } = q; q.\\u0061 = 1; require(`pkg`);",
        );
        assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::Binding { origin: BindingOrigin::ImportEquals, specifier, .. } if doc.names.text(*specifier) == "pkg")));
        let patterns: Vec<_> = doc
            .events
            .iter()
            .filter_map(|e| match &e.kind {
                EventKind::Pattern {
                    path,
                    unsupported,
                    entries,
                    ..
                } => Some((root_for(&doc, *path), unsupported, entries)),
                _ => None,
            })
            .collect();
        assert_eq!(patterns.len(), 3);
        assert!(patterns.iter().any(|(_, unsupported, _)| **unsupported));
        assert!(patterns.iter().any(
            |(source, _, _)| matches!(source, Root::Identifier { name, .. } if doc.names.text(*name) == "first")
        ));
        assert!(
            doc.events
                .iter()
                .any(|e| matches!(&e.kind, EventKind::EscapedIdentifier))
        );
        assert!(doc.events.iter().any(|e| matches!(&e.kind, EventKind::ModuleLoad { kind: ModuleLoadKind::RequireUntracked, specifier, .. } if doc.names.text(*specifier) == "pkg")));
    }
    #[test]
    fn extraction_event_document_golden() {
        use std::fmt::Write;
        let fixtures = [
            (
                "imports",
                "import type { T } from 'pkg'; import * as ns from 'node:pkg/'; import d, {x as y} from 'other'; import 'side'; import q = require('pkg');",
            ),
            (
                "loads",
                "const ns = require('pkg'); const {a} = require('pkg'); consume(require('pkg')); const obj = {...require('pkg')}; require(`pkg`); import('other'); function f(require: any) { require('pkg'); }",
            ),
            (
                "patterns",
                "import * as ns from 'pkg'; const {a: first} = ns; const {b: second} = first; const {x, ...rest} = ns; const {[key]: bad} = ns;",
            ),
            (
                "writes",
                "import * as ns from 'pkg'; ns.x = 1; ns[k]++; delete ns[0]; for (ns.y of list) {} const value = ns.deep.x; consume(ns);",
            ),
            (
                "order",
                "import * as ns from 'pkg'; ns.x = 1; function f() { ns.y = 2; } export { ns };",
            ),
            ("recovery", "import type { T } from 'pkg'; let x = ;"),
        ];
        let mut actual = String::new();
        for (name, source) in fixtures {
            writeln!(actual, "=== {name} ===\n{:#?}", document(source)).unwrap();
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/syntax/module_mutation_facts/extract.golden"
        );
        if std::env::var_os("BIFROST_BLESS").is_some() {
            std::fs::write(path, &actual).unwrap();
        } else {
            assert_eq!(actual, std::fs::read_to_string(path).unwrap());
        }
    }
    #[test]
    fn extraction_exact_bindings_match_binder_across_activation_and_shadowing() {
        let source = "before(ns); const ns = require('pkg'); ns.x; function f(ns: any) { ns.x = 2; } function g() { let ns = other; ns = 3; } ns.y; const second = require('pkg'); second.x;";
        let tree = crate::test_support::parse_typescript(source);
        let root = tree.root_node();
        let binder = compute_import_binder_for_root(source, root);
        let doc = extract(root, source, binder.lexical_bindings().unwrap(), &binder);
        let mut checked = 0;
        for event in &doc.events {
            let EventKind::Use { path, .. } = &event.kind else {
                continue;
            };
            let Root::Identifier {
                name, exact_import, ..
            } = root_for(&doc, *path)
            else {
                continue;
            };
            let name = doc.names.text(*name);
            if name != "ns" && name != "second" {
                continue;
            }
            let expected = match binder.binding_at(name, event.position.range.start_byte) {
                JsTsImportBindingResolution::Exact(record) => {
                    specifier(&record.binding.module_specifier)
                }
                _ => None,
            };
            let actual = exact_import.and_then(|id| {
                doc.events.iter().find_map(|event| match &event.kind {
                    EventKind::Binding {
                        id: candidate,
                        specifier,
                        ..
                    } if *candidate == id => Some(doc.names.text(*specifier).to_owned()),
                    _ => None,
                })
            });
            assert_eq!(
                actual, expected,
                "{name} at {}",
                event.position.range.start_byte
            );
            checked += 1;
        }
        assert!(checked >= 6);
    }
}
