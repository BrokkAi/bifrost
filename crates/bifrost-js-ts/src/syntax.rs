use crate::imports::{
    CommonJsRequireBindingKind, JsTsImportSyntax,
    commonjs_require_module_specifier_from_declarator, dynamic_import_module_specifier,
    js_ts_module_identity, parse_commonjs_require_bindings_from_node,
    require_call_module_specifier, require_call_static_specifier,
};
pub use brokk_bifrost_core::analyzer::common::node_source_text as slice;
use brokk_bifrost_core::analyzer::js_ts_facts::JsTsSourceFacts;
use brokk_bifrost_core::analyzer::model::StructuredImportPath;
use brokk_bifrost_core::analyzer::parsed_file::SourceImportFact;
use brokk_bifrost_core::analyzer::source_facts::{
    PrimarySourceFactCollector, SourceFactRows, SourceOccurrenceId,
};
use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
use brokk_bifrost_core::analyzer::tree_walk::{children_iter, subtree_contains};
use brokk_bifrost_core::analyzer::usages::model::{ImportBinding, ImportKind};
use brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering;
use brokk_bifrost_core::analyzer::work_budget::NodeBudget;
use brokk_bifrost_core::analyzer::{Language, ProjectFile, Range};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use tree_sitter::{Node, Tree};

pub mod module_mutation_facts;

pub const MAX_IMPORT_BINDING_RECORDS_PER_NAME: usize = 64;
pub const MAX_STATIC_IMPORT_BINDINGS_PER_NAME: usize = MAX_IMPORT_BINDING_RECORDS_PER_NAME;

/// Whether a tree-sitter node kind represents a JavaScript/TypeScript callable.
pub fn is_function_like(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "generator_function_declaration"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
    )
}

/// A leading string-literal statement and its exact unquoted source spelling.
#[derive(Clone, Copy, Debug)]
pub struct Directive<'tree, 'source> {
    pub node: Node<'tree>,
    pub spelling: &'source str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectivePrologueIncomplete;

/// Visit a program or function body's directive prologue. Recovery in the
/// prefix leaves its extent unknown, even if some preceding directives exist.
pub fn directive_prologue<'tree, 'source>(
    container: Node<'tree>,
    source: &'source str,
) -> Result<Vec<Directive<'tree, 'source>>, DirectivePrologueIncomplete> {
    directive_prologue_with(container, source, || true).map_err(|_| DirectivePrologueIncomplete)
}

/// Why a bounded directive prologue walk did not finish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectivePrologueFailure {
    Invalid,
    Stopped,
}

/// Like `directive_prologue`, but allows a caller to stop before each statement.
pub fn directive_prologue_with<'tree, 'source>(
    container: Node<'tree>,
    source: &'source str,
    visit: impl FnMut() -> bool,
) -> Result<Vec<Directive<'tree, 'source>>, DirectivePrologueFailure> {
    let mut directives = Vec::new();
    visit_directive_prologue(container, source, visit, |directive| {
        directives.push(directive);
        true
    })?;
    Ok(directives)
}

/// Stream a directive prologue, stopping if either callback refuses more work.
pub fn visit_directive_prologue<'tree, 'source>(
    container: Node<'tree>,
    source: &'source str,
    mut visit: impl FnMut() -> bool,
    mut emit: impl FnMut(Directive<'tree, 'source>) -> bool,
) -> Result<(), DirectivePrologueFailure> {
    let qualifies = container.kind() == "program" && container.parent().is_none()
        || container.kind() == "statement_block"
            && container.parent().is_some_and(|parent| {
                is_function_like(parent.kind())
                    && parent.child_by_field_name("body") == Some(container)
            });
    if !qualifies {
        return Ok(());
    }
    if container.is_missing() || container.is_error() {
        return Err(DirectivePrologueFailure::Invalid);
    }
    let mut cursor = container.walk();
    for child in container.children(&mut cursor) {
        if !visit() {
            return Err(DirectivePrologueFailure::Stopped);
        }
        if child.is_error() || child.is_missing() {
            return Err(DirectivePrologueFailure::Invalid);
        }
        if !child.is_named() {
            continue;
        }
        if child.is_extra()
            || child.kind() == "hash_bang_line"
            || child.kind() == "hashbang_comment"
        {
            continue;
        }
        ensure_statement_clean_outside_nested_bodies(child, &mut visit)?;
        if child.kind() != "expression_statement" {
            break;
        }
        let mut expressions = child.walk();
        let mut named = child
            .named_children(&mut expressions)
            .filter(|node| !node.is_extra());
        let Some(expression) = named.next() else {
            return Err(DirectivePrologueFailure::Invalid);
        };
        if expression.is_error() || expression.is_missing() {
            return Err(DirectivePrologueFailure::Invalid);
        }
        if expression.kind() != "string" {
            break;
        }
        if named.next().is_some() {
            return Err(DirectivePrologueFailure::Invalid);
        }
        let Some(raw) = source.get(expression.byte_range()) else {
            return Err(DirectivePrologueFailure::Invalid);
        };
        let Some(first) = raw.as_bytes().first().copied() else {
            return Err(DirectivePrologueFailure::Invalid);
        };
        if raw.len() < 2 || !matches!(first, b'\'' | b'"') || raw.as_bytes().last() != Some(&first)
        {
            return Err(DirectivePrologueFailure::Invalid);
        }
        if !emit(Directive {
            node: expression,
            spelling: &raw[1..raw.len() - 1],
        }) {
            return Err(DirectivePrologueFailure::Stopped);
        }
    }
    Ok(())
}

/// Ignore recovery inside nested executable bodies when deciding whether a
/// statement cleanly ends the enclosing prologue. Walk only error-bearing
/// branches and retain one frame per depth, not one per sibling.
fn ensure_statement_clean_outside_nested_bodies(
    statement: Node<'_>,
    visit: &mut impl FnMut() -> bool,
) -> Result<(), DirectivePrologueFailure> {
    if !statement.has_error() {
        return Ok(());
    }
    let mut stack = vec![(statement, children_iter(statement), statement.child_count())];
    while let Some((node, children, remaining)) = stack.last_mut() {
        if *remaining == 0 {
            stack.pop();
            continue;
        }
        if !visit() {
            return Err(DirectivePrologueFailure::Stopped);
        }
        let child = children.next().expect("child exists");
        *remaining -= 1;
        if child.is_error() || child.is_missing() {
            return Err(DirectivePrologueFailure::Invalid);
        }
        let nested_body = child.kind() == "class_body"
            || child.kind() == "statement_block"
                && is_function_like(node.kind())
                && node.child_by_field_name("body") == Some(child);
        if !nested_body && child.has_error() {
            stack.push((child, children_iter(child), child.child_count()));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsTsImportBindingActivation {
    /// ES imports are initialized when the module is activated.
    Module,
    /// A require or typed module-value binding is active after its
    /// initializer has evaluated.
    AfterInitializer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JsTsImportBindingProvenance {
    pub declaration_range: Range,
    pub declaration_scope: Option<JsTsLexicalBindingScope>,
    pub initializer_range: Option<Range>,
    pub activation: JsTsImportBindingActivation,
    pub is_complete: bool,
    /// The whole source declaration, when this event was reconstructed from
    /// canonical source rows. Live binders already retain the declaration
    /// node while they are built, so they do not need this second range.
    source_declaration_range: Option<Range>,
    /// The source-order key for this declaration. It is derived from the
    /// binder token range, not from the order of the binder's discovery pass.
    pub order: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsImportBinding {
    pub local_name: String,
    pub binding: ImportBinding,
    pub is_static: bool,
    pub provenance: JsTsImportBindingProvenance,
}

/// JS/TS imports are usually unique by local name, but malformed or generated
/// sources can bind the same local name more than once. Keep those static
/// candidates together so every JS/TS consumer observes the same ambiguity.
/// The compatibility methods retain CommonJS last-declaration-wins behavior;
/// provenance lookups expose the source-position-sensitive binding events so
/// callers can fail closed instead of selecting an unrelated declaration.
// Derived memo only: initialization does not change binder identity.
#[derive(Clone, Debug, Default)]
struct TypeSpaceMemo(Arc<OnceLock<TypeSpaceNames>>);
impl PartialEq for TypeSpaceMemo {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for TypeSpaceMemo {}
#[derive(Debug, Default)]
struct TypeSpaceNames {
    imports: HashMap<String, usize>,
    shadows: HashSet<String>,
    escaped: bool,
    escaped_identifiers: Vec<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsImportBinder {
    /// Compatibility projection used by the existing graph builders. It
    /// retains the historical CommonJS last-declaration projection and
    /// de-duplicates identical static candidates.
    bindings: HashMap<String, Vec<JsTsImportBinding>>,
    /// Complete source-ordered declaration events. This is deliberately
    /// separate from `bindings`: callers that need proof must see every
    /// declaration rather than only the compatibility projection.
    provenance_bindings: HashMap<String, Vec<JsTsImportBinding>>,
    truncated_names: HashSet<String>,
    lexical_bindings: Option<JsTsLexicalBindingIndex>,
    type_space: TypeSpaceMemo,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for JsTsImportBinder {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::{allocated_table_slot_bytes, vec_slot_bytes};
        std::mem::size_of::<Self>()
            + [&self.bindings, &self.provenance_bindings]
                .into_iter()
                .map(|map| {
                    allocated_table_slot_bytes::<(String, Vec<JsTsImportBinding>)>(map.capacity())
                        + map
                            .iter()
                            .map(|(name, bindings)| {
                                name.retained_bytes()
                                    + vec_slot_bytes(bindings)
                                    + bindings
                                        .iter()
                                        .map(|binding| {
                                            binding.local_name.retained_bytes()
                                                + binding.binding.retained_bytes()
                                        })
                                        .sum::<usize>()
                            })
                            .sum::<usize>()
                })
                .sum::<usize>()
            + allocated_table_slot_bytes::<String>(self.truncated_names.capacity())
            + self
                .truncated_names
                .iter()
                .map(|name| name.retained_bytes())
                .sum::<usize>()
            + self
                .lexical_bindings
                .as_ref()
                .map_or(0, |bindings| bindings.retained_bytes())
            + self.type_space.0.get().map_or(0, |names| {
                allocated_table_slot_bytes::<(String, usize)>(names.imports.capacity())
                    + names
                        .imports
                        .keys()
                        .map(|name| name.capacity())
                        .sum::<usize>()
                    + allocated_table_slot_bytes::<String>(names.shadows.capacity())
                    + names
                        .shadows
                        .iter()
                        .map(|name| name.capacity())
                        .sum::<usize>()
                    + names.escaped_identifiers.capacity() * std::mem::size_of::<usize>()
            })
    }
}

impl JsTsImportBinder {
    pub fn empty() -> Self {
        Self {
            bindings: HashMap::default(),
            provenance_bindings: HashMap::default(),
            truncated_names: HashSet::default(),
            lexical_bindings: None,
            type_space: TypeSpaceMemo::default(),
        }
    }

    /// A file-wide conservative type-space proof, derived once per binder.
    pub fn unique_type_import(&self, root: Node<'_>, source: &str, name: &str) -> bool {
        let names = self.type_space_names(root, source);
        !names.escaped && names.imports.get(name) == Some(&1) && !names.shadows.contains(name)
    }

    /// Any escaped identifier in the function, including nested closures,
    /// invalidates lexical name comparisons that do not decode escapes.
    pub fn function_has_escaped_identifier(
        &self,
        root: Node<'_>,
        source: &str,
        function: Node<'_>,
    ) -> bool {
        let positions = &self.type_space_names(root, source).escaped_identifiers;
        let index = positions.partition_point(|position| *position < function.start_byte());
        positions
            .get(index)
            .is_some_and(|position| *position < function.end_byte())
    }

    fn type_space_names(&self, root: Node<'_>, source: &str) -> &TypeSpaceNames {
        self.type_space.0.get_or_init(|| {
            let mut names = TypeSpaceNames::default();
            let mut stack = vec![root];
            while let Some(node) = stack.pop() {
                if (node.kind().ends_with("identifier")
                    || node.kind() == "shorthand_property_identifier_pattern")
                    && slice(node, source).contains('\\')
                {
                    names.escaped_identifiers.push(node.start_byte());
                }
                let shadow = match node.kind() {
                    "import_specifier" => {
                        if let Some(local) = node
                            .child_by_field_name("alias")
                            .or_else(|| node.child_by_field_name("name"))
                        {
                            names.escaped |= slice(local, source).contains('\\');
                            *names
                                .imports
                                .entry(slice(local, source).to_owned())
                                .or_default() += 1;
                        }
                        None
                    }
                    "class_declaration"
                    | "class"
                    | "abstract_class_declaration"
                    | "interface_declaration"
                    | "type_alias_declaration"
                    | "enum_declaration"
                    | "internal_module"
                    | "module"
                    | "type_parameter" => node.child_by_field_name("name"),
                    "namespace_import" => node.named_child(0),
                    "import_alias" | "import_require_clause" => node.named_child(0),
                    "import_clause" => {
                        let mut cursor = node.walk();
                        node.named_children(&mut cursor)
                            .find(|child| child.kind() == "identifier")
                    }
                    _ => None,
                };
                if let Some(shadow) = shadow {
                    names.escaped |= slice(shadow, source).contains('\\');
                    names.shadows.insert(slice(shadow, source).to_owned());
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            names.escaped_identifiers.sort_unstable();
            names.escaped_identifiers.dedup();
            names
        })
    }

    /// Rebuild the import binder from the canonical source publication.
    ///
    /// The publication owns one import leaf per source identity and a separate
    /// interpretation row for each binder. Keeping this projection here means
    /// graph consumers use the producer's exact path, alias, kind, and source
    /// order without reparsing text or matching AST ranges. Static rows retain
    /// all candidates (with the same bounded truncation policy as the live
    /// binder); CommonJS rows replace the current local binding in publication
    /// order.
    pub fn from_source_facts(
        facts: &JsTsSourceFacts,
        imports: &[SourceImportFact],
        source: &SourceFactRows,
    ) -> Self {
        Self::from_source_facts_with_ranges(facts, imports, |id| source.occurrence(id).range)
    }

    fn from_live_source_facts(
        facts: &JsTsSourceFacts,
        imports: &[SourceImportFact],
        source: &PrimarySourceFactCollector<'_>,
    ) -> Self {
        Self::from_source_facts_with_ranges(facts, imports, |id| source.occurrence(id).range)
    }

    fn from_source_facts_with_ranges(
        facts: &JsTsSourceFacts,
        imports: &[SourceImportFact],
        mut occurrence_range: impl FnMut(SourceOccurrenceId) -> Range,
    ) -> Self {
        let mut binder = Self::empty();
        for fact in &facts.bindings {
            let import = imports
                .get(fact.import.index())
                .expect("JS/TS binding fact must reference a published import leaf");
            let Some(path) = import.path.as_ref() else {
                continue;
            };
            let module_specifier = path.segments.join("/");
            if module_specifier.is_empty() {
                continue;
            }
            let Some(local_name) = import.alias.as_deref().or(import.identifier.as_deref()) else {
                continue;
            };
            if local_name.is_empty() {
                continue;
            }
            let imported_name = matches!(fact.kind, ImportKind::Named)
                .then(|| import.identifier.clone())
                .flatten();
            let binding = ImportBinding {
                module_specifier,
                namespace_imported_module: None,
                kind: fact.kind,
                imported_name,
            };
            let source_declaration_range = occurrence_range(import.declaration);
            let binder_range = import
                .alias_occurrence
                .or(import.target)
                .map(&mut occurrence_range);
            let provenance = JsTsImportBindingProvenance {
                // Source rows retain the declaration and binder occurrences;
                // preserve their exact ranges and remain incomplete until a
                // local lexical index proves that the binder is in scope.
                declaration_range: binder_range.unwrap_or(source_declaration_range),
                declaration_scope: None,
                initializer_range: None,
                activation: if fact.is_static {
                    JsTsImportBindingActivation::Module
                } else {
                    JsTsImportBindingActivation::AfterInitializer
                },
                is_complete: false,
                source_declaration_range: Some(source_declaration_range),
                order: binder_range.map_or(source_declaration_range.start_byte, |range| {
                    range.start_byte
                }),
            };
            if fact.is_static {
                binder.bind_static(local_name.to_string(), binding, provenance);
            } else {
                binder.bind_commonjs(local_name.to_string(), binding, provenance);
            }
        }
        binder
    }

    /// Rebuild the published import projection and attach the lexical index
    /// from the same live syntax tree. Source facts remain authoritative for
    /// import identity; the tree supplies only position and shadowing proof.
    pub fn from_source_facts_with_lexical_bindings(
        facts: &JsTsSourceFacts,
        imports: &[SourceImportFact],
        source: &SourceFactRows,
        root: Node<'_>,
        lexical_bindings: JsTsLexicalBindingIndex,
    ) -> Self {
        Self::from_source_facts(facts, imports, source)
            .with_lexical_bindings(root, lexical_bindings)
    }

    pub(crate) fn from_live_source_facts_with_lexical_bindings(
        facts: &JsTsSourceFacts,
        imports: &[SourceImportFact],
        source: &PrimarySourceFactCollector<'_>,
        root: Node<'_>,
        lexical_bindings: JsTsLexicalBindingIndex,
    ) -> Self {
        Self::from_live_source_facts(facts, imports, source)
            .with_lexical_bindings(root, lexical_bindings)
    }

    /// Attach the lexical index built from the same source tree to a published
    /// or otherwise precomputed import projection.
    pub fn with_lexical_bindings(
        mut self,
        root: Node<'_>,
        lexical_bindings: JsTsLexicalBindingIndex,
    ) -> Self {
        // Published rows retain exact source ranges but no parser handles.
        // Use the caller's already-built lexical index for scope and binder
        // proof, and the same live tree for initializer timing.
        for records in self.provenance_bindings.values_mut() {
            for record in records {
                let binder_range = record.provenance.declaration_range;
                let binder = root
                    .descendant_for_byte_range(binder_range.start_byte, binder_range.end_byte)
                    .filter(|node| {
                        node.start_byte() == binder_range.start_byte
                            && node.end_byte() == binder_range.end_byte
                    });
                let scope = binder.and_then(|node| lexical_bindings.binding_scope_for_binder(node));
                let has_binder_range = binder.is_some_and(|node| {
                    lexical_bindings
                        .binding_identifier_ranges_for_binder(&record.local_name, node)
                        .iter()
                        .any(|range| {
                            range.start_byte == binder_range.start_byte
                                && range.end_byte == binder_range.end_byte
                        })
                });
                record.provenance.declaration_scope = scope;
                if record.provenance.source_declaration_range.is_some() {
                    record.provenance.initializer_range = record
                        .provenance
                        .source_declaration_range
                        .and_then(|range| source_initializer_range(root, range, binder_range));
                    if record.is_static && record.provenance.initializer_range.is_some() {
                        // Typed module-value rows retain the static projection
                        // for direct-binding behavior, but activate only after
                        // their variable initializer has evaluated.
                        record.provenance.activation =
                            JsTsImportBindingActivation::AfterInitializer;
                    }
                    record.provenance.is_complete = has_binder_range
                        && (record.is_static || record.provenance.initializer_range.is_some());
                }
            }
        }
        self.lexical_bindings = Some(lexical_bindings);
        self.type_space = TypeSpaceMemo::default();
        self
    }
    /// This binder's own lexical binding index, when it was built with one.
    ///
    /// Every binder [`compute_import_binder_for_root`] produces carries it, so
    /// a caller that holds a binder holds the index too and need not walk the
    /// file again to rebuild it.
    pub fn lexical_bindings(&self) -> Option<&JsTsLexicalBindingIndex> {
        self.lexical_bindings.as_ref()
    }

    fn empty_with_lexical_bindings(lexical_bindings: JsTsLexicalBindingIndex) -> Self {
        Self {
            lexical_bindings: Some(lexical_bindings),
            ..Self::empty()
        }
    }

    fn bind_static(
        &mut self,
        local_name: String,
        binding: ImportBinding,
        provenance: JsTsImportBindingProvenance,
    ) {
        self.bind_record(JsTsImportBinding {
            local_name,
            binding,
            is_static: true,
            provenance,
        });
    }

    fn bind_commonjs(
        &mut self,
        local_name: String,
        binding: ImportBinding,
        provenance: JsTsImportBindingProvenance,
    ) {
        self.bind_record(JsTsImportBinding {
            local_name,
            binding,
            is_static: false,
            provenance,
        });
    }

    fn bind_record(&mut self, mut record: JsTsImportBinding) {
        let local_name = record.local_name.clone();
        let record_count = self
            .provenance_bindings
            .get(&local_name)
            .map_or(0, Vec::len);
        if record_count >= MAX_IMPORT_BINDING_RECORDS_PER_NAME {
            self.truncated_names.insert(local_name);
            return;
        }
        record.provenance.order = record.provenance.declaration_range.start_byte;
        self.provenance_bindings
            .entry(local_name.clone())
            .or_default()
            .push(record);
        self.rebuild_projection(&local_name);
    }

    fn rebuild_projection(&mut self, local_name: &str) {
        let Some(events) = self.provenance_bindings.get(local_name) else {
            return;
        };
        let mut ordered = events.clone();
        ordered.sort_by_key(|event| event.provenance.order);
        let mut projection = Vec::new();
        let mut static_count = 0;
        for event in ordered {
            if !event.is_static {
                projection.clear();
                static_count = 0;
                projection.push(event);
                continue;
            }
            if static_count == MAX_STATIC_IMPORT_BINDINGS_PER_NAME {
                continue;
            }
            if projection.iter().any(|existing: &JsTsImportBinding| {
                existing.is_static && existing.binding == event.binding
            }) {
                continue;
            }
            static_count += 1;
            projection.push(event);
        }
        self.bindings.insert(local_name.to_string(), projection);
    }

    pub fn binding(&self, local_name: &str) -> Option<&ImportBinding> {
        let [binding] = self.bindings.get(local_name)?.as_slice() else {
            return None;
        };
        (!self.was_truncated(local_name)).then_some(&binding.binding)
    }

    fn projected_bindings_for(&self, local_name: &str) -> impl Iterator<Item = &JsTsImportBinding> {
        self.bindings
            .get(local_name)
            .into_iter()
            .flat_map(|bindings| bindings.iter())
    }

    pub fn bindings_for(&self, local_name: &str) -> impl Iterator<Item = &ImportBinding> {
        self.projected_bindings_for(local_name)
            .map(|binding| &binding.binding)
    }

    pub fn direct_bindings_for(&self, local_name: &str) -> impl Iterator<Item = &ImportBinding> {
        self.projected_bindings_for(local_name)
            .filter(|binding| {
                binding.is_static
                    && matches!(
                        binding.binding.kind,
                        ImportKind::Named | ImportKind::Default
                    )
            })
            .map(|binding| &binding.binding)
    }

    pub fn resolvable_direct_bindings_for(
        &self,
        local_name: &str,
    ) -> impl Iterator<Item = &ImportBinding> {
        self.bindings_for(local_name)
            .filter(|binding| matches!(binding.kind, ImportKind::Named | ImportKind::Default))
    }

    pub fn has_competing_direct_imports(&self, local_name: &str) -> bool {
        self.direct_bindings_for(local_name).nth(1).is_some()
    }

    /// Whether more than one static import claims the same local binding,
    /// including namespace imports. Consumers deriving one external owner must
    /// reject this broader ambiguity; direct-definition resolution keeps using
    /// [`Self::has_competing_direct_imports`] for its narrower candidate set.
    pub fn has_competing_static_imports(&self, local_name: &str) -> bool {
        self.projected_bindings_for(local_name)
            .filter(|binding| binding.is_static)
            .nth(1)
            .is_some()
    }

    pub fn was_truncated(&self, local_name: &str) -> bool {
        self.truncated_names.contains(local_name)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.bindings.keys().map(String::as_str)
    }

    pub fn all_bindings(&self) -> impl Iterator<Item = (&str, &ImportBinding)> {
        self.bindings.iter().flat_map(|(local_name, bindings)| {
            bindings
                .iter()
                .map(move |binding| (local_name.as_str(), &binding.binding))
        })
    }

    /// Every source binding event, including CommonJS declarations superseded
    /// by a later declaration of the same local name. Candidate discovery must
    /// retain these edges; proof-sensitive consumers select the event in force
    /// at each reference with [`Self::binding_at`].
    pub fn all_binding_records(&self) -> impl Iterator<Item = (&str, &JsTsImportBinding)> {
        self.provenance_bindings
            .iter()
            .flat_map(|(local_name, bindings)| {
                bindings
                    .iter()
                    .map(move |binding| (local_name.as_str(), binding))
            })
    }

    /// All source binding events for one local name, including superseded events.
    pub fn binding_records_for<'a>(
        &'a self,
        local_name: &str,
    ) -> impl Iterator<Item = &'a JsTsImportBinding> + 'a {
        self.provenance_bindings
            .get(local_name)
            .into_iter()
            .flatten()
    }

    pub fn has_binding_records(&self, local_name: &str) -> bool {
        self.provenance_bindings
            .get(local_name)
            .is_some_and(|bindings| !bindings.is_empty())
    }

    /// Resolve the declaration in force at `byte`. Every uncertainty is
    /// represented explicitly so consumers cannot accidentally turn a
    /// compatibility projection into exact identity proof.
    pub fn binding_at(&self, local_name: &str, byte: usize) -> JsTsImportBindingResolution<'_> {
        let Some(lexical_bindings) = self.lexical_bindings.as_ref() else {
            return JsTsImportBindingResolution::Incomplete;
        };
        self.binding_at_with_lexical_bindings(local_name, byte, lexical_bindings)
    }

    fn binding_at_with_lexical_bindings(
        &self,
        local_name: &str,
        byte: usize,
        lexical_bindings: &JsTsLexicalBindingIndex,
    ) -> JsTsImportBindingResolution<'_> {
        if lexical_bindings.may_have_undecodable_binding_at(local_name, byte) {
            return JsTsImportBindingResolution::Incomplete;
        }
        let Some(events) = self.provenance_bindings.get(local_name) else {
            return JsTsImportBindingResolution::Unresolved;
        };
        if self.was_truncated(local_name) {
            return JsTsImportBindingResolution::Truncated;
        }
        let Some(scope) = lexical_bindings.binding_scope_at(local_name, byte) else {
            return JsTsImportBindingResolution::Unresolved;
        };
        if !scope.is_complete() {
            return JsTsImportBindingResolution::Incomplete;
        }
        let scoped = events
            .iter()
            .filter(|event| event.provenance.declaration_scope == Some(scope))
            .collect::<Vec<_>>();
        if scoped.is_empty() {
            return JsTsImportBindingResolution::Shadowed;
        }
        // A use inside a nested function can execute after a textually later
        // program-scope assignment. Without a control-flow proof, any write to
        // this exact lexical binding makes its imported value incomplete.
        if lexical_bindings.is_binding_reassigned_at(local_name, byte) {
            return JsTsImportBindingResolution::Reassigned;
        }
        let active = scoped
            .into_iter()
            .filter(|event| match event.provenance.activation {
                JsTsImportBindingActivation::Module => true,
                JsTsImportBindingActivation::AfterInitializer => event
                    .provenance
                    .initializer_range
                    .is_some_and(|initializer| initializer.end_byte <= byte),
            })
            .collect::<Vec<_>>();
        if active.is_empty() {
            return JsTsImportBindingResolution::Inactive;
        }
        if active.iter().any(|event| !event.provenance.is_complete) {
            return JsTsImportBindingResolution::Incomplete;
        }
        let max_order = active
            .iter()
            .map(|event| event.provenance.order)
            .max()
            .expect("active binding list is non-empty");
        let latest = active
            .iter()
            .copied()
            .filter(|event| event.provenance.order == max_order)
            .collect::<Vec<_>>();
        let has_module_activation = active
            .iter()
            .any(|event| event.provenance.activation == JsTsImportBindingActivation::Module);
        let has_initializer_activation = active.iter().any(|event| {
            event.provenance.activation == JsTsImportBindingActivation::AfterInitializer
        });
        let module_count = active
            .iter()
            .filter(|event| event.provenance.activation == JsTsImportBindingActivation::Module)
            .count();
        if latest.len() > 1
            || module_count > 1
            || (has_module_activation && has_initializer_activation)
        {
            return JsTsImportBindingResolution::Ambiguous;
        }
        JsTsImportBindingResolution::Exact(latest[0])
    }
}

impl Default for JsTsImportBinder {
    fn default() -> Self {
        Self::empty()
    }
}

fn source_initializer_range(
    root: Node<'_>,
    declaration_range: Range,
    binder_range: Range,
) -> Option<Range> {
    let declaration = smallest_named_node_covering(
        root,
        declaration_range.start_byte,
        declaration_range.end_byte,
    )?;
    if !matches!(
        declaration.kind(),
        "lexical_declaration" | "variable_declaration"
    ) {
        return None;
    }
    let mut cursor = declaration.walk();
    declaration
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "variable_declarator")
        .find_map(|declarator| {
            let pattern = declarator.child_by_field_name("name")?;
            let owns_binder = pattern_binder_identifiers(pattern)
                .into_iter()
                .any(|binder| {
                    binder.start_byte() == binder_range.start_byte
                        && binder.end_byte() == binder_range.end_byte
                });
            owns_binder
                .then(|| {
                    declarator
                        .child_by_field_name("value")
                        .map(node_source_range)
                })
                .flatten()
        })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsTsImportBindingResolution<'a> {
    Exact(&'a JsTsImportBinding),
    Ambiguous,
    Shadowed,
    Reassigned,
    Truncated,
    Inactive,
    Incomplete,
    Unresolved,
}

/// Semantic environments with the same AST owner are still distinct bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) enum JsTsBindingEnvironment {
    NamedExpressionSelf,
    FunctionParameters,
    FunctionBody,
    Ordinary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct JsTsLexicalBindingScope {
    // These are the syntactic OWNER, not the reference visibility interval.
    pub(crate) start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) node_id: usize,
    pub(crate) environment: JsTsBindingEnvironment,
    complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct JsTsBindingScopeState {
    scope: JsTsLexicalBindingScope,
    is_program: bool,
    visibility_start: usize,
    visibility_end: usize,
    nesting_depth: usize,
}

impl JsTsBindingScopeState {
    fn ordinary(node: Node<'_>, nesting_depth: usize) -> Self {
        Self {
            scope: node_scope(node),
            is_program: node.kind() == "program",
            visibility_start: node.start_byte(),
            visibility_end: node.end_byte(),
            nesting_depth,
        }
    }
}

impl JsTsLexicalBindingScope {
    /// Whether the syntactic owner contains this byte. Reference selection
    /// uses the separate visibility interval in the index's scope state.
    pub fn contains(&self, byte: usize) -> bool {
        brokk_bifrost_core::analyzer::model::byte_range_contains(
            self.start_byte,
            self.end_byte,
            byte,
        )
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub(crate) fn environment_component(&self) -> Option<&'static str> {
        match self.environment {
            JsTsBindingEnvironment::Ordinary => None,
            JsTsBindingEnvironment::NamedExpressionSelf => Some("binding_self"),
            JsTsBindingEnvironment::FunctionParameters => Some("binding_parameters"),
            JsTsBindingEnvironment::FunctionBody => Some("binding_body"),
        }
    }
}

/// Tree-sitter-derived lexical bindings, indexed by the source range in which
/// each name shadows an outer/global binding. Declaration order is deliberately
/// irrelevant: `var` is hoisted and lexical declarations are in the TDZ for
/// their entire scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsLexicalBindingIndex {
    scopes_by_name: HashMap<String, Vec<JsTsBindingScopeState>>,
    undecodable_scopes: Vec<JsTsBindingScopeState>,
    undecodable_writes: Vec<usize>,
    binding_ranges_by_name: HashMap<String, Vec<(JsTsLexicalBindingScope, Range)>>,
    binding_state_by_id: HashMap<usize, JsTsBindingScopeState>,
    incomplete_parameter_patterns: bool,
    require_may_rebind: bool,
    function_declaration_names: HashSet<String>,
    /// Byte offsets of assignment targets, keyed by the assigned name. An
    /// assignment site whose name resolves to the program scope rebinds the
    /// program-level callable, so calls through that name stay ambiguous.
    assignments_by_name: HashMap<String, Vec<usize>>,
    /// Proven aliases of runtime-global roots, indexed by lexical scope.
    global_aliases: HashMap<String, Vec<(JsTsLexicalBindingScope, Range, String)>>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for JsTsLexicalBindingIndex {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::{allocated_table_slot_bytes, vec_slot_bytes};
        std::mem::size_of::<Self>()
            + vec_slot_bytes(&self.undecodable_scopes)
            + vec_slot_bytes(&self.undecodable_writes)
            + allocated_table_slot_bytes::<String>(self.function_declaration_names.capacity())
            + self
                .function_declaration_names
                .iter()
                .map(|name| name.retained_bytes())
                .sum::<usize>()
            + allocated_table_slot_bytes::<(String, Vec<JsTsBindingScopeState>)>(
                self.scopes_by_name.capacity(),
            )
            + self
                .scopes_by_name
                .iter()
                .map(|(name, values)| name.retained_bytes() + vec_slot_bytes(values))
                .sum::<usize>()
            + allocated_table_slot_bytes::<(String, Vec<(JsTsLexicalBindingScope, Range)>)>(
                self.binding_ranges_by_name.capacity(),
            )
            + self
                .binding_ranges_by_name
                .iter()
                .map(|(name, values)| name.retained_bytes() + vec_slot_bytes(values))
                .sum::<usize>()
            + allocated_table_slot_bytes::<(usize, JsTsBindingScopeState)>(
                self.binding_state_by_id.capacity(),
            )
            + allocated_table_slot_bytes::<(String, Vec<usize>)>(
                self.assignments_by_name.capacity(),
            )
            + self
                .assignments_by_name
                .iter()
                .map(|(name, values)| name.retained_bytes() + vec_slot_bytes(values))
                .sum::<usize>()
            + allocated_table_slot_bytes::<(String, Vec<(JsTsLexicalBindingScope, Range, String)>)>(
                self.global_aliases.capacity(),
            )
            + self
                .global_aliases
                .iter()
                .map(|(name, values)| {
                    name.retained_bytes()
                        + vec_slot_bytes(values)
                        + values
                            .iter()
                            .map(|(_, _, target)| target.retained_bytes())
                            .sum::<usize>()
                })
                .sum::<usize>()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JsTsReceiverDeclarationKind {
    DeclarationRoot,
    LocalObject,
    PlainLocal,
    Unsupported,
}

/// A statically nameable runtime access key. Dynamic and unsupported forms are
/// retained as facts so callers can preserve an incomplete result rather than
/// silently dropping the access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsTsRuntimeAccessKey {
    Property(String),
    Index(u32),
    Dynamic,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsTsRuntimeRootResolution {
    /// No lexical declaration covers the source root at the use site.
    UnboundGlobal,
    /// A lexical binding is proven to be a direct alias of a runtime global
    /// root. The source binding remains relevant to shadowing and writes.
    ProvenGlobalAlias,
    /// A lexical declaration covers the source root, so it is not a runtime
    /// global exposure for this route.
    LexicallyBound,
    /// The syntax or binding proof is insufficient to decide the root.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsTsRuntimeMutationEvidence {
    NoKnownWrite,
    KnownWrite,
    KnownWriteAndUnknownEffects,
    UnknownEffects,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsTsRuntimeEffectCoverage {
    /// Every direct call in the tree resolves to a local function whose body
    /// is present in this syntax artifact, and no other hazardous boundary was
    /// observed. Semantic analysis still owns the reachable-body proof.
    ClosedLocalCalls,
    /// An unresolved call or effect boundary may mutate a runtime root.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsTsRuntimeAccessorCoverage {
    /// No syntax-level accessor/proxy/reflection boundary was found. This is
    /// an input to, rather than a replacement for, model behavior proof.
    NoKnownAccessorEffects,
    UnknownAccessorEffects,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsTsRuntimeWriteTarget {
    Root,
    Container,
    Key,
    Destructuring,
    Update,
    ForInOf,
    Delete,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsRuntimeWrite {
    /// The source spelling used at the write site (`globalThis`, an alias, or
    /// `process`). This is evidence, not a runtime identity claim.
    pub binding_name: String,
    /// Canonical global root reached by the proven source path, when one was
    /// found. `process` is used for direct `process` and global-object
    /// `globalThis.process`/`global.process` writes.
    pub root_name: String,
    pub container: Option<String>,
    pub access: Option<JsTsRuntimeAccessKey>,
    pub range: Range,
    pub target_range: Range,
    pub lexical_resolution: JsTsRuntimeRootResolution,
    pub target: JsTsRuntimeWriteTarget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsTsRuntimeExecutionContext {
    Program,
    DeferredFunction(Range),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsRuntimeRead {
    /// Source spelling of the root identifier. The semantic layer supplies
    /// the runtime meaning; this extractor never treats a name as proof.
    pub binding_name: String,
    pub root_name: String,
    pub container: String,
    pub access: JsTsRuntimeAccessKey,
    pub range: Range,
    pub root_range: Range,
    pub container_range: Range,
    /// The structured query seed that represents this access, resolved by
    /// [`runtime_keyed_access_seed`]. Dot-member reads are field accesses
    /// themselves; a subscript read is represented by the base of its
    /// subscript chain, so it does not require mapping every subscript
    /// expression to the field-access kind.
    pub candidate_anchor: Range,
    pub key_range: Range,
    pub lexical_resolution: JsTsRuntimeRootResolution,
    pub mutation: JsTsRuntimeMutationEvidence,
    pub execution: JsTsRuntimeExecutionContext,
    /// Accessor and proxy coverage scoped to this read's own execution
    /// context: its innermost enclosing function, or the program top level
    /// for a top-level read. Direct writes stay module-wide; unknown calls
    /// and member hazards that cannot run before this read, including every
    /// hazard in another function, do not poison it.
    pub accessor: JsTsRuntimeAccessorCoverage,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsRuntimeReadFacts {
    pub reads: Vec<JsTsRuntimeRead>,
    pub writes: Vec<JsTsRuntimeWrite>,
    pub effect_coverage: JsTsRuntimeEffectCoverage,
    pub accessor_coverage: JsTsRuntimeAccessorCoverage,
    /// Number of AST nodes inspected across the bounded extraction passes.
    pub visited_nodes: usize,
    /// Whether every AST traversal pass completed within its node budget.
    /// Unknown effects and deferred execution are represented independently
    /// in the evidence rows and do not make this bit false.
    pub traversal_complete: bool,
    /// False when traversal or emitted-fact capacity omits evidence.
    /// Per-read dynamic keys, writes, unknown effects, and deferred
    /// execution contexts remain represented in their rows.
    pub complete: bool,
}

/// Shared budget for the bounded syntax passes. The public `max_facts` bound
/// limits emitted evidence; this derived node bound prevents a large AST with
/// few matching facts from making extraction unbounded.
#[derive(Debug)]
struct JsTsRuntimeTraversalBudget {
    nodes: NodeBudget,
    facts_truncated: bool,
}

impl JsTsRuntimeTraversalBudget {
    fn for_facts(max_facts: usize) -> Self {
        Self {
            nodes: NodeBudget::new(
                max_facts
                    .saturating_add(1)
                    .saturating_mul(1024)
                    .min(1_000_000),
            ),
            facts_truncated: false,
        }
    }

    fn unbounded() -> Self {
        Self {
            nodes: NodeBudget::new(usize::MAX),
            facts_truncated: false,
        }
    }

    fn visit(&mut self) -> bool {
        self.nodes.visit()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsDirectPropertyDefinition<'tree> {
    pub receiver: JsTsStaticMemberReceiver<'tree>,
    pub property_range: Range,
    /// The assignment or literal allocation that establishes this property.
    pub establishment: Node<'tree>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsStaticMemberReceiver<'tree> {
    pub root: Node<'tree>,
    pub members: Vec<Node<'tree>>,
}

impl JsTsLexicalBindingIndex {
    pub fn build(root: Node<'_>, source: &str) -> Self {
        let mut budget = JsTsRuntimeTraversalBudget::unbounded();
        Self::build_bounded(root, source, &mut budget).0
    }

    fn build_bounded(
        root: Node<'_>,
        source: &str,
        budget: &mut JsTsRuntimeTraversalBudget,
    ) -> (Self, bool) {
        let mut index = Self {
            scopes_by_name: HashMap::default(),
            undecodable_scopes: Vec::new(),
            undecodable_writes: Vec::new(),
            binding_ranges_by_name: HashMap::default(),
            binding_state_by_id: HashMap::default(),
            incomplete_parameter_patterns: false,
            require_may_rebind: true,
            function_declaration_names: HashSet::default(),
            assignments_by_name: HashMap::default(),
            global_aliases: HashMap::default(),
        };
        // Retain the scope from this walk. Resolve aliases after all bindings
        // are known so later declarations still shadow runtime globals.
        let mut pending_aliases = Vec::new();
        let mut has_require_syntax = false;
        struct Frame<'tree> {
            node: Node<'tree>,
            parent_kind: Option<&'static str>,
            depth: usize,
            lexical_scope: Option<JsTsBindingScopeState>,
            declaration_scope: Option<JsTsBindingScopeState>,
            var_scope: Option<JsTsBindingScopeState>,
        }
        let program_state = JsTsBindingScopeState::ordinary(root, 0);
        let mut stack = vec![Frame {
            node: root,
            parent_kind: None,
            depth: 0,
            lexical_scope: Some(program_state),
            declaration_scope: Some(program_state),
            var_scope: Some(program_state),
        }];
        while let Some(Frame {
            node,
            parent_kind,
            depth,
            lexical_scope,
            declaration_scope,
            var_scope,
        }) = stack.pop()
        {
            if !budget.visit() {
                break;
            }
            has_require_syntax |= (node.kind() == "identifier" && slice(node, source) == "require")
                || node.kind() == "import_require_clause";
            if matches!(
                node.kind(),
                "function_declaration" | "generator_function_declaration"
            ) && let Some(name) = node.child_by_field_name("name")
                && let Some(name) = decoded_identifier(slice(name, source))
            {
                index.function_declaration_names.insert(name.into_owned());
            }
            let function_environments = is_function_like(node.kind()).then(|| {
                let expressions = function_parameter_contains_expression(node, budget);
                index.incomplete_parameter_patterns |= expressions.is_none();
                let mut parameters = JsTsBindingScopeState::ordinary(node, depth);
                let mut body = parameters;
                if expressions != Some(false) {
                    parameters.scope.environment = JsTsBindingEnvironment::FunctionParameters;
                    body.scope.environment = JsTsBindingEnvironment::FunctionBody;
                    if let Some(body_node) = node.child_by_field_name("body") {
                        body.visibility_start = body_node.start_byte();
                        body.visibility_end = body_node.end_byte();
                    }
                }
                parameters.scope.complete = expressions.is_some();
                body.scope.complete = expressions.is_some();
                (parameters, body)
            });
            match node.kind() {
                "import_statement" => {
                    let mut binder = JsTsImportBinder::empty();
                    visit_import_statement(node, root, source, &mut binder);
                    let scope = JsTsBindingScopeState::ordinary(root, 0);
                    for name in binder.names() {
                        index.insert(name, scope);
                    }
                    let imported_names: HashSet<_> = binder.names().collect();
                    let mut import_stack = vec![node];
                    while let Some(import_node) = import_stack.pop() {
                        if !budget.visit() {
                            break;
                        }
                        if matches!(import_node.kind(), "identifier" | "type_identifier")
                            && is_declaration_identifier(import_node)
                        {
                            let name = slice(import_node, source);
                            if imported_names.contains(name) {
                                index.insert_binding(name, scope, import_node);
                            }
                        }
                        push_named_children_reversed(import_node, &mut import_stack);
                    }
                }
                "variable_declarator" => {
                    if let Some(pattern) = node.child_by_field_name("name")
                        && let Some(scope) = if parent_kind == Some("variable_declaration") {
                            var_scope
                        } else {
                            lexical_scope
                        }
                    {
                        index.insert_pattern(pattern, source, scope);
                        if pattern.kind() == "identifier"
                            && let Some(value) = node.child_by_field_name("value")
                            && let Some(target) = direct_runtime_global_alias(value, source)
                            && let Some((value_root, _)) = runtime_path(value, source)
                        {
                            pending_aliases.push((scope.scope, pattern, value_root, target));
                        }
                    }
                }
                "for_in_statement" | "for_of_statement" => {
                    if let Some(pattern) = node.child_by_field_name("left") {
                        if let Some(declaration_kind) = for_in_declaration_kind(node, pattern) {
                            let scope = if declaration_kind == "var" {
                                var_scope
                            } else {
                                Some(JsTsBindingScopeState::ordinary(node, depth))
                            };
                            if let Some(scope) = scope {
                                index.insert_pattern(pattern, source, scope);
                            }
                        } else {
                            // `for (binding of values)` and `for (binding in
                            // object)` assign an existing binding on every
                            // iteration. They are not assignment_expression
                            // nodes, so record their structured left target
                            // here rather than silently certifying it stable.
                            index.record_assignment_targets(pattern, source);
                        }
                    }
                }
                "function_declaration" | "generator_function_declaration" => {
                    if let Some(name) = node.child_by_field_name("name")
                        && let Some(scope) = declaration_scope
                    {
                        index.insert_pattern(name, source, scope);
                    }
                }
                "class_declaration" => {
                    if let Some(name) = node.child_by_field_name("name")
                        && let Some(scope) = lexical_scope
                    {
                        index.insert_pattern(name, source, scope);
                    }
                }
                "function_expression"
                | "generator_function"
                | "arrow_function"
                | "method_definition" => {
                    if matches!(node.kind(), "function_expression" | "generator_function")
                        && let Some(name) = node.child_by_field_name("name")
                    {
                        let mut scope = JsTsBindingScopeState::ordinary(node, depth);
                        scope.scope.environment = JsTsBindingEnvironment::NamedExpressionSelf;
                        index.insert_pattern(name, source, scope);
                    }
                }
                "class" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        let mut scope = JsTsBindingScopeState::ordinary(node, depth);
                        scope.scope.environment = JsTsBindingEnvironment::NamedExpressionSelf;
                        index.insert_pattern(name, source, scope);
                    }
                }
                "catch_clause" => {
                    if let Some(parameter) = node.child_by_field_name("parameter") {
                        index.insert_pattern(
                            parameter,
                            source,
                            JsTsBindingScopeState::ordinary(node, depth),
                        );
                    }
                }
                "assignment_expression" | "augmented_assignment_expression" => {
                    if let Some(target) = node.child_by_field_name("left") {
                        index.record_assignment_targets(target, source);
                    }
                }
                "update_expression" => {
                    if let Some(target) = node.child_by_field_name("argument") {
                        index.record_assignment_targets(target, source);
                    }
                }
                _ => {}
            }

            if let Some((parameters, _)) = function_environments {
                index.insert_parameters(node, source, parameters);
            }
            let child_lexical_scope = if matches!(
                node.kind(),
                "program"
                    | "statement_block"
                    | "for_statement"
                    | "for_in_statement"
                    | "switch_body"
                    | "catch_clause"
            ) {
                Some(JsTsBindingScopeState::ordinary(node, depth))
            } else {
                lexical_scope
            };
            let child_declaration_scope = if node.kind() == "statement_block"
                && node.parent().is_some_and(|parent| {
                    is_function_like(parent.kind())
                        && parent.child_by_field_name("body") == Some(node)
                }) {
                // Direct body function declarations instantiate in the var
                // environment. Nested block functions stay block lexical.
                var_scope
            } else if matches!(node.kind(), "program" | "statement_block") {
                Some(JsTsBindingScopeState::ordinary(node, depth))
            } else {
                declaration_scope
            };
            let child_var_scope = function_environments
                .map(|(_, body)| body)
                .or_else(|| {
                    js_ts_is_var_scope_kind(node.kind())
                        .then(|| JsTsBindingScopeState::ordinary(node, depth))
                })
                .or(var_scope);
            let node_kind = node.kind();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                stack.push(Frame {
                    node: child,
                    parent_kind: Some(node_kind),
                    depth: depth + 1,
                    lexical_scope: child_lexical_scope,
                    declaration_scope: child_declaration_scope,
                    var_scope: child_var_scope,
                });
            }
        }
        for scopes in index.scopes_by_name.values_mut() {
            scopes.sort_unstable();
            scopes.dedup();
        }
        for ranges in index.binding_ranges_by_name.values_mut() {
            ranges.sort_unstable();
            ranges.dedup();
        }
        for (scope, binder, value_root, target) in pending_aliases {
            if !budget.visit() {
                break;
            }
            if index.is_bound_at(slice(value_root, source), value_root.start_byte()) {
                continue;
            }
            let Some(name) = decoded_identifier(slice(binder, source)) else {
                continue;
            };
            if !name.is_empty() && index.binding_scope_for_binder(binder) == Some(scope) {
                index
                    .global_aliases
                    .entry(name.to_string())
                    .or_default()
                    .push((scope, node_source_range(binder), target.to_string()));
            }
        }
        let complete = !budget.nodes.exhausted() && !index.incomplete_parameter_patterns;
        index.require_may_rebind = !complete
            || root.has_error()
            || !has_require_syntax
            || implicit_require_may_rebind(root, source, &index, budget);
        let complete = !budget.nodes.exhausted() && !index.incomplete_parameter_patterns;
        (index, complete)
    }

    /// Whether the implicit CommonJS loader can be rebound or observed dynamically.
    pub fn implicit_require_may_rebind(&self) -> bool {
        self.require_may_rebind
    }

    pub fn is_bound_at(&self, name: &str, byte: usize) -> bool {
        self.binding_scope_at(name, byte).is_some()
            || self.may_have_undecodable_binding_at(name, byte)
    }

    /// An invalid spelling or an undecodable binder prevents proving a name unbound.
    pub fn may_have_undecodable_binding_at(&self, name: &str, byte: usize) -> bool {
        decoded_identifier(name).is_none()
            || self
                .undecodable_scopes
                .iter()
                .any(|state| state.visibility_start <= byte && byte < state.visibility_end)
    }

    /// Whether every possible write to this binding has a decodable name.
    pub fn binding_write_sites_complete_at(&self, name: &str, byte: usize) -> bool {
        if self.may_have_undecodable_binding_at(name, byte) {
            return false;
        }
        let Some(scope) = self.binding_scope_at(name, byte) else {
            return self.undecodable_writes.is_empty();
        };
        !self
            .undecodable_writes
            .iter()
            .any(|site| scope.contains(*site))
    }

    fn binding_state_at(&self, name: &str, byte: usize) -> Option<JsTsBindingScopeState> {
        let name = decoded_identifier(name)?;
        self.scopes_by_name
            .get(name.as_ref())?
            .iter()
            .copied()
            .filter(|state| state.visibility_start <= byte && byte < state.visibility_end)
            .min_by_key(|state| {
                (
                    state.visibility_end - state.visibility_start,
                    std::cmp::Reverse(state.nesting_depth),
                    std::cmp::Reverse(state.scope.environment),
                    state.is_program,
                    state.scope,
                )
            })
    }

    pub fn binding_scope_at(&self, name: &str, byte: usize) -> Option<JsTsLexicalBindingScope> {
        self.binding_state_at(name, byte).map(|state| state.scope)
    }

    pub(crate) fn binding_is_program_at(&self, name: &str, byte: usize) -> Option<bool> {
        self.binding_state_at(name, byte)
            .map(|state| state.is_program)
    }

    pub(crate) fn binding_is_program_for_binder(&self, binder: Node<'_>) -> Option<bool> {
        self.binding_state_by_id
            .get(&binder.id())
            .map(|state| state.is_program)
    }

    /// The environment DECLARED by this exact token, independently of what
    /// a reference at the token's byte would select.
    pub fn binding_scope_for_binder(&self, binder: Node<'_>) -> Option<JsTsLexicalBindingScope> {
        self.binding_state_by_id
            .get(&binder.id())
            .map(|state| state.scope)
    }

    pub fn binding_identifier_ranges_for_binder(&self, name: &str, binder: Node<'_>) -> Vec<Range> {
        self.binding_scope_for_binder(binder)
            .filter(JsTsLexicalBindingScope::is_complete)
            .map(|scope| self.binding_ranges_in_scope(name, scope))
            .unwrap_or_default()
    }

    pub(crate) fn binding_ranges_in_scope(
        &self,
        name: &str,
        scope: JsTsLexicalBindingScope,
    ) -> Vec<Range> {
        let Some(name) = decoded_identifier(name) else {
            return Vec::new();
        };
        self.binding_ranges_by_name
            .get(name.as_ref())
            .into_iter()
            .flatten()
            .filter_map(|(candidate, range)| (*candidate == scope).then_some(*range))
            .collect()
    }

    /// Declaration-token ranges for the active lexical binding. Consumers use
    /// these ranges to distinguish a program binding from a same-spelled object
    /// member in the same file without guessing from either FQN shape.
    pub fn binding_identifier_ranges_at(&self, name: &str, byte: usize) -> Vec<Range> {
        let Some(scope) = self.binding_scope_at(name, byte) else {
            return Vec::new();
        };
        if !scope.is_complete() {
            return Vec::new();
        }
        self.binding_ranges_in_scope(name, scope)
    }

    pub(crate) fn receiver_declaration_kind(
        &self,
        root: Node<'_>,
        receiver: Node<'_>,
        name: &str,
        is_export_target: impl Fn(Node<'_>) -> bool,
    ) -> Option<JsTsReceiverDeclarationKind> {
        let Some(scope) = self.binding_scope_at(name, receiver.start_byte()) else {
            // A body-only declaration is not visible in a default initializer.
            // Do not promote an otherwise unbound header write to a declaration.
            let name = decoded_identifier(name)?;
            return self.scopes_by_name.get(name.as_ref()).and_then(|states| {
                states
                    .iter()
                    .any(|state| {
                        state.scope.environment == JsTsBindingEnvironment::FunctionBody
                            && state.scope.contains(receiver.start_byte())
                    })
                    .then_some(JsTsReceiverDeclarationKind::Unsupported)
            });
        };
        if !scope.is_complete() {
            return Some(JsTsReceiverDeclarationKind::Unsupported);
        }
        let ranges = self.binding_ranges_in_scope(name, scope);
        if ranges.is_empty() {
            return None;
        }
        let mut established = None;
        for range in ranges {
            let binder = root.descendant_for_byte_range(range.start_byte, range.end_byte)?;
            let parent = binder.parent()?;
            let kind = match parent.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "function_expression"
                | "generator_function"
                | "class_declaration"
                | "class" => JsTsReceiverDeclarationKind::DeclarationRoot,
                "variable_declarator" if parent.child_by_field_name("name") == Some(binder) => {
                    let Some(value) = parent.child_by_field_name("value") else {
                        continue;
                    };
                    if matches!(
                        value.kind(),
                        "arrow_function" | "function_expression" | "generator_function" | "class"
                    ) {
                        JsTsReceiverDeclarationKind::DeclarationRoot
                    } else if js_ts_assignment_chain_writes_export_target(value, &is_export_target)
                    {
                        // `var req = exports = module.exports = {}` binds `req`
                        // to the exported object, so member writes through it
                        // are declarations.
                        JsTsReceiverDeclarationKind::DeclarationRoot
                    } else if js_ts_object_literal_value(value).is_some() {
                        JsTsReceiverDeclarationKind::LocalObject
                    } else {
                        JsTsReceiverDeclarationKind::PlainLocal
                    }
                }
                _ => JsTsReceiverDeclarationKind::PlainLocal,
            };
            if established.is_some_and(|previous| previous != kind) {
                return Some(JsTsReceiverDeclarationKind::Unsupported);
            }
            established = Some(kind);
        }
        Some(established.unwrap_or(JsTsReceiverDeclarationKind::PlainLocal))
    }

    /// `root` may be a clone of the tree this index was built from. Tree clones
    /// keep source ranges but allocate fresh node identities, so the program
    /// scope is matched by its source range and environment, not `node_id`.
    pub fn is_program_binding_at(&self, name: &str, byte: usize, root: Node<'_>) -> bool {
        let root_scope = node_scope(root);
        self.binding_state_at(name, byte).is_some_and(|state| {
            state.is_program
                && state.scope.start_byte == root_scope.start_byte
                && state.scope.end_byte == root_scope.end_byte
                && state.scope.environment == root_scope.environment
        })
    }

    /// Whether an assignment somewhere in the program rebinds `name` at the
    /// program scope: at the assignment site, `name` resolves to the program
    /// binding, not to a local shadow.
    pub fn is_program_binding_reassigned(&self, name: &str, root: Node<'_>) -> bool {
        if !self.undecodable_writes.is_empty() {
            return true;
        }
        let Some(name) = decoded_identifier(name) else {
            return true;
        };
        self.assignments_by_name
            .get(name.as_ref())
            .is_some_and(|assignments| {
                assignments
                    .iter()
                    .any(|byte| self.is_program_binding_at(name.as_ref(), *byte, root))
            })
    }

    /// Whether an assignment or update rebinds the active lexical binding of
    /// `name` at `byte`. A same-spelled assignment in a nested shadowing scope
    /// does not mutate this binding.
    pub fn is_binding_reassigned_at(&self, name: &str, byte: usize) -> bool {
        if !self.binding_write_sites_complete_at(name, byte) {
            return true;
        }
        let Some(scope) = self.binding_scope_at(name, byte) else {
            return false;
        };
        self.assignment_sites_for_scope(name, scope)
            .next()
            .is_some()
    }

    /// The target-identifier start bytes of every assignment, update, and
    /// `for (binding of/in ...)` write to the active lexical binding of `name`
    /// at `byte`, in any nested scope that does not shadow it. Declarations
    /// are not writes; see [`Self::binding_identifier_ranges_at`].
    pub fn binding_write_sites_at(&self, name: &str, byte: usize) -> Vec<usize> {
        let Some(scope) = self.binding_scope_at(name, byte) else {
            return Vec::new();
        };
        self.assignment_sites_for_scope(name, scope).collect()
    }

    /// Whether an assignment or update rebinds the active lexical binding of
    /// `name` before its use at `byte`.
    pub fn is_binding_reassigned_before_at(&self, name: &str, byte: usize) -> bool {
        if !self.binding_write_sites_complete_at(name, byte) {
            return true;
        }
        let Some(scope) = self.binding_scope_at(name, byte) else {
            return false;
        };
        self.assignment_sites_for_scope(name, scope)
            .any(|assignment| assignment < byte)
    }

    fn assignment_sites_for_scope<'a>(
        &'a self,
        name: &'a str,
        scope: JsTsLexicalBindingScope,
    ) -> impl Iterator<Item = usize> + 'a {
        self.assignments_by_name
            .get(decoded_identifier(name).as_deref().unwrap_or(name))
            .into_iter()
            .flatten()
            .copied()
            .filter(move |assignment| self.binding_scope_at(name, *assignment) == Some(scope))
    }

    /// Resolve a source alias to a known runtime-global spelling at a use
    /// site. Alias resolution is deliberately narrow: only a direct binding
    /// from `process`, `globalThis`, or `global` is accepted, and reassigned
    /// aliases are rejected.
    fn runtime_global_alias_at(&self, name: &str, byte: usize) -> Option<&str> {
        let name = decoded_identifier(name)?;
        let name = name.as_ref();
        if self.may_have_undecodable_binding_at(name, byte) {
            return None;
        }
        let scope = self.binding_scope_at(name, byte)?;
        if !scope.is_complete() || self.is_binding_reassigned_at(name, byte) {
            return None;
        }
        let active_binder = self
            .binding_ranges_by_name
            .get(name)?
            .iter()
            .filter(|(binding_scope, range)| *binding_scope == scope && range.start_byte <= byte)
            .max_by_key(|(_, range)| range.start_byte)
            .map(|(_, range)| *range)?;
        self.global_aliases
            .get(name)?
            .iter()
            .filter(|(alias_scope, binder_range, _)| {
                *alias_scope == scope && *binder_range == active_binder
            })
            .map(|(_, _, target)| target.as_str())
            .next()
    }

    fn record_assignment_targets(&mut self, target: Node<'_>, source: &str) {
        for binder in write_target_binder_identifiers(target) {
            let name = slice(binder, source);
            match decoded_identifier(name) {
                Some(name) if !name.is_empty() => self
                    .assignments_by_name
                    .entry(name.into_owned())
                    .or_default()
                    .push(binder.start_byte()),
                None => self.undecodable_writes.push(binder.start_byte()),
                _ => {}
            }
        }
    }

    fn insert_parameters(
        &mut self,
        function: Node<'_>,
        source: &str,
        scope: JsTsBindingScopeState,
    ) {
        let Some(parameters) = function
            .child_by_field_name("parameters")
            .or_else(|| function.child_by_field_name("parameter"))
        else {
            return;
        };
        self.insert_pattern(parameters, source, scope);
    }

    fn insert_pattern(&mut self, pattern: Node<'_>, source: &str, scope: JsTsBindingScopeState) {
        for binder in pattern_binder_identifiers(pattern) {
            let name = slice(binder, source);
            if !name.is_empty() {
                self.insert_binding(name, scope, binder);
            }
        }
    }

    fn insert_binding(&mut self, name: &str, state: JsTsBindingScopeState, binder: Node<'_>) {
        let Some(name) = decoded_identifier(name) else {
            self.undecodable_scopes.push(state);
            return;
        };
        self.insert(name.as_ref(), state);
        let range = Range {
            start_byte: binder.start_byte(),
            end_byte: binder.end_byte(),
            start_line: binder.start_position().row,
            end_line: binder.end_position().row,
        };
        let ranges = self
            .binding_ranges_by_name
            .entry(name.to_string())
            .or_default();
        ranges.push((state.scope, range));
        self.binding_state_by_id.insert(binder.id(), state);
    }

    fn insert(&mut self, name: &str, state: JsTsBindingScopeState) {
        if let Some(name) = decoded_identifier(name) {
            self.scopes_by_name
                .entry(name.into_owned())
                .or_default()
                .push(state);
        } else {
            self.undecodable_scopes.push(state);
        }
    }
}

/// Whether a grammar node kind names a binding in JavaScript or TypeScript.
/// `undefined` is an ordinary binding name there (a formal parameter, a
/// `var`/`let`/`const` declarator, or a catch parameter may be spelled
/// `undefined`), but tree-sitter parses that token as its own `undefined`
/// node kind instead of `identifier`.
pub fn is_js_ts_binding_name_kind(kind: &str) -> bool {
    matches!(kind, "identifier" | "undefined")
}

/// FunctionDeclarationInstantiation's ContainsExpression on binding syntax.
/// Destructuring/rest alone do not split parameter and var environments.
/// Inspect pattern fields only; type annotations and default RHS expressions
/// are not patterns and must not be traversed as such. None is an explicit
/// recovery/unsupported-pattern/budget boundary, not a no-expression proof.
fn function_parameter_contains_expression(
    function: Node<'_>,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> Option<bool> {
    let Some(parameters) = function
        .child_by_field_name("parameters")
        .or_else(|| function.child_by_field_name("parameter"))
    else {
        return (!function.has_error() && !function.is_missing()).then_some(false);
    };
    let mut stack = vec![parameters];
    let mut contains = false;
    while let Some(node) = stack.pop() {
        if !budget.visit() || node.has_error() || node.is_missing() {
            return None;
        }
        if node.is_extra() {
            continue;
        }
        match node.kind() {
            // A binder leaf proves nothing about default expressions.
            kind if is_js_ts_binding_name_kind(kind) => {}
            "type_identifier" | "shorthand_property_identifier_pattern" | "this" => {}
            "required_parameter" | "optional_parameter" => {
                contains |= node.child_by_field_name("value").is_some();
                stack.push(
                    node.child_by_field_name("pattern")
                        .or_else(|| node.child_by_field_name("name"))?,
                );
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                contains = true;
                stack.push(node.child_by_field_name("left")?);
            }
            "pair_pattern" => {
                contains |= node
                    .child_by_field_name("key")
                    .is_some_and(|key| key.kind() == "computed_property_name");
                stack.push(node.child_by_field_name("value")?);
            }
            "formal_parameters" | "object_pattern" | "array_pattern" | "rest_pattern" => {
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            _ => return None,
        }
    }
    Some(contains)
}

/// Whether `focus`, a read of `name`, eagerly reads an enclosing `let`,
/// `const` or parameter binder before that binder is initialized:
/// `const x: T = x`, `function f(x: T = x)`, `const { a = a } = v`. Such a
/// read is in TDZ, and the uninitialized binding still shadows any outer one,
/// so callers must not answer the declared or an outer type. A `var` is
/// hoisted rather than in TDZ, and a redeclaration (`var x: T = x` after an
/// earlier `var x`) reads the initialized binding, so `var` declarators are
/// left to the caller's lexical lookup.
///
/// A declaration's initializer runs before any of its binders exist. Inside
/// the pattern, elements initialize left to right and each element's default
/// or computed key runs before its own binders, so in `const { a, b = a } = v`
/// the `a` in `b`'s default is initialized while in `const { a = b, b } = v`
/// the `b` is not.
///
/// The walk stops at the read's innermost binding scope. A read under a
/// function-like node is deferred until a call, after initialization. A
/// block inside an initializer (a class `static { ... }` block) may declare
/// the name again, so the caller's lexical lookup decides from there; an
/// eager static-block read of the enclosing binder is not refused here.
pub fn reads_uninitialized_enclosing_binder(focus: Node<'_>, source: &str, name: &str) -> bool {
    let names = |binder: &Node<'_>| source.get(binder.byte_range()).map(str::trim) == Some(name);
    // The innermost pattern element or declaration whose evaluation contains
    // the read: its default or computed key runs before its own binders.
    let mut element = None;
    let mut ancestor = focus.parent();
    while let Some(node) = ancestor {
        if is_function_like(node.kind()) || crate::scope_source::is_core_binding_scope(node) {
            return false;
        }
        let is_declaration = matches!(
            node.kind(),
            "variable_declarator"
                | "required_parameter"
                | "optional_parameter"
                | "formal_parameter"
        );
        if is_declaration
            || matches!(
                node.kind(),
                "assignment_pattern" | "object_assignment_pattern" | "pair_pattern"
            )
        {
            element.get_or_insert(node);
        }
        if is_declaration
            && let Some(pattern) = node
                .child_by_field_name("pattern")
                .or_else(|| node.child_by_field_name("name"))
            && let Some(binder) = pattern_binder_identifiers(pattern).into_iter().find(names)
        {
            // A selected binder is the declaration site, not a read; `var`
            // is hoisted or redeclared.
            if binder.id() == focus.id()
                || node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "variable_declaration")
            {
                return false;
            }
            // Outside the pattern (in the initializer) the read runs before
            // every binder of the declaration.
            let in_pattern = pattern.start_byte() <= focus.start_byte()
                && focus.end_byte() <= pattern.end_byte();
            let element = if in_pattern {
                element.unwrap_or(node)
            } else {
                node
            };
            return binder.end_byte() > element.start_byte();
        }
        ancestor = node.parent();
    }
    false
}

/// Collects the binder identifier nodes of a binding pattern in source order:
/// plain identifiers, object/array destructuring (including renamed
/// `pair_pattern` values, defaults, and rest binders), and parameter wrappers.
pub fn pattern_binder_identifiers(pattern: Node<'_>) -> Vec<Node<'_>> {
    pattern_binder_identifiers_with(pattern, &mut || true).expect("unbounded binder walk")
}

fn pattern_binder_identifiers_with<'tree>(
    pattern: Node<'tree>,
    visit: &mut impl FnMut() -> bool,
) -> Option<Vec<Node<'tree>>> {
    let mut binders = Vec::new();
    let mut stack = vec![pattern];
    while let Some(node) = stack.pop() {
        if !visit() {
            return None;
        }
        match node.kind() {
            kind if is_js_ts_binding_name_kind(kind) => binders.push(node),
            "type_identifier" | "shorthand_property_identifier_pattern" => binders.push(node),
            "required_parameter" | "optional_parameter" => {
                if let Some(pattern) = node
                    .child_by_field_name("pattern")
                    .or_else(|| node.child_by_field_name("name"))
                {
                    stack.push(pattern);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = node.child_by_field_name("left") {
                    stack.push(left);
                }
            }
            "pair_pattern" => {
                if let Some(value) = node.child_by_field_name("value") {
                    stack.push(value);
                }
            }
            "formal_parameters" | "object_pattern" | "array_pattern" | "rest_pattern" => {
                let mut cursor = node.walk();
                let children: Vec<_> = node.named_children(&mut cursor).collect();
                stack.extend(children.into_iter().rev());
            }
            _ => {}
        }
    }
    Some(binders)
}

pub fn decoded_identifier(raw: &str) -> Option<std::borrow::Cow<'_, str>> {
    if !raw.contains('\\') {
        return Some(std::borrow::Cow::Borrowed(raw));
    }
    let name = String::from_utf16(&decode_js_escaped_text(raw, JsEscapeMode::Identifier)?).ok()?;
    let mut chars = name.chars();
    let start = icu_properties::CodePointSetData::new::<icu_properties::props::IdStart>();
    let part = icu_properties::CodePointSetData::new::<icu_properties::props::IdContinue>();
    if !chars
        .next()
        .is_some_and(|c| matches!(c, '$' | '_') || start.contains(c))
        || !chars.all(|c| matches!(c, '$' | '_' | '\u{200c}' | '\u{200d}') || part.contains(c))
    {
        return None;
    }
    if matches!(
        name.as_str(),
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "enum"
            // Script-or-module mode is unavailable to the index, so escaped
            // context-dependent reserved spellings must remain gaps.
            | "await" | "yield" | "let" | "static" | "implements" | "interface"
            | "package" | "private" | "protected" | "public"
    ) {
        return None;
    }
    Some(std::borrow::Cow::Owned(name))
}

/// A file-wide, conservative certificate for the implicit CommonJS loader.
/// Bindings or writes to wrapper names, any `arguments` identifier, `eval`,
/// escapes, `with`, malformed syntax and budget refusal withhold the proof.
fn implicit_require_may_rebind(
    root: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> bool {
    let mut stack = vec![(root, None)];
    while let Some((node, field)) = stack.pop() {
        if !budget.visit()
            || node.is_error()
            || node.is_missing()
            || node.kind() == "with_statement"
        {
            return true;
        }
        if node.kind().ends_with("identifier") || node.kind().ends_with("identifier_pattern") {
            let raw = slice(node, source);
            let Some(decoded) = decoded_identifier(raw) else {
                return true;
            };
            if raw != decoded.as_ref() {
                return true;
            }
            if node.kind() == "identifier" && decoded == "eval" {
                return true;
            }
            if decoded == "arguments"
                && matches!(
                    node.kind(),
                    "identifier"
                        | "shorthand_property_identifier"
                        | "shorthand_property_identifier_pattern"
                        | "type_identifier"
                )
            {
                return true;
            }
            if matches!(
                decoded.as_ref(),
                "require" | "exports" | "module" | "__filename" | "__dirname" | "arguments"
            ) {
                let Some(parent) = node.parent() else {
                    return true;
                };
                if parent.is_error()
                    || parent.is_missing()
                    || matches!(
                        field,
                        Some("name" | "alias" | "pattern" | "parameter" | "label")
                    )
                    || (field == Some("left")
                        && matches!(
                            parent.kind(),
                            "assignment_expression"
                                | "augmented_assignment_expression"
                                | "for_in_statement"
                                | "for_of_statement"
                        ))
                    || (field == Some("argument") && parent.kind() == "update_expression")
                    || node.kind().ends_with("_pattern")
                    || parent.kind().ends_with("_pattern")
                    || parent.kind() == "formal_parameters"
                    || (parent.kind() == "variable_declarator" && field != Some("value"))
                    || lexical.binding_scope_for_binder(node).is_some()
                    || is_declaration_identifier(node)
                {
                    return true;
                }
                // Fields have grammar-defined roles. Unfielded identifiers are
                // accepted only in expression containers that cannot bind them.
                match field {
                    Some(
                        "object" | "function" | "property" | "value" | "left" | "right"
                        | "argument" | "index" | "condition" | "consequence" | "alternative"
                        | "key" | "initializer" | "increment" | "constructor" | "module" | "type"
                        | "source" | "body",
                    ) => {}
                    None if matches!(
                        parent.kind(),
                        "arguments"
                            | "return_statement"
                            | "expression_statement"
                            | "parenthesized_expression"
                            | "array"
                            | "sequence_expression"
                            | "template_substitution"
                            | "object"
                    ) => {}
                    _ => return true,
                }
            }
        }
        let target = match node.kind() {
            "assignment_expression"
            | "augmented_assignment_expression"
            | "for_in_statement"
            | "for_of_statement" => node.child_by_field_name("left"),
            "update_expression" => node.child_by_field_name("argument"),
            _ => None,
        };
        if let Some(target) = target {
            let Some(binders) =
                write_target_binder_identifiers_with(target, &mut || budget.visit())
            else {
                return true;
            };
            if binders.into_iter().any(|binder| {
                matches!(
                    slice(binder, source),
                    "require" | "exports" | "module" | "__filename" | "__dirname" | "arguments"
                )
            }) {
                return true;
            }
        }
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                if child.is_named() {
                    stack.push((child, cursor.field_name()));
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }
    false
}

// Bound per-call shape inspection to avoid quadratic repeated work.
const MAX_COMMONJS_BINDING_SHAPE: usize = 64;

/// Exact means that if the call invokes anything, it invokes this member.
/// The proof certifies the wrapper's `require` identifier retains its original
/// function and assumes standard module loading. `module.require`,
/// `require.cache`, `Module._load`, `jest.mock` and loader hooks are outside
/// this boundary, as with static and other language imports.
///
/// Only a direct, single-declarator program statement with a simple binding
/// and a direct `require` initializer is admitted. Wrapper bindings, other
/// declarations and same-named functions are refused. Remaining bindings start
/// in the TDZ or as undefined, so a pre-initialization read throws before a
/// call; a deferred use therefore needs no ordering proof. This admission and
/// the unique-declaration rule are precision rules.
pub fn exact_commonjs_binding(
    root: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
    binder: Node<'_>,
    use_site: Node<'_>,
) -> bool {
    if lexical.implicit_require_may_rebind() {
        return false;
    }
    let name = slice(binder, source);
    let ranges = lexical.binding_identifier_ranges_for_binder(name, binder);
    if ranges.len() != 1
        || lexical.function_declaration_names.contains(name)
        || !lexical.is_program_binding_at(name, binder.start_byte(), root)
    {
        return false;
    }
    let mut decl = binder;
    while decl.kind() != "variable_declarator" {
        let Some(parent) = decl.parent() else {
            return false;
        };
        decl = parent;
    }
    let Some(pattern) = decl.child_by_field_name("name") else {
        return false;
    };
    let pattern_is_simple = match pattern.kind() {
        "identifier" => true,
        "object_pattern" => {
            if pattern.named_child_count() > MAX_COMMONJS_BINDING_SHAPE {
                return false;
            }
            let mut cursor = pattern.walk();
            pattern
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra())
                .all(|entry| match entry.kind() {
                    "shorthand_property_identifier_pattern" => true,
                    "pair_pattern" => {
                        entry
                            .child_by_field_name("key")
                            .is_some_and(|key| key.kind() == "property_identifier")
                            && entry
                                .child_by_field_name("value")
                                .is_some_and(|value| value.kind() == "identifier")
                    }
                    _ => false,
                })
        }
        _ => false,
    };
    if !pattern_is_simple {
        return false;
    }
    let Some(mut initializer) = decl.child_by_field_name("value") else {
        return false;
    };
    let mut member_depth = 0;
    while initializer.kind() == "member_expression" {
        member_depth += 1;
        if member_depth > MAX_COMMONJS_BINDING_SHAPE
            || initializer.named_child_count() > MAX_COMMONJS_BINDING_SHAPE
        {
            return false;
        }
        let mut cursor = initializer.walk();
        if initializer
            .children(&mut cursor)
            .any(|child| child.kind() == "optional_chain")
            || initializer
                .child_by_field_name("property")
                .is_none_or(|property| property.kind() != "property_identifier")
        {
            return false;
        }
        let Some(object) = initializer.child_by_field_name("object") else {
            return false;
        };
        initializer = object;
    }
    if initializer.named_child_count() > MAX_COMMONJS_BINDING_SHAPE {
        return false;
    }
    let mut cursor = initializer.walk();
    if initializer
        .children(&mut cursor)
        .any(|child| matches!(child.kind(), "optional_chain" | "type_arguments"))
    {
        return false;
    }
    let Some(callee) = initializer.child_by_field_name("function") else {
        return false;
    };
    let Some(arguments) = initializer.child_by_field_name("arguments") else {
        return false;
    };
    if arguments.named_child_count() > MAX_COMMONJS_BINDING_SHAPE {
        return false;
    }
    let mut cursor = arguments.walk();
    let mut arguments = arguments
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    if !arguments
        .next()
        .is_some_and(|argument| argument.kind() == "string")
        || arguments.next().is_some()
    {
        return false;
    }
    if require_call_module_specifier(initializer, source).is_none()
        || lexical.is_bound_at("require", callee.start_byte())
    {
        return false;
    }
    let Some(statement) = decl.parent() else {
        return false;
    };
    if !matches!(
        statement.kind(),
        "lexical_declaration" | "variable_declaration"
    ) || statement.parent() != Some(root)
    {
        return false;
    }
    if statement.named_child_count() > MAX_COMMONJS_BINDING_SHAPE {
        return false;
    }
    let mut cursor = statement.walk();
    if statement
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "variable_declarator")
        .count()
        != 1
    {
        return false;
    }
    if use_site.start_byte() >= statement.end_byte() {
        return true;
    }
    let mut current = use_site;
    while let Some(parent) = current.parent() {
        if is_function_like(parent.kind())
            || matches!(
                parent.kind(),
                "class_body"
                    | "class_static_block"
                    | "field_definition"
                    | "public_field_definition"
            )
        {
            return true;
        }
        current = parent;
    }
    false
}

/// Collect identifier binders written by an assignment target, including wrapped
/// targets nested in destructuring patterns. Member writes are not bindings.
pub fn write_target_binder_identifiers(target: Node<'_>) -> Vec<Node<'_>> {
    write_target_binder_identifiers_with(target, &mut || true).expect("unbounded write-target walk")
}

fn write_target_binder_identifiers_with<'tree>(
    target: Node<'tree>,
    visit: &mut impl FnMut() -> bool,
) -> Option<Vec<Node<'tree>>> {
    let mut binders = Vec::new();
    let mut stack = vec![target];
    while let Some(node) = stack.pop() {
        if !visit() {
            return None;
        }
        match node.kind() {
            "as_expression" | "satisfies_expression" | "type_assertion" | "non_null_expression" => {
                stack.extend(ts_type_wrapper_operand(node));
            }
            "parenthesized_expression" => {
                let mut cursor = node.walk();
                stack.extend(
                    node.named_children(&mut cursor)
                        .find(|child| !child.is_extra()),
                );
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                stack.extend(node.child_by_field_name("left"));
            }
            "pair_pattern" | "pair" => stack.extend(node.child_by_field_name("value")),
            "object_pattern" | "array_pattern" | "rest_pattern" | "spread_element" | "array"
            | "object" => {
                let mut cursor = node.walk();
                let children: Vec<_> = node.named_children(&mut cursor).collect();
                stack.extend(children.into_iter().rev());
            }
            _ => binders.extend(pattern_binder_identifiers_with(node, visit)?),
        }
    }
    Some(binders)
}

/// Visit each direct parameter child in source order.
pub(crate) fn for_each_parameter<'tree>(
    parameters: Node<'tree>,
    mut visit: impl FnMut(Node<'tree>),
) {
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        visit(parameter);
    }
}

/// The nonempty name of the indexed parameter selected by a dialect's binder rule.
/// An unparenthesized arrow (`x => x`) has a single `parameter` field instead of
/// a `parameters` list.
pub fn parameter_name_at_index<'tree>(
    function: Node<'tree>,
    source: &str,
    parameter_index: usize,
    mut name_node: impl FnMut(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<String> {
    let parameters = match function.child_by_field_name("parameters") {
        Some(parameters) => {
            let mut cursor = parameters.walk();
            parameters.named_children(&mut cursor).collect::<Vec<_>>()
        }
        None => function
            .child_by_field_name("parameter")
            .into_iter()
            .collect(),
    };
    parameters
        .into_iter()
        .filter_map(&mut name_node)
        .nth(parameter_index)
        .map(|name| slice(name, source).trim().to_string())
        .filter(|name| !name.is_empty())
}

/// Find a function body's direct return that preserves one parameter's object shape.
/// The language supplies nested-scope and expression rules; the iterative tree walk is shared.
pub(crate) fn function_returns_parameter_shape<'tree>(
    node: Node<'tree>,
    root_id: usize,
    is_nested_scope: impl Fn(&str) -> bool,
    mut expression_preserves_shape: impl FnMut(Node<'tree>) -> bool,
) -> bool {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if node.id() != root_id && is_nested_scope(node.kind()) {
            continue;
        }
        if node.kind() == "return_statement" {
            let mut cursor = node.walk();
            if node
                .named_children(&mut cursor)
                .next()
                .is_some_and(&mut expression_preserves_shape)
            {
                return true;
            }
            continue;
        }
        push_named_children_reversed(node, &mut stack);
    }
    false
}

/// Check whether an identifier expression or object spread preserves a parameter's shape.
/// The caller supplies expression unwrapping and source-name rules for its dialect.
pub(crate) fn expression_preserves_parameter_shape<'tree>(
    expression: Node<'tree>,
    parameter_name: &str,
    mut unwrap_expression: impl FnMut(Node<'tree>) -> Option<Node<'tree>>,
    mut names_parameter: impl FnMut(Node<'tree>, &str) -> bool,
) -> bool {
    let Some(expression) = unwrap_expression(expression) else {
        return false;
    };
    if matches!(expression.kind(), "identifier" | "property_identifier")
        && names_parameter(expression, parameter_name)
    {
        return true;
    }
    if expression.kind() != "object" {
        return false;
    }
    let mut cursor = expression.walk();
    expression.named_children(&mut cursor).any(|child| {
        child.kind() == "spread_element"
            && child
                .named_child(0)
                .and_then(&mut unwrap_expression)
                .is_some_and(|spread| names_parameter(spread, parameter_name))
    })
}

/// The key node of a supported JavaScript/TypeScript object-literal property.
pub fn object_literal_property_key_node(property: Node<'_>) -> Option<Node<'_>> {
    match property.kind() {
        "pair" => property
            .child_by_field_name("key")
            .or_else(|| property.named_child(0)),
        "shorthand_property_identifier" => Some(property),
        "method_definition" => property.child_by_field_name("name"),
        _ => None,
    }
}

/// Decode a selected literal only when its value is representable in UTF-8.
pub(crate) fn js_ts_string_literal_value(node: Node<'_>, source: &str) -> Option<String> {
    String::from_utf16(&js_ts_string_literal_code_units(node, source)?).ok()
}

/// Exact UTF-16 value of a structurally selected JS/TS string literal.
///
/// JavaScript strings may contain lone surrogates. Keep those code units here;
/// callers requiring a Rust string must use strict `String::from_utf16`.
/// This is context-independent best-effort value decoding, not compiler
/// early-error validation: ordinary strings accept legacy escapes even when
/// strict-mode or module context would forbid them.
/// The returned value belongs to this node's caller and is never retained.
pub fn js_ts_string_literal_code_units(node: Node<'_>, source: &str) -> Option<Vec<u16>> {
    if node.has_error() || node.is_missing() {
        return None;
    }
    let template = match node.kind() {
        "string" => false,
        "template_string" => {
            let mut cursor = node.walk();
            if node
                .named_children(&mut cursor)
                .any(|child| child.kind() == "template_substitution")
            {
                return None;
            }
            true
        }
        _ => return None,
    };
    let raw = slice(node, source);
    let delimiter = raw.chars().next()?;
    if !matches!(delimiter, '\'' | '"' | '`')
        || (delimiter == '`') != template
        || raw.len() < 2
        || !raw.ends_with(delimiter)
    {
        return None;
    }
    let mode = if template {
        JsEscapeMode::Template
    } else {
        JsEscapeMode::String
    };
    decode_js_escaped_text(&raw[1..raw.len() - 1], mode)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsEscapeMode {
    String,
    Template,
    Identifier,
}

fn decode_js_escaped_text(content: &str, mode: JsEscapeMode) -> Option<Vec<u16>> {
    let mut value = Vec::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    let mut encoded = [0; 2];
    while let Some(character) = chars.next() {
        if character != '\\' {
            if matches!(character, '\r' | '\n') {
                if mode != JsEscapeMode::Template {
                    return None;
                }
                if character == '\r' {
                    chars.next_if_eq(&'\n');
                }
                value.push(u16::from(b'\n'));
            } else {
                value.extend_from_slice(character.encode_utf16(&mut encoded));
            }
            continue;
        }
        let escape = chars.next()?;
        if mode == JsEscapeMode::Identifier && escape != 'u' {
            return None;
        }
        match escape {
            'b' => value.push(0x0008),
            'f' => value.push(0x000c),
            'n' => value.push(0x000a),
            'r' => value.push(0x000d),
            't' => value.push(0x0009),
            'v' => value.push(0x000b),
            '\n' | '\u{2028}' | '\u{2029}' => {}
            '\r' => {
                chars.next_if_eq(&'\n');
            }
            '0'..='7' => {
                // Annex B legacy octal escapes exist in scripts, but not
                // templates. A leading 4..7 permits only one more octal digit.
                if mode == JsEscapeMode::Template {
                    if escape != '0' || chars.peek().is_some_and(char::is_ascii_digit) {
                        return None;
                    }
                    value.push(0);
                    continue;
                }
                let mut octal = escape.to_digit(8)? as u16;
                let remaining = if escape <= '3' { 2 } else { 1 };
                for _ in 0..remaining {
                    let Some(digit) = chars.peek().and_then(|digit| digit.to_digit(8)) else {
                        break;
                    };
                    chars.next();
                    octal = octal * 8 + digit as u16;
                }
                value.push(octal);
            }
            '8' | '9' if mode == JsEscapeMode::Template => return None,
            'x' => {
                let high = chars.next()?.to_digit(16)?;
                let low = chars.next()?.to_digit(16)?;
                value.push((high * 16 + low) as u16);
            }
            'u' => {
                let code_point = if chars.next_if_eq(&'{').is_some() {
                    let mut code_point = 0u32;
                    let mut digits = 0;
                    loop {
                        let digit = chars.next()?;
                        if digit == '}' {
                            break;
                        }
                        code_point = code_point
                            .checked_mul(16)?
                            .checked_add(digit.to_digit(16)?)?;
                        if code_point > 0x10ffff {
                            return None;
                        }
                        digits += 1;
                    }
                    if digits == 0 {
                        return None;
                    }
                    code_point
                } else {
                    let mut code_point = 0;
                    for _ in 0..4 {
                        code_point = code_point * 16 + chars.next()?.to_digit(16)?;
                    }
                    code_point
                };
                if mode == JsEscapeMode::Identifier {
                    // Identifier escapes denote individual Unicode scalars;
                    // adjacent surrogate escapes cannot combine as in strings.
                    value.extend_from_slice(char::from_u32(code_point)?.encode_utf16(&mut encoded));
                } else if code_point <= 0xffff {
                    value.push(code_point as u16);
                } else {
                    value.extend_from_slice(char::from_u32(code_point)?.encode_utf16(&mut encoded));
                }
            }
            other => value.extend_from_slice(other.encode_utf16(&mut encoded)),
        }
    }
    Some(value)
}

/// Static object key identity, distinct from a nameable declaration member.
///
/// Quoted keys use their exact JavaScript string value, including empty and
/// lone-surrogate keys. Computed keys remain unsupported; numeric and bare
/// identifier keys retain their existing spelling-based identity.
pub fn object_literal_property_key_value(node: Node<'_>, source: &str) -> Option<Vec<u16>> {
    let key = object_literal_property_key_node(node)?;
    if key.has_error() || key.is_missing() || key.kind() == "computed_property_name" {
        return None;
    }
    if key.kind() == "string" {
        return js_ts_string_literal_code_units(key, source);
    }
    let name = crate::model::trim_statement(slice(key, source));
    (!name.is_empty()).then(|| name.encode_utf16().collect())
}

pub fn direct_property_definitions<'tree>(
    root: Node<'tree>,
    source: &str,
    target_ranges: &[Range],
    target_member: &str,
) -> Vec<JsTsDirectPropertyDefinition<'tree>> {
    let mut definitions = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let receiver = direct_property_definition(node, source)
            .filter(|(_, property)| slice(*property, source) == target_member);
        if let Some((receiver, property)) = receiver
            && target_ranges
                .iter()
                .any(|range| range.contains(&node_source_range(property)))
        {
            let definition = JsTsDirectPropertyDefinition {
                receiver,
                establishment: match node.kind() {
                    "assignment_expression" | "augmented_assignment_expression" => node,
                    _ => node.parent().expect("object entry has a literal parent"),
                },
                property_range: Range {
                    start_byte: property.start_byte(),
                    end_byte: property.end_byte(),
                    start_line: property.start_position().row,
                    end_line: property.end_position().row,
                },
            };
            definitions.push(definition);
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    definitions
}

/// Capture a property from one admitted declaration node. This borrows the
/// same AST receiver helpers as the current-file property query.
pub(crate) fn direct_property_definition<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(JsTsStaticMemberReceiver<'tree>, Node<'tree>)> {
    match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => {
            let left = node.child_by_field_name("left")?;
            let property = left.child_by_field_name("property")?;
            direct_assignment_receiver(left, source, slice(property, source))
        }
        "pair" => {
            let key = node.child_by_field_name("key")?;
            direct_object_property_receiver(node, key, source, slice(key, source))
        }
        "shorthand_property_identifier" => {
            direct_object_property_receiver(node, node, source, slice(node, source))
        }
        "method_definition" => {
            let name = node.child_by_field_name("name")?;
            direct_object_property_receiver(node, name, source, slice(name, source))
        }
        _ => None,
    }
}

fn direct_assignment_receiver<'tree>(
    left: Node<'tree>,
    source: &str,
    target_member: &str,
) -> Option<(JsTsStaticMemberReceiver<'tree>, Node<'tree>)> {
    if left.kind() != "member_expression" {
        return None;
    }
    let receiver = left.child_by_field_name("object")?;
    let property = left.child_by_field_name("property")?;
    if slice(property, source) != target_member {
        return None;
    }
    static_member_receiver(receiver, source).map(|receiver| (receiver, property))
}

/// The receiver chain that owns `property` when `property` is the key of
/// `entry`, an entry of an object literal that is the whole value of a binding.
/// `entry` is the `pair` for `{ key: value }` and the shorthand identifier
/// itself for `{ key }`.
fn direct_object_property_receiver<'tree>(
    entry: Node<'tree>,
    property: Node<'tree>,
    source: &str,
    target_member: &str,
) -> Option<(JsTsStaticMemberReceiver<'tree>, Node<'tree>)> {
    if slice(property, source) != target_member {
        return None;
    }
    let mut value = entry.parent().filter(|parent| parent.kind() == "object")?;
    let mut literal_members = Vec::new();
    let bound = loop {
        let parent = value.parent()?;
        if parent.kind() == "parenthesized_expression" && parent.named_child(0) == Some(value) {
            value = parent;
        } else if parent.kind() == "pair" && parent.child_by_field_name("value") == Some(value) {
            let key = parent.child_by_field_name("key")?;
            let (key, _) = static_property_name(key, source)?;
            literal_members.push(key);
            value = parent.parent().filter(|node| node.kind() == "object")?;
        } else {
            break parent;
        }
    };
    // The literal is the whole value of a binding, so its keys are properties of
    // whatever that binding names: `const x = { key: ... }` mints `x.key`, and
    // `x.y = { key: ... }` mints `x.y.key`. A chained receiver is kept whole --
    // the read side compares receiver member chains element-wise.
    let receiver = match bound.kind() {
        "variable_declarator" => bound
            .child_by_field_name("value")
            .filter(|bound_value| bound_value.id() == value.id())
            .and_then(|_| bound.child_by_field_name("name")),
        "assignment_expression" => bound
            .child_by_field_name("right")
            .filter(|right| right.id() == value.id())
            .and_then(|_| bound.child_by_field_name("left")),
        _ => None,
    }?;
    static_member_receiver(receiver, source).map(|mut receiver| {
        receiver.members.extend(literal_members.into_iter().rev());
        (receiver, property)
    })
}

pub fn static_member_receiver<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<JsTsStaticMemberReceiver<'tree>> {
    let mut current = node;
    let mut members = Vec::new();
    while matches!(current.kind(), "member_expression" | "subscript_expression") {
        let (property, _) = static_member_property(current, source)?;
        // A private name is a static *member* name but not a receiver-chain
        // segment: `other.#inner.value` names a field of whatever `other` is,
        // and nothing in the chain text says which class that is. The chain
        // walk therefore stops here, as it did before the shared property
        // helper existed.
        if property.kind() == "private_property_identifier" {
            return None;
        }
        members.push(property);
        current = current.child_by_field_name("object")?;
    }
    if current.kind() != "identifier" || slice(current, source).is_empty() {
        return None;
    }
    members.reverse();
    Some(JsTsStaticMemberReceiver {
        root: current,
        members,
    })
}

/// The name-bearing node and decoded name of a statically nameable member.
///
/// Dot properties use their identifier node. A computed string property uses
/// its sole `string_fragment`, which both rejects escapes/dynamic expressions
/// and retains the editor-visible range inside the quotes.
///
/// A private name (`#field`) is a dot property like any other: the grammar
/// gives it its own node kind, the `#` is part of the name, and the field it
/// names is indexed under its exact class owner (#1926). Callers that need a
/// receiver *chain* rather than a member name reject it themselves; see
/// [`static_member_receiver`].
pub fn static_member_property<'tree>(
    member_expression: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, String)> {
    let (property, computed) = match member_expression.kind() {
        "member_expression" => (member_expression.child_by_field_name("property")?, false),
        "subscript_expression" => (member_expression.child_by_field_name("index")?, true),
        _ => return None,
    };
    if computed
        && matches!(
            property.kind(),
            "property_identifier" | "identifier" | "private_property_identifier"
        )
    {
        return None;
    }
    static_property_name(property, source)
}

/// The AST node whose structural fact represents a two-segment runtime keyed
/// access.
///
/// A dot-member read is its own field access. The JS/TS structural kind table
/// has no subscript fact, so a subscript read is represented by the base of
/// its subscript chain: a dot-member container names its own field-access
/// fact, while a computed container resolves to the binding the chain starts
/// from (`process['env']['KEY']` is represented by `process`). Callers use
/// this node's structural identity instead of re-deriving it from the
/// container occurrence or from source text.
///
/// Returns `None` when `node` is not a member or subscript expression with
/// exactly one container and one key segment; the same normalized shape
/// [`static_runtime_keyed_access`] accepts.
pub fn runtime_keyed_access_seed<'tree>(
    node: Node<'tree>,
    bindings: &JsTsLexicalBindingIndex,
    source: &str,
) -> Option<Node<'tree>> {
    if !matches!(node.kind(), "member_expression" | "subscript_expression") {
        return None;
    }
    let (root, segments) = runtime_path(node, source)?;
    let (_, _, segments) = normalized_runtime_path(bindings, root, segments, source)?;
    if segments.len() != 2 {
        return None;
    }
    if node.kind() == "member_expression" {
        return Some(node);
    }
    // `runtime_path` already returns transparent nodes, so the container
    // segment is unwrapped; an inner object still needs the same unwrap.
    let mut seed = segments[0].node;
    while seed.kind() == "subscript_expression" {
        seed = transparent_runtime_node(seed.child_by_field_name("object")?);
    }
    Some(seed)
}

/// Resolve a syntactically static keyed access on the Node runtime globals.
///
/// This is deliberately narrower than [`static_member_property`]. Ordinary
/// member and subscript expressions retain declaration-backed field and value
/// identity in the semantic IR; only the two-segment `process.env[key]` and
/// `process.argv[index]` shapes are runtime keyed observations. The lexical
/// binding index is part of the proof so a shadowed `process` cannot be
/// mistaken for the host runtime.
pub fn static_runtime_keyed_access(
    node: Node<'_>,
    bindings: &JsTsLexicalBindingIndex,
    source: &str,
) -> Option<JsTsRuntimeAccessKey> {
    if !matches!(node.kind(), "member_expression" | "subscript_expression") {
        return None;
    }
    let (root, segments) = runtime_path(node, source)?;
    let (root_name, resolution, segments) =
        normalized_runtime_path(bindings, root, segments, source)?;
    if root_name != "process"
        || !matches!(
            resolution,
            JsTsRuntimeRootResolution::UnboundGlobal | JsTsRuntimeRootResolution::ProvenGlobalAlias
        )
        || segments.len() != 2
    {
        return None;
    }
    let [container, key] = segments.as_slice() else {
        return None;
    };
    if !matches!(
        &container.access,
        JsTsRuntimeAccessKey::Property(name) if matches!(name.as_str(), "env" | "argv")
    ) {
        return None;
    }
    match &key.access {
        JsTsRuntimeAccessKey::Property(name) => Some(JsTsRuntimeAccessKey::Property(name.clone())),
        JsTsRuntimeAccessKey::Index(index) => Some(JsTsRuntimeAccessKey::Index(*index)),
        JsTsRuntimeAccessKey::Dynamic | JsTsRuntimeAccessKey::Unsupported => None,
    }
}

#[derive(Clone, Debug)]
struct JsTsRuntimePathSegment<'tree> {
    node: Node<'tree>,
    key_range: Range,
    access: JsTsRuntimeAccessKey,
    optional: bool,
}

fn transparent_runtime_node(node: Node<'_>) -> Node<'_> {
    brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(node)
}

fn runtime_path<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Vec<JsTsRuntimePathSegment<'tree>>)> {
    runtime_path_bounded(node, source, &mut 0, usize::MAX)
}

fn runtime_path_bounded<'tree>(
    node: Node<'tree>,
    source: &str,
    visited: &mut usize,
    limit: usize,
) -> Option<(Node<'tree>, Vec<JsTsRuntimePathSegment<'tree>>)> {
    let mut current = transparent_runtime_node(node);
    let mut reverse = Vec::new();
    loop {
        if *visited >= limit {
            return None;
        }
        *visited += 1;
        current = transparent_runtime_node(current);
        if matches!(
            current.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        ) || require_call_module_specifier(current, source).is_some()
        {
            reverse.reverse();
            return Some((current, reverse));
        }
        let (object, access, key_node, optional) = match current.kind() {
            "member_expression" => {
                let mut cursor = current.walk();
                let optional = current
                    .children(&mut cursor)
                    .any(|child| child.kind() == "optional_chain");
                let property = current.child_by_field_name("property")?;
                let (key_node, name) = static_member_property(current, source)
                    .map(|(node, name)| (node, JsTsRuntimeAccessKey::Property(name)))
                    .unwrap_or_else(|| {
                        (
                            property,
                            if current.child_by_field_name("object").is_some() {
                                JsTsRuntimeAccessKey::Dynamic
                            } else {
                                JsTsRuntimeAccessKey::Unsupported
                            },
                        )
                    });
                (
                    current.child_by_field_name("object")?,
                    name,
                    key_node,
                    optional,
                )
            }
            "subscript_expression" => {
                let mut cursor = current.walk();
                let optional = current
                    .children(&mut cursor)
                    .any(|child| child.kind() == "optional_chain");
                let index = current.child_by_field_name("index")?;
                let (key_node, access) = runtime_subscript_access(index, source);
                (
                    current.child_by_field_name("object")?,
                    access,
                    key_node,
                    optional,
                )
            }
            // Optional chains and TS assertion wrappers do not establish the
            // same non-throwing/static path proof as ordinary member access.
            _ => return None,
        };
        reverse.push(JsTsRuntimePathSegment {
            node: current,
            key_range: node_source_range(key_node),
            access,
            optional,
        });
        current = object;
    }
}

fn runtime_subscript_access<'tree>(
    index: Node<'tree>,
    source: &str,
) -> (Node<'tree>, JsTsRuntimeAccessKey) {
    if index.kind() == "string"
        && let Some((key_node, name)) = static_property_name(index, source)
    {
        return (key_node, JsTsRuntimeAccessKey::Property(name));
    }
    if index.kind() == "number" && index.named_child_count() == 0 {
        return static_runtime_index(index, source)
            .map_or((index, JsTsRuntimeAccessKey::Unsupported), |value| {
                (index, JsTsRuntimeAccessKey::Index(value))
            });
    }
    let access = match index.kind() {
        "string"
        | "template_string"
        | "template_substitution"
        | "unary_expression"
        | "binary_expression"
        | "ternary_expression"
        | "object"
        | "array"
        | "parenthesized_expression" => JsTsRuntimeAccessKey::Unsupported,
        "identifier" | "member_expression" | "subscript_expression" | "call_expression" => {
            JsTsRuntimeAccessKey::Dynamic
        }
        _ => JsTsRuntimeAccessKey::Unsupported,
    };
    (index, access)
}

/// Decode a leaf JavaScript integer literal into the bounded index vocabulary.
///
/// The AST node proves that this is one numeric token; the token spelling is
/// used only to apply ECMAScript's integer-literal radix rules. Legacy octal
/// spellings with a nonzero leading digit are rejected until all consumers can
/// share their exact strict/sloppy-mode semantics. The supported range stops
/// at 2^32 - 2, the largest valid ECMAScript array index.
pub fn static_runtime_index(node: Node<'_>, source: &str) -> Option<u32> {
    if node.kind() != "number" || node.named_child_count() != 0 {
        return None;
    }
    let text = slice(node, source);
    if text.is_empty() || text.ends_with('n') || text.contains('.') {
        return None;
    }
    let compact: String = text.chars().filter(|character| *character != '_').collect();
    if compact.is_empty() {
        return None;
    }
    let (radix, digits) = if let Some(digits) = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
    {
        (16, digits)
    } else if let Some(digits) = compact
        .strip_prefix("0b")
        .or_else(|| compact.strip_prefix("0B"))
    {
        (2, digits)
    } else if let Some(digits) = compact
        .strip_prefix("0o")
        .or_else(|| compact.strip_prefix("0O"))
    {
        (8, digits)
    } else {
        if compact.len() > 1
            && compact.starts_with('0')
            && compact.as_bytes().iter().skip(1).any(|byte| *byte != b'0')
        {
            return None;
        }
        (10, compact.as_str())
    };
    if digits.is_empty() {
        return None;
    }
    let value = u64::from_str_radix(digits, radix).ok()?;
    (value < u64::from(u32::MAX)).then_some(value as u32)
}

fn direct_runtime_global_alias(node: Node<'_>, source: &str) -> Option<&'static str> {
    let node = transparent_runtime_node(node);
    if node.kind() == "identifier" {
        return match slice(node, source) {
            "process" => Some("process"),
            "globalThis" => Some("globalThis"),
            "global" => Some("global"),
            _ => None,
        };
    }
    let (root, segments) = runtime_path(node, source)?;
    if segments.len() == 1
        && matches!(segments[0].access, JsTsRuntimeAccessKey::Property(ref name) if name == "process")
        && matches!(slice(root, source), "globalThis" | "global")
    {
        Some("process")
    } else {
        None
    }
}

fn runtime_root_resolution_at(
    bindings: &JsTsLexicalBindingIndex,
    root: Node<'_>,
    source: &str,
) -> JsTsRuntimeRootResolution {
    let name = slice(root, source);
    if bindings
        .runtime_global_alias_at(name, root.start_byte())
        .is_some()
    {
        JsTsRuntimeRootResolution::ProvenGlobalAlias
    } else if bindings.binding_scope_at(name, root.start_byte()).is_some() {
        JsTsRuntimeRootResolution::LexicallyBound
    } else if bindings.may_have_undecodable_binding_at(name, root.start_byte()) {
        JsTsRuntimeRootResolution::Unknown
    } else {
        JsTsRuntimeRootResolution::UnboundGlobal
    }
}

fn normalized_runtime_path<'tree>(
    bindings: &JsTsLexicalBindingIndex,
    root: Node<'tree>,
    mut segments: Vec<JsTsRuntimePathSegment<'tree>>,
    source: &str,
) -> Option<(
    String,
    JsTsRuntimeRootResolution,
    Vec<JsTsRuntimePathSegment<'tree>>,
)> {
    if root.kind() != "identifier" && root.kind() != "shorthand_property_identifier_pattern" {
        return None;
    }
    let binding_name = slice(root, source).to_string();
    let resolution = runtime_root_resolution_at(bindings, root, source);
    let target = if resolution == JsTsRuntimeRootResolution::ProvenGlobalAlias {
        bindings.runtime_global_alias_at(&binding_name, root.start_byte())?
    } else {
        &binding_name
    };
    // An optional chain has a different evaluation boundary: it can short
    // circuit before a later segment and may carry user supplied objects at
    // the boundary. Preserve the candidate row, but make every segment
    // explicitly unsupported so it cannot be used as an exact path proof.
    let optional_path = segments.iter().any(|segment| segment.optional);
    let mut root_name = target.to_string();
    if matches!(target, "globalThis" | "global")
        && segments.first().is_some_and(|segment| {
            matches!(&segment.access, JsTsRuntimeAccessKey::Property(name) if name == "process")
        })
    {
        root_name = "process".to_string();
        segments.remove(0);
    }
    if optional_path {
        for segment in &mut segments {
            segment.access = JsTsRuntimeAccessKey::Unsupported;
        }
    }
    // The initial contract does not apply ECMAScript string-to-array-index
    // conversion. Preserve the access as explicitly unsupported for argv["2"]
    // while retaining literal-string env keys as static properties.
    if let [container, key, ..] = segments.as_mut_slice()
        && matches!(&container.access, JsTsRuntimeAccessKey::Property(name) if name == "argv")
        && matches!(&key.access, JsTsRuntimeAccessKey::Property(name) if name.parse::<u64>().is_ok())
    {
        key.access = JsTsRuntimeAccessKey::Unsupported;
    }
    Some((root_name, resolution, segments))
}

fn collect_runtime_global_writes_with_budget(
    bindings: &JsTsLexicalBindingIndex,
    root: Node<'_>,
    source: &str,
    max_facts: usize,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> (Vec<JsTsRuntimeWrite>, bool) {
    let mut writes = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        let target = match node.kind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                node.child_by_field_name("left")
            }
            "update_expression" => node.child_by_field_name("argument"),
            "for_in_statement" | "for_of_statement" => node.child_by_field_name("left"),
            "unary_expression" => node
                .child(0)
                .filter(|operator| slice(*operator, source) == "delete")
                .and_then(|_| node.child_by_field_name("argument")),
            _ => None,
        };
        if let Some(target) = target {
            append_runtime_write_facts(
                bindings,
                node,
                target,
                source,
                max_facts,
                budget,
                &mut writes,
            );
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    (writes, !budget.nodes.exhausted())
}

fn append_runtime_write_facts(
    bindings: &JsTsLexicalBindingIndex,
    expression: Node<'_>,
    target: Node<'_>,
    source: &str,
    max_facts: usize,
    budget: &mut JsTsRuntimeTraversalBudget,
    writes: &mut Vec<JsTsRuntimeWrite>,
) {
    let destructuring_target = matches!(target.kind(), "object_pattern" | "array_pattern");
    let targets = runtime_write_targets(target, budget);
    for target in targets {
        let Some((root, segments)) = runtime_path(target, source) else {
            continue;
        };
        let Some((root_name, lexical_resolution, segments)) =
            normalized_runtime_path(bindings, root, segments, source)
        else {
            continue;
        };
        if lexical_resolution == JsTsRuntimeRootResolution::LexicallyBound {
            continue;
        }
        if !matches!(root_name.as_str(), "process" | "globalThis" | "global") {
            continue;
        }
        let (container, access, write_target) = match segments.as_slice() {
            [] => (
                None,
                None,
                if expression.kind() == "update_expression" {
                    JsTsRuntimeWriteTarget::Update
                } else if expression.kind() == "for_in_statement" {
                    JsTsRuntimeWriteTarget::ForInOf
                } else if expression.kind() == "unary_expression" {
                    JsTsRuntimeWriteTarget::Delete
                } else if destructuring_target {
                    JsTsRuntimeWriteTarget::Destructuring
                } else {
                    JsTsRuntimeWriteTarget::Root
                },
            ),
            [container] => (
                Some(runtime_container_name(container, source)),
                None,
                if expression.kind() == "update_expression" {
                    JsTsRuntimeWriteTarget::Update
                } else if expression.kind() == "for_in_statement" {
                    JsTsRuntimeWriteTarget::ForInOf
                } else if expression.kind() == "unary_expression" {
                    JsTsRuntimeWriteTarget::Delete
                } else if destructuring_target {
                    JsTsRuntimeWriteTarget::Destructuring
                } else {
                    JsTsRuntimeWriteTarget::Container
                },
            ),
            [container, key] => (
                Some(runtime_container_name(container, source)),
                Some(key.access.clone()),
                if expression.kind() == "update_expression" {
                    JsTsRuntimeWriteTarget::Update
                } else if expression.kind() == "for_in_statement" {
                    JsTsRuntimeWriteTarget::ForInOf
                } else if expression.kind() == "unary_expression" {
                    JsTsRuntimeWriteTarget::Delete
                } else if destructuring_target {
                    JsTsRuntimeWriteTarget::Destructuring
                } else {
                    JsTsRuntimeWriteTarget::Key
                },
            ),
            _ => (
                segments
                    .first()
                    .map(|segment| runtime_container_name(segment, source)),
                Some(JsTsRuntimeAccessKey::Unsupported),
                JsTsRuntimeWriteTarget::Unknown,
            ),
        };
        if writes.len() >= max_facts {
            budget.facts_truncated = true;
            continue;
        }
        writes.push(JsTsRuntimeWrite {
            binding_name: slice(root, source).to_string(),
            root_name,
            container,
            access,
            range: node_source_range(expression),
            target_range: node_source_range(target),
            lexical_resolution,
            target: write_target,
        });
    }
}

/// Return the actual assignment targets in a destructuring pattern. Binder
/// collection is intentionally different: the key of `{ env: process.env }`
/// is a property name, while the value is the runtime target. Descending only
/// through pattern value fields keeps computed keys and object labels from
/// becoming false global writes.
fn runtime_write_targets<'tree>(
    target: Node<'tree>,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> Vec<Node<'tree>> {
    if !matches!(target.kind(), "object_pattern" | "array_pattern") {
        return vec![target];
    }
    let mut targets = Vec::new();
    let mut stack = vec![target];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        match node.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => targets.push(node),
            "member_expression" | "subscript_expression" => targets.push(node),
            "pair_pattern" => {
                if let Some(value) = node.child_by_field_name("value") {
                    stack.push(value);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = node.child_by_field_name("left") {
                    stack.push(left);
                }
            }
            "rest_pattern" => {
                if let Some(argument) = node
                    .child_by_field_name("argument")
                    .or_else(|| node.child_by_field_name("pattern"))
                {
                    stack.push(argument);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }
    targets
}

/// The source evidence that refuses the mutation-free proof for one module
/// member (#3406, #3427).
///
/// Each variant that can point at source carries the exact range that refused
/// the proof, so a caller can name the write site rather than report an
/// unattributed refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsTsModuleMemberMutation {
    /// A write-shaped target names the member, or names a dynamic key that
    /// can be the member.
    Write(Range),
    /// The module object escapes to a writer this file-local walk cannot see.
    Escape(Range),
    /// The bounded walk did not finish, so this file proves nothing.
    Budget,
}

/// Every write this file makes to the members a namespace, default, or
/// `require` binding reads from `module`, and every escape that could let a
/// writer this walk cannot see make one (#3406, #3427).
///
/// Minting an exact external member identity for a `require("M").member(...)` /
/// `import * as ns from "M"; ns.member(...)` reference, and closing that call's
/// dispatch to the reviewed external member, are honest only while the member
/// value read at the reference can still be the module's own. Two
/// source-visible evidence families poison that proof, and both fail closed:
///
///  1. A write-shaped target (assignment, augmented assignment, update, the
///     left side of a for-in/of, or `delete`) whose member-access receiver
///     resolves to `module`. A statically named key refuses that member; a
///     computed key refuses every member, because it can name any of them.
///  2. Any use of an object-capable module binding outside its own declarator
///     name and member-access object position. An alias, a call argument, an
///     export, or a computed escape can carry the shared module object to a
///     writer this file-local walk cannot see, so the proof refuses every
///     member instead of tracking the value further.
///
/// Named (destructured) bindings import only the member value, never the
/// object, so they cannot patch the module and are not tracked. A relative or
/// absolute specifier has no module identity at all, so it matches no binding
/// and the proof holds vacuously. Both walks are iterative and capped;
/// exhausting the cap refuses every member.
///
/// The walks are file-wide, so a caller that asks about several members of one
/// module -- a scan classifying every external callee in a file -- collects this
/// once instead of rewalking the file per member.
#[derive(Clone, Debug, Default)]
pub struct JsTsModuleMemberWrites {
    /// The first refusal that covers every member of the module.
    every_member: Option<JsTsModuleMemberMutation>,
    /// The first write to each member this file names statically.
    named: HashMap<String, Range>,
    every_order: Option<ModuleRefusalOrder>,
    named_order: HashMap<String, ModuleRefusalOrder>,
}

#[derive(Clone, Copy, Debug)]
enum ModuleRefusalOrder {
    Always(JsTsModuleMemberMutation),
    Statement(usize, JsTsModuleMemberMutation),
}

fn module_order_boundary(kind: &str) -> bool {
    is_function_like(kind)
        || matches!(
            kind,
            "class"
                | "class_declaration"
                | "class_body"
                | "internal_module"
                | "module"
                | "namespace_declaration"
        )
}

// A site in a deferred scope or loop has no safe program-statement order.
fn module_statement_start(root: Node<'_>, byte: usize) -> Option<usize> {
    let mut node = root.named_descendant_for_byte_range(byte, byte.saturating_add(1))?;
    loop {
        let kind = node.kind();
        if module_order_boundary(kind)
            || matches!(
                kind,
                "for_statement"
                    | "for_in_statement"
                    | "for_of_statement"
                    | "while_statement"
                    | "do_statement"
            )
        {
            return None;
        }
        let parent = node.parent()?;
        if parent.id() == root.id() {
            return Some(node.start_byte());
        }
        node = parent;
    }
}

fn join_module_refusal(slot: &mut Option<ModuleRefusalOrder>, next: ModuleRefusalOrder) {
    match (*slot, next) {
        (Some(ModuleRefusalOrder::Always(_)), _) => {}
        (_, ModuleRefusalOrder::Always(_)) | (None, _) => *slot = Some(next),
        (Some(ModuleRefusalOrder::Statement(old, _)), ModuleRefusalOrder::Statement(new, _))
            if new < old =>
        {
            *slot = Some(next)
        }
        _ => {}
    }
}

impl JsTsModuleMemberWrites {
    /// Collect from a caller that already built this file's lexical binding
    /// index and import binder. Both are inputs to the proof, and rebuilding
    /// them here would walk the file twice more than the proof itself needs.
    pub fn collect_with(
        root: Node<'_>,
        source: &str,
        module: &str,
        lexical: &JsTsLexicalBindingIndex,
        imports: &JsTsImportBinder,
    ) -> Self {
        let document = module_mutation_facts::extract(root, source, lexical, imports);
        module_mutation_facts::fold_base(&document, module).writes
    }

    /// Collect the stronger namespace-value escape census for nested calls.
    pub fn collect_nested_with(
        root: Node<'_>,
        source: &str,
        module: &str,
        lexical: &JsTsLexicalBindingIndex,
        imports: &JsTsImportBinder,
    ) -> Self {
        let document = module_mutation_facts::extract(root, source, lexical, imports);
        module_mutation_facts::fold_nested(&document, module).writes
    }

    /// Collect nested-call evidence without prebuilt syntax indexes.
    pub fn collect_nested(root: Node<'_>, source: &str, module: &str) -> Self {
        Self::collect_nested_with(
            root,
            source,
            module,
            &JsTsLexicalBindingIndex::build(root, source),
            &compute_import_binder_for_root(source, root),
        )
    }

    /// Collect for a caller that holds neither.
    pub fn collect(root: Node<'_>, source: &str, module: &str) -> Self {
        Self::collect_with(
            root,
            source,
            module,
            &JsTsLexicalBindingIndex::build(root, source),
            &compute_import_binder_for_root(source, root),
        )
    }

    /// Whether the collector exceeded its fixed per-file traversal cap.
    pub fn exceeded_fixed_walk_limit(&self) -> bool {
        matches!(self.every_member, Some(JsTsModuleMemberMutation::Budget))
    }

    /// Heap retained by this file's member census.
    pub fn retained_heap_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::domain_memo::hash_table_allocation_bytes;
        hash_table_allocation_bytes(
            self.named.capacity(),
            std::mem::size_of::<(String, Range)>(),
        ) + self
            .named
            .keys()
            .map(|key| allocation_size(key.capacity()))
            .sum::<usize>()
            + hash_table_allocation_bytes(
                self.named_order.capacity(),
                std::mem::size_of::<(String, ModuleRefusalOrder)>(),
            )
            + self
                .named_order
                .keys()
                .map(|key| allocation_size(key.capacity()))
                .sum::<usize>()
    }

    /// Refusal at a top-level site, preserving the file-wide proof for deferred execution.
    pub fn mutation_at(
        &self,
        member: &str,
        root: Node<'_>,
        site_byte: usize,
    ) -> Option<JsTsModuleMemberMutation> {
        let Some(site) = module_statement_start(root, site_byte) else {
            return self.mutation(member);
        };
        let applies = |order: ModuleRefusalOrder| match order {
            ModuleRefusalOrder::Always(mutation) => Some(mutation),
            ModuleRefusalOrder::Statement(index, mutation) if index <= site => Some(mutation),
            ModuleRefusalOrder::Statement(_, _) => None,
        };
        self.named_order
            .get(member)
            .copied()
            .and_then(applies)
            .or_else(|| self.every_order.and_then(applies))
    }

    /// What in this file can replace `member`, or `None` when nothing can.
    ///
    /// A write this file makes to `member` itself is the most specific refusal,
    /// so it is reported ahead of one that merely covers every member.
    pub fn mutation(&self, member: &str) -> Option<JsTsModuleMemberMutation> {
        self.named
            .get(member)
            .copied()
            .map(JsTsModuleMemberMutation::Write)
            .or(self.every_member)
    }
}

/// Whether no write in this file can replace the member a namespace, default,
/// or `require` binding reads from `module` (#3406).
///
/// The one-member shorthand for [`JsTsModuleMemberWrites`], for a caller that
/// asks about a single member once and has no refusal to report.
pub fn module_member_is_mutation_free(
    root: Node<'_>,
    source: &str,
    module: &str,
    member: &str,
) -> bool {
    JsTsModuleMemberWrites::collect(root, source, module)
        .mutation(member)
        .is_none()
}

/// Whether `call` produces `module`'s object and hands it to code this
/// file-local census cannot follow (#18428).
///
/// A `require("M")` result is followed only where the census tracks it: the
/// object of a member access, any other position the caller's walk accepts
/// (`followed`), the value of an unexported declarator that binds a tracked
/// identifier, or a discarded expression statement. Every other position -- a
/// call argument, return value, container element, operand, or
/// export -- escapes. A dynamic `import("M")` result is never followed, since
/// its promise and namespace reach callbacks and bindings the census does not
/// track. Static require forms the census cannot track also escape every member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModuleLoadKind {
    RequireTracked,
    RequireUntracked,
    DynamicImport,
}

/// The owner-independent part of a module-value call. The caller supplies the
/// owner and, for tracked requires, the graph-dependent follow decision.
struct ModuleValueLoad {
    specifier: String,
    kind: ModuleLoadKind,
    commonly_followed: bool,
}

fn module_value_load_with_shadow(
    call: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
    require_shadowed: bool,
) -> Option<ModuleValueLoad> {
    let Some(specifier) = require_call_static_specifier(call, source) else {
        return dynamic_import_module_specifier(call, source).map(|specifier| ModuleValueLoad {
            specifier,
            kind: ModuleLoadKind::DynamicImport,
            commonly_followed: false,
        });
    };
    if require_shadowed {
        return None;
    }
    if require_call_module_specifier(call, source).is_none() {
        return Some(ModuleValueLoad {
            specifier,
            kind: ModuleLoadKind::RequireUntracked,
            commonly_followed: false,
        });
    }
    let Some(parent) = call.parent() else {
        return Some(ModuleValueLoad {
            specifier,
            kind: ModuleLoadKind::RequireTracked,
            commonly_followed: false,
        });
    };
    let bound = parent.kind() == "variable_declarator"
        && parent.child_by_field_name("value") == Some(call)
        && !exported_declarator(parent)
        && parent.child_by_field_name("name").is_some_and(|name| {
            name.kind() == "identifier" && lexical.binding_scope_for_binder(name).is_some()
        });
    let mut discard_parent = Some(parent);
    while discard_parent.is_some_and(|node| node.kind() == "parenthesized_expression") {
        discard_parent = discard_parent.and_then(|node| node.parent());
    }
    let discarded = discard_parent.is_some_and(|node| node.kind() == "expression_statement");
    let member_object = matches!(parent.kind(), "member_expression" | "subscript_expression")
        && parent.child_by_field_name("object") == Some(call);
    Some(ModuleValueLoad {
        specifier,
        kind: ModuleLoadKind::RequireTracked,
        commonly_followed: bound || discarded || member_object,
    })
}

fn exported_declarator(declarator: Node<'_>) -> bool {
    declarator
        .parent()
        .and_then(|declaration| declaration.parent())
        .is_some_and(|parent| parent.kind() == "export_statement")
}

/// A source-local require binding before the requested owner is known.
fn module_require_binding(
    node: Node<'_>,
    root: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
) -> Option<(String, JsTsLexicalBindingScope, bool, String)> {
    if node.kind() == "variable_declarator"
        && let Some(name) = node.child_by_field_name("name")
        && name.kind() == "identifier"
        && let Some(value) = node.child_by_field_name("value")
        && let Some(specifier) = require_call_module_specifier(value, source)
        && let Some(scope) = lexical.binding_scope_for_binder(name)
    {
        return Some((slice(name, source).to_owned(), scope, false, specifier));
    }
    if node.kind() == "import_require_clause" {
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        if let [name, specifier] = children.as_slice()
            && name.kind() == "identifier"
            && specifier.kind() == "string"
            && let Some(specifier) = js_ts_string_literal_value(*specifier, source)
        {
            return Some((
                slice(*name, source).to_owned(),
                node_scope(root),
                true,
                specifier,
            ));
        }
    }
    None
}

/// Whether an exact namespace binding is supplied by a runtime import or a
/// direct CommonJS initializer, rather than merely by a type annotation.
pub fn is_runtime_namespace_import(
    root: Node<'_>,
    source: &str,
    event: &JsTsImportBinding,
    lexical: &JsTsLexicalBindingIndex,
) -> bool {
    if !matches!(
        event.binding.kind,
        ImportKind::Namespace | ImportKind::Default | ImportKind::CommonJsRequire
    ) {
        return false;
    }
    let range = event.provenance.declaration_range;
    let Some(binder) = root
        .descendant_for_byte_range(range.start_byte, range.end_byte)
        .filter(|node| node.start_byte() == range.start_byte && node.end_byte() == range.end_byte)
    else {
        return false;
    };
    let module_matches = |specifier: &str| {
        js_ts_module_identity(specifier)
            .zip(js_ts_module_identity(&event.binding.module_specifier))
            .is_some_and(|(a, b)| a.specifier == b.specifier)
    };
    if let Some(declarator) = binder
        .parent()
        .filter(|node| node.kind() == "variable_declarator")
    {
        return !lexical.implicit_require_may_rebind()
            && declarator.child_by_field_name("name") == Some(binder)
            && slice(binder, source) == event.local_name
            && declarator
                .child_by_field_name("value")
                .is_some_and(|value| {
                    require_call_module_specifier(value, source)
                        .is_some_and(|specifier| module_matches(&specifier))
                        && value.child_by_field_name("function").is_some_and(|callee| {
                            lexical
                                .binding_identifier_ranges_at("require", callee.start_byte())
                                .is_empty()
                        })
                });
    }
    let Some(parent) = binder.parent() else {
        return false;
    };
    let import_part = if binder.kind() == "namespace_import" {
        binder
    } else if binder.kind() == "identifier"
        && matches!(
            parent.kind(),
            "namespace_import" | "import_clause" | "import_require_clause"
        )
    {
        parent
    } else {
        return false;
    };
    let Some(statement) = (if import_part.kind() == "namespace_import" {
        import_part.parent().and_then(|clause| clause.parent())
    } else {
        import_part.parent()
    }) else {
        return false;
    };
    if statement.kind() != "import_statement" {
        return false;
    }
    let mut cursor = statement.walk();
    if statement
        .children(&mut cursor)
        .any(|child| child.kind() == "type")
    {
        return false;
    }
    if import_part.kind() == "import_require_clause" {
        if lexical.implicit_require_may_rebind() {
            return false;
        }
        let mut cursor = import_part.walk();
        let children: Vec<_> = import_part.named_children(&mut cursor).collect();
        return matches!(children.as_slice(), [name, specifier]
            if name.kind() == "identifier" && slice(*name, source) == event.local_name
                && specifier.kind() == "string"
                && js_ts_string_literal_value(*specifier, source).is_some_and(|value| module_matches(&value)));
    }
    js_ts_statement_module_specifier(statement, source)
        .is_some_and(|specifier| module_matches(&specifier))
}

/// Whether a static import event is TypeScript's runtime import-equals form.
pub fn is_import_require_event(root: Node<'_>, event: &JsTsImportBinding) -> bool {
    let range = event.provenance.declaration_range;
    root.descendant_for_byte_range(range.start_byte, range.end_byte)
        .filter(|node| node.start_byte() == range.start_byte && node.end_byte() == range.end_byte)
        .and_then(|node| node.parent())
        .is_some_and(|parent| parent.kind() == "import_require_clause")
}

/// Apply the CommonJS binding certificate to an import event at a use site.
pub fn exact_commonjs_import_event(
    root: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
    event: &JsTsImportBinding,
    use_site: Node<'_>,
) -> bool {
    let range = event.provenance.declaration_range;
    let Some(binder) = root
        .descendant_for_byte_range(range.start_byte, range.end_byte)
        .filter(|n| n.start_byte() == range.start_byte && n.end_byte() == range.end_byte)
    else {
        return false;
    };
    exact_commonjs_binding(root, source, lexical, binder, use_site)
}

/// Resolve an event for exact call evidence, allowing a textually earlier use
/// inside a deferred body only when the CommonJS binding certificate proves it.
pub fn exact_import_event_at<'a>(
    root: Node<'_>,
    source: &str,
    binder: &'a JsTsImportBinder,
    use_site: Node<'_>,
) -> Option<&'a JsTsImportBinding> {
    let name = slice(use_site, source);
    match binder.binding_at(name, use_site.start_byte()) {
        JsTsImportBindingResolution::Exact(event) => Some(event),
        JsTsImportBindingResolution::Inactive => {
            let mut events = binder.binding_records_for(name);
            let event = events.next()?;
            if events.next().is_some() || event.is_static || binder.was_truncated(name) {
                return None;
            }
            let lexical = binder.lexical_bindings()?;
            (lexical.is_program_binding_at(name, use_site.start_byte(), root)
                && !lexical.is_program_binding_reassigned(name, root)
                && exact_commonjs_import_event(root, source, lexical, event, use_site))
            .then_some(event)
        }
        _ => None,
    }
}

/// Recover the module and first property of a nested imported call from its
/// structured callee. A missing proof leaves closure to the ordinary route.
pub fn nested_module_call_root(
    root: Node<'_>,
    source: &str,
    start: usize,
    end: usize,
    binder: &JsTsImportBinder,
) -> Option<Option<(String, String)>> {
    let mut node = root.descendant_for_byte_range(start, end)?;
    while node.kind() != "call_expression" {
        node = node.parent()?;
    }
    let mut function = node.child_by_field_name("function")?;
    let mut through_call = false;
    let mut path_visits = 0;
    let (receiver, segments) = loop {
        if let Some(path) = runtime_path_bounded(function, source, &mut path_visits, 200_000) {
            break path;
        }
        if path_visits >= 200_000 {
            return None;
        }
        let Some(object) = function.child_by_field_name("object") else {
            return Some(None);
        };
        if object.kind() != "call_expression" {
            return Some(None);
        }
        through_call = true;
        function = object.child_by_field_name("function")?;
    };
    if segments.len() < 2 || receiver.kind() != "identifier" {
        return Some(None);
    }
    let JsTsRuntimeAccessKey::Property(member) = &segments[0].access else {
        return None;
    };
    let event = exact_import_event_at(root, source, binder, receiver)?;
    if !matches!(
        event.binding.kind,
        ImportKind::Namespace | ImportKind::Default | ImportKind::CommonJsRequire
    ) {
        return None;
    }
    if !is_runtime_namespace_import(root, source, event, binder.lexical_bindings()?) {
        return None;
    }
    if !event.is_static
        && !exact_commonjs_import_event(root, source, binder.lexical_bindings()?, event, receiver)
    {
        return None;
    }
    let module = js_ts_module_identity(&event.binding.module_specifier)?;
    if through_call {
        return None;
    }
    Some(Some((module.specifier.to_owned(), member.clone())))
}

/// Where a refusal starts, so the earliest one in the file is the one reported.
/// An exhausted budget refuses the whole file and has no position of its own.
fn mutation_start_byte(mutation: JsTsModuleMemberMutation) -> usize {
    match mutation {
        JsTsModuleMemberMutation::Write(range) | JsTsModuleMemberMutation::Escape(range) => {
            range.start_byte
        }
        JsTsModuleMemberMutation::Budget => usize::MAX,
    }
}

/// Extract bounded AST-derived runtime-root keyed accesses and write facts.
/// This is deliberately syntax-only: `root_name` and `container` are
/// candidates for the semantic model to activate, never runtime identity by
/// themselves.
pub fn extract_js_ts_runtime_reads(
    root: Node<'_>,
    source: &str,
    max_facts: usize,
) -> JsTsRuntimeReadFacts {
    let mut budget = JsTsRuntimeTraversalBudget::for_facts(max_facts);
    let (bindings, bindings_complete) =
        JsTsLexicalBindingIndex::build_bounded(root, source, &mut budget);
    let (writes, writes_complete) =
        collect_runtime_global_writes_with_budget(&bindings, root, source, max_facts, &mut budget);
    let (effect_coverage, effects_complete) =
        runtime_effect_coverage_with_bindings_bounded(&bindings, root, source, &mut budget);
    let (accessor_coverage, accessors_complete) =
        runtime_accessor_coverage_bounded(&bindings, root, source, &mut budget);
    // Effect and accessor hazards are scoped to each read's own execution
    // context and ordered against it, so an external call in another function,
    // or one that runs after the read, cannot poison it. Direct writes stay
    // module-wide: any write to the root anywhere in the single-file module
    // still poisons every read. The file-wide coverages above remain the
    // reported module summary.
    let (local_functions, local_functions_complete) =
        local_function_bindings_bounded(root, source, &bindings, &mut budget);
    let mut scope_hazards: HashMap<Option<usize>, Vec<JsTsRuntimeScopeHazard>> = HashMap::default();
    let mut scopes_complete = local_functions_complete;
    let mut reads = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        if matches!(node.kind(), "member_expression" | "subscript_expression")
            && let Some((path_root, segments)) = runtime_path(node, source)
            && segments.len() >= 2
            && let Some((root_name, lexical_resolution, segments)) =
                normalized_runtime_path(&bindings, path_root, segments, source)
            && segments.len() == 2
        {
            if reads.len() + writes.len() >= max_facts {
                budget.facts_truncated = true;
            } else {
                let container = &segments[0];
                let key = &segments[1];
                let scope = enclosing_runtime_function(node);
                let scope_key = scope.map(|scope| scope.id());
                let hazards = scope_hazards.entry(scope_key).or_insert_with(|| {
                    let scope_root = scope.unwrap_or(root);
                    let (hazards, hazards_complete) = runtime_scope_hazards(
                        &bindings,
                        &local_functions,
                        scope_root,
                        source,
                        &mut budget,
                    );
                    scopes_complete &= hazards_complete;
                    hazards
                });
                let read_range = node_source_range(node);
                let has_unknown_effects = hazards.iter().any(|hazard| {
                    (hazard.effect || hazard.accessor) && hazard.can_precede(read_range)
                });
                let accessor = if hazards
                    .iter()
                    .any(|hazard| hazard.accessor && hazard.can_precede(read_range))
                {
                    JsTsRuntimeAccessorCoverage::UnknownAccessorEffects
                } else {
                    JsTsRuntimeAccessorCoverage::NoKnownAccessorEffects
                };
                let mutation = if has_unknown_effects {
                    if writes.iter().any(|write| {
                        write.root_name == root_name
                            && write.lexical_resolution != JsTsRuntimeRootResolution::LexicallyBound
                    }) {
                        JsTsRuntimeMutationEvidence::KnownWriteAndUnknownEffects
                    } else {
                        JsTsRuntimeMutationEvidence::UnknownEffects
                    }
                } else if writes.iter().any(|write| {
                    write.root_name == root_name
                        && write.lexical_resolution != JsTsRuntimeRootResolution::LexicallyBound
                }) {
                    JsTsRuntimeMutationEvidence::KnownWrite
                } else {
                    JsTsRuntimeMutationEvidence::NoKnownWrite
                };
                let execution = match scope {
                    Some(function) => {
                        JsTsRuntimeExecutionContext::DeferredFunction(node_source_range(function))
                    }
                    None => JsTsRuntimeExecutionContext::Program,
                };
                let candidate_anchor = runtime_keyed_access_seed(node, &bindings, source)
                    .expect("a normalized runtime read names its structural seed");
                reads.push(JsTsRuntimeRead {
                    binding_name: slice(path_root, source).to_string(),
                    root_name,
                    container: runtime_container_name(container, source),
                    access: key.access.clone(),
                    range: read_range,
                    root_range: node_source_range(path_root),
                    container_range: node_source_range(container.node),
                    candidate_anchor: node_source_range(candidate_anchor),
                    key_range: key.key_range,
                    lexical_resolution,
                    mutation,
                    execution,
                    accessor,
                });
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    JsTsRuntimeReadFacts {
        reads,
        writes,
        effect_coverage,
        accessor_coverage,
        visited_nodes: budget.nodes.visited(),
        traversal_complete: bindings_complete
            && writes_complete
            && effects_complete
            && accessors_complete
            && scopes_complete
            && !budget.nodes.exhausted(),
        complete: bindings_complete
            && writes_complete
            && effects_complete
            && accessors_complete
            && scopes_complete
            && !budget.nodes.exhausted()
            && !budget.facts_truncated,
    }
}

fn runtime_container_name(segment: &JsTsRuntimePathSegment<'_>, source: &str) -> String {
    match &segment.access {
        JsTsRuntimeAccessKey::Property(name) => name.clone(),
        _ => slice(segment.node, source).to_string(),
    }
}

/// Classify effect coverage using only structured direct-call resolution. This
/// does not prove that a local body is harmless; it tells the semantic layer
/// that all direct calls are available for its closed-footprint proof.
pub fn js_ts_runtime_effect_coverage(root: Node<'_>, source: &str) -> JsTsRuntimeEffectCoverage {
    let bindings = JsTsLexicalBindingIndex::build(root, source);
    runtime_effect_coverage_with_bindings(&bindings, root, source)
}

fn runtime_effect_coverage_with_bindings(
    bindings: &JsTsLexicalBindingIndex,
    root: Node<'_>,
    source: &str,
) -> JsTsRuntimeEffectCoverage {
    runtime_effect_coverage_with_bindings_bounded(
        bindings,
        root,
        source,
        &mut JsTsRuntimeTraversalBudget::unbounded(),
    )
    .0
}

/// Function shapes that own a runtime execution context. Both scope
/// assignment and scope walking share this predicate so they cannot drift.
fn is_runtime_function_boundary(kind: &str) -> bool {
    is_function_like(kind)
}

/// The innermost enclosing function of a syntax node, or `None` for a
/// program top-level node.
fn enclosing_runtime_function<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if is_runtime_function_boundary(parent.kind()) {
            return Some(parent);
        }
        current = parent.parent();
    }
    None
}

/// Push the children that execute in the walked scope. A nested function
/// body executes only when that function is called, so it belongs to the
/// nested scope; the nested header stays, conservatively, so computed
/// method names and decorators cannot hide a hazard.
fn push_scope_children<'tree>(
    stack: &mut Vec<Node<'tree>>,
    node: Node<'tree>,
    scope_root: Node<'tree>,
) {
    let nested = node.id() != scope_root.id() && is_runtime_function_boundary(node.kind());
    let body = nested.then(|| node.child_by_field_name("body")).flatten();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if body.is_some_and(|body| body.id() == child.id()) {
            continue;
        }
        stack.push(child);
    }
}

fn runtime_call_is_local(
    bindings: &JsTsLexicalBindingIndex,
    local_functions: &[JsTsLocalFunctionBinding],
    node: Node<'_>,
    source: &str,
) -> bool {
    node.child_by_field_name("function")
        .filter(|callee| callee.kind() == "identifier")
        .is_some_and(|callee| {
            let name = slice(callee, source);
            let Some(scope) = bindings.binding_scope_at(name, callee.start_byte()) else {
                return false;
            };
            let declaration_ranges =
                bindings.binding_identifier_ranges_at(name, callee.start_byte());
            !bindings.is_binding_reassigned_at(name, callee.start_byte())
                && local_functions.iter().any(|function| {
                    function.name == name
                        && function.scope == scope
                        && declaration_ranges.contains(&function.binder_range)
                })
        })
}

/// Whether an `export_statement` only declares a name in this module.
///
/// A declaration export introduces no evaluation of its own: `export function
/// f() {}`, `export class C {}`, and `export const x = ...` all stay in this
/// module, and any initializer is still visited as its own node. A re-export
/// names a `source` and `export default <expression>` names a `value`, so both
/// still run code this module does not contain.
fn export_declaration_only(node: Node<'_>) -> bool {
    node.child_by_field_name("declaration").is_some()
        && node.child_by_field_name("source").is_none()
        && node.child_by_field_name("value").is_none()
}

fn runtime_effect_coverage_with_bindings_bounded(
    bindings: &JsTsLexicalBindingIndex,
    root: Node<'_>,
    source: &str,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> (JsTsRuntimeEffectCoverage, bool) {
    let (local_functions, functions_complete) =
        local_function_bindings_bounded(root, source, bindings, budget);
    if !functions_complete {
        return (JsTsRuntimeEffectCoverage::Unknown, false);
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        if runtime_effect_hazard_kind(node.kind()) {
            return (
                JsTsRuntimeEffectCoverage::Unknown,
                !budget.nodes.exhausted(),
            );
        }
        if runtime_linkage_boundary(node) {
            return (
                JsTsRuntimeEffectCoverage::Unknown,
                !budget.nodes.exhausted(),
            );
        }
        if node.kind() == "call_expression"
            && !runtime_call_is_local(bindings, &local_functions, node, source)
        {
            return (
                JsTsRuntimeEffectCoverage::Unknown,
                !budget.nodes.exhausted(),
            );
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    (
        JsTsRuntimeEffectCoverage::ClosedLocalCalls,
        !budget.nodes.exhausted(),
    )
}

/// Effect boundaries that may run code this artifact does not contain, or
/// that observe the runtime root through an effect the extractor cannot see.
fn runtime_effect_hazard_kind(kind: &str) -> bool {
    matches!(
        kind,
        "new_expression"
            | "await_expression"
            | "yield_expression"
            | "with_statement"
            | "for_in_statement"
            | "for_of_statement"
    )
}

/// Module linkage evaluates before the module body, so its file position does
/// not order it against a module-scope read. Re-exports and
/// `export default <expression>` run code this module does not contain;
/// declaration-only exports introduce no evaluation of their own.
fn runtime_linkage_boundary(node: Node<'_>) -> bool {
    matches!(node.kind(), "import_statement")
        || (node.kind() == "export_statement" && !export_declaration_only(node))
}

/// Iteration constructs run their body more than once, so a hazard that
/// follows a read inside one can still precede a later evaluation of it.
fn runtime_iteration_hazard_kind(kind: &str) -> bool {
    matches!(
        kind,
        "for_statement"
            | "for_in_statement"
            | "for_of_statement"
            | "while_statement"
            | "do_statement"
    )
}

fn runtime_member_is_known_safe_or_runtime(
    bindings: &JsTsLexicalBindingIndex,
    node: Node<'_>,
    source: &str,
) -> bool {
    runtime_path(node, source)
        .and_then(|(path_root, segments)| {
            normalized_runtime_path(bindings, path_root, segments, source)
        })
        .is_some_and(|(root_name, resolution, segments)| {
            (resolution == JsTsRuntimeRootResolution::UnboundGlobal
                || resolution == JsTsRuntimeRootResolution::ProvenGlobalAlias)
                && root_name == "process"
                && (segments.is_empty() || (1..=2).contains(&segments.len()))
                && segments.iter().all(|segment| {
                    !segment.optional
                        && !matches!(&segment.access, JsTsRuntimeAccessKey::Unsupported)
                })
                && segments.first().is_none_or(|segment| {
                    matches!(
                        &segment.access,
                        JsTsRuntimeAccessKey::Property(container)
                            if matches!(container.as_str(), "env" | "argv")
                    )
                })
        })
}

fn runtime_accessor_hazard_kind(kind: &str) -> bool {
    matches!(
        kind,
        "binary_expression"
            | "template_string"
            | "spread_element"
            | "rest_pattern"
            | "object_pattern"
            | "array_pattern"
            | "for_in_statement"
            | "for_of_statement"
            | "unary_expression"
    )
}

fn runtime_accessor_coverage_bounded(
    bindings: &JsTsLexicalBindingIndex,
    root: Node<'_>,
    source: &str,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> (JsTsRuntimeAccessorCoverage, bool) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        if runtime_accessor_hazard_kind(node.kind())
            || matches!(node.kind(), "member_expression" | "subscript_expression")
                && !runtime_member_is_known_safe_or_runtime(bindings, node, source)
        {
            return (
                JsTsRuntimeAccessorCoverage::UnknownAccessorEffects,
                !budget.nodes.exhausted(),
            );
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    (
        JsTsRuntimeAccessorCoverage::NoKnownAccessorEffects,
        !budget.nodes.exhausted(),
    )
}

/// One effect or accessor hazard inside a read's execution context.
///
/// A hazard can only perturb a read's value when it can run before that read
/// does. Source position orders straight-line code within one execution
/// context. A read inside an iteration construct can run again after a hazard
/// that follows it, and module linkage evaluates before the module body, so
/// those two are not ordered by position.
#[derive(Clone, Copy, Debug)]
struct JsTsRuntimeScopeHazard {
    start_byte: usize,
    /// The outermost iteration construct of the same scope that contains the
    /// hazard, when there is one.
    iteration: Option<Range>,
    /// Module linkage, which evaluates before the module body.
    linkage: bool,
    effect: bool,
    accessor: bool,
}

impl JsTsRuntimeScopeHazard {
    /// Whether this hazard can run before `read` and so perturb its value.
    fn can_precede(&self, read: Range) -> bool {
        self.linkage
            || self.start_byte < read.end_byte
            || self.iteration.is_some_and(|iteration| {
                iteration.start_byte <= read.start_byte && read.end_byte <= iteration.end_byte
            })
    }
}

/// The effect and accessor hazards of one execution context, with the
/// positions that decide whether each can precede a read. Nested function
/// bodies belong to their own scopes. Local-call resolution still uses the
/// module-wide function index, so a call into a sibling function whose body is
/// present stays closed.
fn runtime_scope_hazards(
    bindings: &JsTsLexicalBindingIndex,
    local_functions: &[JsTsLocalFunctionBinding],
    scope_root: Node<'_>,
    source: &str,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> (Vec<JsTsRuntimeScopeHazard>, bool) {
    let mut hazards = Vec::new();
    let mut stack = vec![scope_root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        let linkage = runtime_linkage_boundary(node);
        let effect = linkage
            || runtime_effect_hazard_kind(node.kind())
            || (node.kind() == "call_expression"
                && !runtime_call_is_local(bindings, local_functions, node, source));
        let accessor = runtime_accessor_hazard_kind(node.kind())
            || (matches!(node.kind(), "member_expression" | "subscript_expression")
                && !runtime_member_is_known_safe_or_runtime(bindings, node, source));
        if effect || accessor {
            hazards.push(JsTsRuntimeScopeHazard {
                start_byte: node.start_byte(),
                iteration: outermost_scope_iteration(node, scope_root),
                linkage,
                effect,
                accessor,
            });
        }
        push_scope_children(&mut stack, node, scope_root);
    }
    (hazards, !budget.nodes.exhausted())
}

/// The outermost iteration construct between `node` and `scope_root`. Any
/// iteration construct that contains both the hazard and a read is contained
/// in this one, so testing against it decides loop-carried ordering.
fn outermost_scope_iteration(node: Node<'_>, scope_root: Node<'_>) -> Option<Range> {
    let mut iteration = None;
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.id() == scope_root.id() {
            break;
        }
        if runtime_iteration_hazard_kind(parent.kind()) {
            iteration = Some(node_source_range(parent));
        }
        current = parent.parent();
    }
    iteration
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct JsTsLocalFunctionBinding {
    name: String,
    scope: JsTsLexicalBindingScope,
    binder_range: Range,
}

fn local_function_bindings_bounded(
    root: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
    budget: &mut JsTsRuntimeTraversalBudget,
) -> (Vec<JsTsLocalFunctionBinding>, bool) {
    let mut functions = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        match node.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if let Some(name) = node.child_by_field_name("name") {
                    let Some(scope) = lexical.binding_scope_for_binder(name) else {
                        continue;
                    };
                    functions.push(JsTsLocalFunctionBinding {
                        name: slice(name, source).to_string(),
                        scope,
                        binder_range: node_source_range(name),
                    });
                }
            }
            "variable_declarator" => {
                if let Some(value) = node.child_by_field_name("value")
                    && matches!(
                        transparent_runtime_node(value).kind(),
                        "arrow_function" | "function_expression" | "generator_function"
                    )
                    && let Some(pattern) = node.child_by_field_name("name")
                    && let [binder] = pattern_binder_identifiers(pattern).as_slice()
                {
                    let Some(scope) = lexical.binding_scope_for_binder(*binder) else {
                        continue;
                    };
                    functions.push(JsTsLocalFunctionBinding {
                        name: slice(*binder, source).to_string(),
                        scope,
                        binder_range: node_source_range(*binder),
                    });
                }
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    (functions, !budget.nodes.exhausted())
}

/// Resolve a property/member-name node whose name is statically determined by
/// the syntax tree.
///
/// Bare identifiers and private property identifiers are already name-bearing
/// nodes. A string literal is accepted only when it has exactly one
/// `string_fragment` child, and a computed property name is accepted only when
/// it has exactly one string-literal child. This deliberately rejects escaped
/// and dynamic forms instead of interpreting source text.
pub fn static_property_name<'tree>(
    property: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, String)> {
    match property.kind() {
        "property_identifier" | "identifier" | "private_property_identifier" => {
            let name = slice(property, source);
            (!name.is_empty()).then(|| (property, name.to_string()))
        }
        "string" => static_string_property(property, source),
        "computed_property_name" => {
            let mut cursor = property.walk();
            let mut children = property.named_children(&mut cursor);
            let value = children.next()?;
            if children.next().is_some() || value.kind() != "string" {
                return None;
            }
            static_string_property(value, source)
        }
        _ => None,
    }
}

fn static_string_property<'tree>(
    string: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, String)> {
    let fragment = static_string_literal_fragment(string)?;
    Some((fragment, slice(fragment, source).to_string()))
}

/// The single `string_fragment` of a string literal, such as a static property
/// name or a `declare module 'name'` specifier. A literal that carries an
/// escape sequence or a template substitution has more than one child and is
/// rejected here, so no caller has to interpret source text to decide what the
/// literal spells.
pub fn static_string_literal_fragment(string: Node<'_>) -> Option<Node<'_>> {
    if string.kind() != "string" {
        return None;
    }
    let mut cursor = string.walk();
    let mut children = string.named_children(&mut cursor);
    let fragment = children.next()?;
    (fragment.kind() == "string_fragment" && children.next().is_none()).then_some(fragment)
}

/// Whether this terminal is the property name of a statically keyed member
/// access: the `string_fragment` of `data["connectionTimeout"]`.
///
/// [`static_member_property`] resolves exactly this node as the accessed
/// property, so the usage scan publishes its reference hits at this range even
/// though a string interior is not an identifier-class leaf. Inverse membership
/// needs the same structural answer to back those hits. The forward census
/// probe frontier stays identifier-only and never proposes the range.
pub fn is_static_subscript_property_name(node: Node<'_>) -> bool {
    if node.kind() != "string_fragment" {
        return false;
    }
    let Some(string) = node.parent() else {
        return false;
    };
    let Some(subscript) = string.parent() else {
        return false;
    };
    subscript.kind() == "subscript_expression"
        && subscript.child_by_field_name("index") == Some(string)
        && static_string_literal_fragment(string) == Some(node)
}

/// The identifier at the root of a static member chain (`module` in
/// `module.exports.foo`).
fn static_member_root(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "identifier" => return Some(node),
            "member_expression" => node = node.child_by_field_name("object")?,
            _ => return None,
        }
    }
}

/// Whether this program is an external module rather than a browser script:
/// it carries an ESM import/export, a `require(...)` call, or a CommonJS
/// `exports` / `module.exports` assignment.
///
/// A browser script's top-level `var` is a property of the one shared global
/// object, so a later script sees it; a module's top-level binding is
/// file-private. That is the whole reason an unexported `NS.Field = ...` can
/// be read from another file at all, so the forward definition lookup
/// (`jsts_cross_file_dotted_receiver_has_global_identity`) and the inverse
/// usage scan must decide it the same way -- hence one function here rather
/// than one per direction.
pub fn js_program_is_external_module(root: Node<'_>, source: &str) -> bool {
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .any(|statement| subtree_contains(statement, |node| external_module_evidence(node, source)))
}

/// One primary traversal event that proves the program is an external module.
pub(crate) fn external_module_evidence(node: Node<'_>, source: &str) -> bool {
    (matches!(node.kind(), "import_statement" | "export_statement")
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "program"))
        || (node.kind() == "call_expression"
            && node.child_by_field_name("function").is_some_and(|callee| {
                callee.kind() == "identifier" && slice(callee, source) == "require"
            }))
        || (node.kind() == "assignment_expression"
            && node
                .child_by_field_name("left")
                .and_then(static_member_root)
                .is_some_and(|root| matches!(slice(root, source), "exports" | "module")))
}

use brokk_bifrost_core::analyzer::usages::reference_site::node_range as node_source_range;

fn node_scope(node: Node<'_>) -> JsTsLexicalBindingScope {
    JsTsLexicalBindingScope {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        node_id: node.id(),
        environment: JsTsBindingEnvironment::Ordinary,
        complete: true,
    }
}

/// The lexical scope that owns a JavaScript or TypeScript variable declarator.
///
/// `var` attaches to its nearest function or program. `let` and `const` attach
/// to their nearest block-like scope. The declaration order does not change
/// that identity: a lexical binding exists for its complete scope, including
/// its temporal-dead-zone portion before initialization.
pub fn js_ts_variable_declarator_binding_scope<'tree>(
    declarator: Node<'tree>,
) -> Option<Node<'tree>> {
    if declarator.kind() != "variable_declarator" {
        return None;
    }
    let declaration = declarator.parent()?;
    if declaration.kind() == "variable_declaration" {
        return var_binding_scope_node(declaration);
    }
    let mut current = Some(declaration);
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "program"
                | "statement_block"
                | "for_statement"
                | "for_in_statement"
                | "switch_body"
                | "catch_clause"
        ) {
            return Some(parent);
        }
        current = parent.parent();
    }
    None
}

/// The node a `var` binder attaches to: JavaScript hoists `var` to the nearest
/// enclosing function-like node, or to the program. `None` for a `let`/`const`
/// declarator, whose binder is block scoped and stays in its TDZ until its
/// declaration.
pub fn js_ts_var_declarator_binding_scope<'tree>(declarator: Node<'tree>) -> Option<Node<'tree>> {
    let declaration = declarator.parent()?;
    if declaration.kind() != "variable_declaration" {
        return None;
    }
    js_ts_variable_declarator_binding_scope(declarator)
}

/// Whether a syntax node starts a JavaScript or TypeScript `var` scope.
pub fn js_ts_is_var_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "program"
            | "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
            | "class_static_block"
    )
}

/// Whether a JavaScript or TypeScript syntax node introduces class scope.
pub fn js_ts_is_class_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class" | "class_declaration" | "abstract_class_declaration"
    )
}

fn var_binding_scope_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if js_ts_is_var_scope_kind(parent.kind()) {
            return Some(parent);
        }
        current = parent.parent();
    }
    None
}

pub(crate) fn for_in_declaration_kind<'tree>(
    statement: Node<'tree>,
    left: Node<'tree>,
) -> Option<&'static str> {
    let mut cursor = statement.walk();
    statement
        .children(&mut cursor)
        .take_while(|child| child.id() != left.id())
        .find_map(|child| match child.kind() {
            "const" => Some("const"),
            "let" => Some("let"),
            "var" => Some("var"),
            _ => None,
        })
}

/// The runtime operand of a TypeScript type-only wrapper. `x as T`,
/// `x satisfies T`, `x!`, `x<T>` (an instantiation expression) and the legacy
/// `<T>x` all evaluate to `x`.
///
/// The runtime grammar names no fields on these nodes. `<T>x` is its
/// `type_arguments` followed by the operand; the others begin with the operand.
/// The type-query form `typeof f<T>` names its operand `function`, which is
/// also its first named child. `None` for any other node kind, and for a
/// recovered wrapper whose operand is missing.
pub fn ts_type_wrapper_operand(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    match node.kind() {
        "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "instantiation_expression" => children.next(),
        "type_assertion" => {
            let type_arguments = children.next()?;
            if type_arguments.kind() != "type_arguments" {
                return None;
            }
            children.next()
        }
        _ => None,
    }
}

/// Find an object literal through the expression wrappers shared by JS/TS
/// shape analysis. TypeScript-only wrappers cannot occur in a JavaScript tree.
pub(crate) fn js_ts_object_literal_value(node: Node<'_>) -> Option<Node<'_>> {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "object" => return Some(node),
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion" => {
                push_named_children_reversed(node, &mut stack);
            }
            _ => {}
        }
    }
    None
}

/// Whether an initializer's assignment chain writes an export target. The
/// adapter supplies the CommonJS rule; the shared walk follows the right-hand
/// side of each assignment, so `var req = exports = module.exports = {}`
/// keeps `req` a declaration root like the legacy classifier did.
fn js_ts_assignment_chain_writes_export_target(
    mut value: Node<'_>,
    is_export_target: &impl Fn(Node<'_>) -> bool,
) -> bool {
    while value.kind() == "assignment_expression" {
        if value
            .child_by_field_name("left")
            .is_some_and(is_export_target)
        {
            return true;
        }
        let Some(right) = value.child_by_field_name("right") else {
            return false;
        };
        value = right;
    }
    false
}

pub(crate) fn first_preserved_object_literal_call_argument<'tree>(
    call: Node<'tree>,
    mut preserves: impl FnMut(usize) -> bool,
) -> Option<Node<'tree>> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .enumerate()
        .find_map(|(index, argument)| {
            let object = js_ts_object_literal_value(argument)?;
            preserves(index).then_some(object)
        })
}

/// The asserted type of `x as T`, `x satisfies T` or `<T>x`. `None` for
/// `x as const`, whose `const` is not a type node.
pub fn ts_type_wrapper_type(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    match node.kind() {
        "as_expression" | "satisfies_expression" => children.nth(1),
        "type_assertion" => {
            let type_arguments = children
                .next()
                .filter(|child| child.kind() == "type_arguments")?;
            let mut cursor = type_arguments.walk();
            let mut types = type_arguments
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra());
            match (types.next(), types.next()) {
                (Some(asserted), None) => Some(asserted),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The module specifier an `import_statement` or `export_statement` names, read
/// from the statement's `source` field.
///
/// `None` when the statement has no `source` field, as in `export { x };` or
/// `export function f() {}`, and `None` when the specifier is empty. A
/// side-effect import (`import './side';`) does carry a source. Both the import
/// binder and the definition route ask this question of the same field, so they
/// ask it here.
pub fn js_ts_statement_module_specifier(statement: Node<'_>, source: &str) -> Option<String> {
    js_ts_statement_module_source(statement, source).map(|(_, specifier)| specifier)
}

pub fn js_ts_statement_module_source<'tree>(
    statement: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, String)> {
    let source_node = statement.child_by_field_name("source")?;
    let specifier = js_ts_string_literal_value(source_node, source)?;
    (!specifier.is_empty()).then_some((source_node, specifier))
}

pub fn nested_type_identifier_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    (node.kind() == "nested_type_identifier").then_some(())?;
    Some((
        node.child_by_field_name("module")?,
        node.child_by_field_name("name")?,
    ))
}

pub fn is_lexically_nested_type_declaration(node: Node<'_>) -> bool {
    if !matches!(
        node.kind(),
        "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "type_alias_declaration"
            | "internal_module"
    ) {
        return false;
    }
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "statement_block"
                | "function_declaration"
                | "function_expression"
                | "generator_function"
                | "arrow_function"
                | "method_definition"
        ) {
            return true;
        }
        if parent.kind() == "program" {
            return false;
        }
        current = parent.parent();
    }
    false
}

pub fn lexically_nested_type_declaration_name<'source>(
    node: Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    if !is_lexically_nested_type_declaration(node) {
        return None;
    }
    let name = node.child_by_field_name("name")?;
    let text = slice(name, source);
    (!text.is_empty()).then_some(text)
}

pub fn is_declaration_identifier(node: Node<'_>) -> bool {
    if is_export_alias_identifier(node) {
        return true;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    let parent_kind = parent.kind();
    if matches!(
        parent_kind,
        "variable_declarator"
            | "function_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "type_alias_declaration"
            | "method_definition"
            | "method_signature"
            | "abstract_method_signature"
            | "public_field_definition"
            | "property_signature"
            | "index_signature"
            | "field_definition"
            | "import_specifier"
            | "namespace_import"
            | "import_clause"
            | "import_require_clause"
            | "labeled_statement"
            | "function_signature"
    ) {
        if let Some(name_node) = parent
            .child_by_field_name("name")
            .or_else(|| parent.child_by_field_name("property"))
            && name_node.id() == node.id()
        {
            return true;
        }
        if matches!(
            parent_kind,
            "import_specifier" | "namespace_import" | "import_clause" | "import_require_clause"
        ) {
            return true;
        }
    }
    if matches!(
        parent_kind,
        "formal_parameters"
            | "required_parameter"
            | "optional_parameter"
            | "rest_pattern"
            | "object_pattern"
            | "array_pattern"
            | "pair_pattern"
            | "shorthand_property_identifier_pattern"
    ) {
        return true;
    }
    if parent_kind == "assignment_pattern"
        && let Some(pattern) = parent.named_child(0)
    {
        return pattern.start_byte() <= node.start_byte() && node.end_byte() <= pattern.end_byte();
    }
    false
}

/// Whether this identifier is the name of a JSX intrinsic element rather than
/// a reference to a workspace declaration. JSX assigns lowercase tag names to
/// the host environment; capitalized identifiers and member expressions keep
/// ordinary component-reference semantics.
pub fn is_jsx_intrinsic_element_name(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    let Some(parent) = node.parent().filter(|parent| {
        matches!(
            parent.kind(),
            "jsx_opening_element" | "jsx_closing_element" | "jsx_self_closing_element"
        )
    }) else {
        return false;
    };
    parent.child_by_field_name("name") == Some(node)
        && slice(node, source)
            .chars()
            .next()
            .is_some_and(char::is_lowercase)
}

/// Language-, runtime-, and common host-provided JS/TS bindings that do not
/// require a workspace declaration. Keep this shared with semantic diagnostics
/// so definition lookup and diagnostics make the same boundary decision.
pub fn is_known_js_ts_global(name: &str) -> bool {
    matches!(
        name,
        "Array"
            | "ArrayBuffer"
            | "Buffer"
            | "BigInt"
            | "Boolean"
            | "Date"
            | "Error"
            | "EvalError"
            | "Function"
            | "Infinity"
            | "Intl"
            | "JSON"
            | "Map"
            | "Math"
            | "NaN"
            | "Number"
            | "Object"
            | "Promise"
            | "Proxy"
            | "RangeError"
            | "ReferenceError"
            | "Reflect"
            | "RegExp"
            | "Set"
            | "String"
            | "Symbol"
            | "SyntaxError"
            | "TypeError"
            | "URIError"
            | "WeakMap"
            | "WeakSet"
            | "console"
            | "document"
            | "window"
            | "global"
            | "globalThis"
            | "process"
            | "module"
            | "exports"
            | "require"
            | "React"
            | "JSX"
            | "undefined"
            | "null"
            | "true"
            | "false"
            | "any"
            | "unknown"
            | "never"
            | "void"
            | "object"
            | "string"
            | "number"
            | "boolean"
            | "bigint"
            | "symbol"
            | "describe"
            | "it"
            | "test"
            | "expect"
            | "beforeEach"
            | "afterEach"
            | "beforeAll"
            | "afterAll"
            | "jest"
            | "vi"
            | "setTimeout"
            | "clearTimeout"
            | "setInterval"
            | "clearInterval"
            | "fetch"
    )
}

/// Return the enclosing enum declaration and current member assignment when
/// `node` lies in that assignment's initializer. Deferred function and class
/// bodies introduce their own lexical scope and do not inherit bare enum-member
/// lookup from the surrounding initializer.
pub fn typescript_enclosing_enum_initializer(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let mut current = node;
    let assignment = loop {
        let parent = current.parent()?;
        if matches!(
            parent.kind(),
            "function_declaration"
                | "function_expression"
                | "generator_function"
                | "arrow_function"
                | "class_declaration"
        ) {
            return None;
        }
        if parent.kind() == "enum_assignment" {
            let value = parent.child_by_field_name("value")?;
            if value.start_byte() <= node.start_byte() && node.end_byte() <= value.end_byte() {
                break parent;
            }
            return None;
        }
        current = parent;
    };
    let declaration = assignment
        .parent()
        .and_then(|body| body.parent())
        .filter(|parent| parent.kind() == "enum_declaration")?;
    Some((declaration, assignment))
}

pub fn is_export_alias_identifier(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "export_specifier"
            && parent
                .child_by_field_name("alias")
                .is_some_and(|alias| alias == node)
    })
}

/// Whether `node` is the forwarded local name of an `export { ... }` clause,
/// the `name` in `export { name as alias }`, rather than the alias it declares.
///
/// An export clause forwards a local binding whether it is a value, an
/// interface or a type alias, so this token may occupy either declaration
/// space; the alias child remains a declaration site.
pub fn is_export_specifier_name_identifier(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "export_specifier"
            && parent
                .child_by_field_name("name")
                .is_some_and(|name| name == node)
    })
}

/// The identifier a JS/TS declaration names, for the shape the generic field
/// and named-children lookups cannot reach: an `export default ...` statement,
/// whose name is the `default` keyword itself.
///
/// Both tree-sitter-javascript and tree-sitter-typescript spell that keyword as
/// an ANONYMOUS child of the `export_statement`, so a named-children walk never
/// visits it. Without this reader an anonymous default export (`export default
/// class extends HTMLElement {}`, `export default function () {}`, `export
/// default { ... }`) has no reachable name token, and name selection answers
/// with the first NAMED node spelled `default` in the body -- a destructuring
/// key (`const { default: Chart } = ...`), an object key (`{ default: true }`),
/// or a member (`options.default`) -- instead of the declaration keyword
/// (#2733).
///
/// The caller accepts this answer only when the node is spelled like the
/// identifier it seeks, so a named default export (`export default function
/// foo()`) falls through to the declaration's own `name` field, and a non-
/// default export statement (which has no `default` keyword child) falls
/// through here.
pub fn js_ts_declaration_name(declaration: Node<'_>) -> Option<Node<'_>> {
    if declaration.kind() != "export_statement" {
        return None;
    }
    let mut cursor = declaration.walk();
    declaration
        .children(&mut cursor)
        .find(|child| !child.is_named() && child.kind() == "default")
}

pub fn is_explicit_object_literal_key(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|parent| parent.kind() == "pair" && is_object_property_key(node))
}

/// Whether the identifier writes a property name at its owner: the `key` field
/// of an object-literal `pair` (`{ total: 1 }`) or of a destructuring
/// `pair_pattern` (`const { total: sum } = row`).
///
/// A computed key (`{ [total]: 1 }`) is an expression that reads a binding, and
/// it is excluded here because such an identifier's parent is the
/// `computed_property_name`, not the pair.
pub fn is_object_property_key(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    matches!(parent.kind(), "pair" | "pair_pattern")
        && parent
            .child_by_field_name("key")
            .is_some_and(|key| key.id() == node.id())
}

/// The value a renamed destructuring key reads its owner from.
///
/// `const { texture: frameTexture } = frame` names `texture` at whatever
/// `frame` is, so the key is a property read on that expression. The array
/// form takes one ELEMENT of the expression instead, which is a different
/// question about the same node and so a different variant rather than a flag.
#[derive(Clone, Copy, Debug)]
pub enum JsTsDestructuringSource<'tree> {
    /// `const { key: alias } = <expression>`.
    Value(Node<'tree>),
    /// `const [{ key: alias }] = <expression>`: one element of `<expression>`.
    Element(Node<'tree>),
}

/// The expression whose owner declares `key`, when `key` is the `key` field of
/// a destructuring `pair_pattern` and the pattern binds a whole initializer.
///
/// `None` covers both "not a renamed destructuring key" and every pattern whose
/// destructured value this walk cannot name: a nested pattern (the inner key
/// belongs to the outer key's member type, not to the initializer), a parameter
/// or `for ... of` binder, and a second array level. Those fail closed rather
/// than borrow the outer initializer's owner.
///
/// A shorthand entry (`const { cache } = state`) has no key node distinct from
/// its binder, so it never reaches here: `is_object_property_key` is false for
/// a `shorthand_property_identifier_pattern`, whose parent is the
/// `object_pattern` itself.
pub fn destructured_property_key_source(key: Node<'_>) -> Option<JsTsDestructuringSource<'_>> {
    let pair = key.parent()?;
    if pair.kind() != "pair_pattern" || !is_object_property_key(key) {
        return None;
    }
    let mut current = pair;
    let mut takes_element = false;
    loop {
        let parent = current.parent()?;
        let bound = match parent.kind() {
            "object_pattern" => None,
            "array_pattern" if !takes_element => {
                takes_element = true;
                None
            }
            "variable_declarator" => Some((
                parent.child_by_field_name("name")?,
                parent.child_by_field_name("value")?,
            )),
            "assignment_expression" => Some((
                parent.child_by_field_name("left")?,
                parent.child_by_field_name("right")?,
            )),
            _ => return None,
        };
        if let Some((pattern, value)) = bound {
            if pattern.id() != current.id() {
                return None;
            }
            return Some(if takes_element {
                JsTsDestructuringSource::Element(value)
            } else {
                JsTsDestructuringSource::Value(value)
            });
        }
        current = parent;
    }
}

/// The `object_type` a type annotation is written as, when it is written
/// inline rather than as a name.
///
/// `annotation` is either a `type_annotation` wrapper or a bare type node.
/// A named type -- `Latest`, `Promise<Latest>`, a union -- names an owner the
/// declaration index already publishes under that name, and the type-text owner
/// route answers it; only the anonymous literal has no such owner, which is why
/// its members are published off the declaration that carries it (#2159).
///
/// `Promise<{ ... }>` deliberately answers `None`: those members belong to the
/// AWAITED value, and treating them as the call's own would claim them for an
/// unawaited read too.
pub fn inline_object_type(annotation: Node<'_>) -> Option<Node<'_>> {
    let mut node = if annotation.kind() == "type_annotation" {
        annotation.named_child(0)?
    } else {
        annotation
    };
    loop {
        match node.kind() {
            "object_type" => return Some(node),
            "parenthesized_type" | "readonly_type" => node = node.named_child(0)?,
            _ => return None,
        }
    }
}

/// Whether the identifier names a function EXPRESSION: `const run = function
/// step() {...}`. The name binds only inside the expression's own body, so no
/// workspace declaration index publishes it.
pub fn is_named_function_expression_declaration(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        matches!(parent.kind(), "function_expression" | "generator_function")
            && parent
                .child_by_field_name("name")
                .is_some_and(|name| name.id() == node.id())
    })
}

/// Whether the identifier is the exception binder a `catch` clause introduces:
/// the `parameter` field of `catch (error) {...}`.
///
/// A destructuring binder (`catch ({ message })`) reaches its terminals through
/// the pattern kinds [`is_declaration_identifier`] already covers.
pub fn is_catch_clause_binder(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "catch_clause"
            && parent
                .child_by_field_name("parameter")
                .is_some_and(|parameter| parameter.id() == node.id())
    })
}

/// Whether a JavaScript or TypeScript syntax node introduces a diagnostics or
/// usage-graph scope.
pub(crate) fn introduces_js_ts_scope(kind: &str) -> bool {
    matches!(
        kind,
        "statement_block"
            | "arrow_function"
            | "function_expression"
            | "generator_function"
            | "function_declaration"
            | "method_definition"
            | "catch_clause"
    )
}

pub fn is_property_key_in_member(node: Node<'_>) -> bool {
    is_member_expression_child(node, "property")
}

pub fn is_object_in_member_expression(node: Node<'_>) -> bool {
    is_member_expression_child(node, "object")
}

fn is_member_expression_child(node: Node<'_>, field: &str) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "member_expression" {
        return false;
    }
    parent
        .child_by_field_name(field)
        .map(|child| child.id() == node.id())
        .unwrap_or(false)
}

/// The single bare name a destructuring position introduces, when it
/// introduces one.
///
/// A default (`{ width = 1 }`, `[first = 1]`) binds through its `left` child;
/// a further pattern binds names of its own and so names none of its own here.
pub fn direct_pattern_binding(node: Node<'_>) -> Option<Node<'_>> {
    let binding = match node.kind() {
        "assignment_pattern" | "object_assignment_pattern" => node.child_by_field_name("left")?,
        _ => node,
    };
    matches!(
        binding.kind(),
        "identifier" | "shorthand_property_identifier_pattern"
    )
    .then_some(binding)
}

/// One entry of an object destructuring pattern.
#[derive(Clone, Copy, Debug)]
pub struct JsTsObjectPatternEntry<'tree> {
    /// The token that names the property the entry reads: a `pair_pattern`'s
    /// key, or the shorthand binder, which names and binds with one token.
    pub key: Node<'tree>,
    /// The single bare name the entry introduces, when it introduces one. A
    /// renamed entry can bind a further pattern (`{ texture: { width } }`)
    /// instead, whose names belong to the key's member type rather than to the
    /// destructured value; the key stays a reference all the same.
    pub binder: Option<Node<'tree>>,
}

/// Every entry of an object destructuring pattern, in source order.
///
/// A rest element (`{ ...others }`) names no property and is skipped.
pub fn object_pattern_entries(pattern: Node<'_>) -> Vec<JsTsObjectPatternEntry<'_>> {
    let mut entries = Vec::new();
    let mut cursor = pattern.walk();
    for property in pattern.named_children(&mut cursor) {
        let entry = match property.kind() {
            "shorthand_property_identifier_pattern" => JsTsObjectPatternEntry {
                key: property,
                binder: Some(property),
            },
            "pair_pattern" => {
                let Some(key) = property.child_by_field_name("key") else {
                    continue;
                };
                JsTsObjectPatternEntry {
                    key,
                    binder: property
                        .child_by_field_name("value")
                        .and_then(direct_pattern_binding),
                }
            }
            "object_assignment_pattern" => {
                let Some(left) = property.child_by_field_name("left") else {
                    continue;
                };
                JsTsObjectPatternEntry {
                    key: left,
                    binder: direct_pattern_binding(left),
                }
            }
            _ => continue,
        };
        entries.push(entry);
    }
    entries
}

/// The module whose export surface a value carries, when the author stated it
/// in the explicit type argument of the call that produced the value.
///
/// `vi.importActual<typeof UseBaseQueryModule>('../useBaseQuery')` types its own
/// result at the call site: `typeof M`, for a module namespace binding `M`,
/// names that module's export surface. This reads the same argument the forward
/// definition route reads for such a call (#2039), so the two directions answer
/// from one fact rather than from two spellings of it.
///
/// Exactly one type argument is required. A multi-argument generic such as
/// `makePair<typeof M, string>(...)` parameterizes the callee; it says nothing
/// about the call's own result, so it never claims one of its arguments.
/// `await` and parentheses wrap the call without changing what it produces.
pub fn call_type_argument_module_specifier(
    value: Node<'_>,
    source: &str,
    imports: &JsTsImportBinder,
) -> Option<String> {
    let mut call = value;
    while matches!(call.kind(), "await_expression" | "parenthesized_expression") {
        call = call.named_child(0)?;
    }
    if call.kind() != "call_expression" {
        return None;
    }
    let arguments = call.child_by_field_name("type_arguments")?;
    if arguments.named_child_count() != 1 {
        return None;
    }
    let argument = arguments.named_child(0)?;
    if argument.kind() != "type_query" {
        return None;
    }
    let namespace = argument.named_child(0)?;
    if !matches!(namespace.kind(), "identifier" | "nested_identifier") {
        return None;
    }
    let JsTsImportBindingResolution::Exact(binding) =
        imports.binding_at(slice(namespace, source), namespace.start_byte())
    else {
        return None;
    };
    let binding = &binding.binding;
    matches!(
        binding.kind,
        ImportKind::Namespace | ImportKind::CommonJsRequire
    )
    .then(|| binding.module_specifier.clone())
}

/// The module a top-level declarator's initializer denotes, when it denotes one.
///
/// Two spellings produce a module value: a `require` call, whose specifier is
/// its own argument, and a call whose explicit type argument names an already
/// bound module (#2160). Both bind the declared names to that module's exports,
/// so both answer the same question here.
pub fn declarator_module_value_specifier(
    declarator: Node<'_>,
    source: &str,
    imports: &JsTsImportBinder,
) -> Option<String> {
    if let Some(specifier) = commonjs_require_module_specifier_from_declarator(declarator, source) {
        return Some(specifier);
    }
    let value = declarator.child_by_field_name("value")?;
    call_type_argument_module_specifier(value, source, imports)
}

/// Build source-only import leaves for declarations whose module value is
/// established by an explicit type argument such as
/// `importActual<typeof M>('./m')`.
///
/// The primary collector retains these top-level `variable_declarator` nodes
/// while its tree is live and calls this once the ordinary imports have been
/// captured. The type argument is resolved through the already-built binder,
/// so this helper does not walk or reparse the root and does not add a second
/// interpretation of the declaration. The returned rows can be passed
/// directly to the primary collector's source-only import method. These rows
/// belong in the canonical import arena and binder facts, but must stay out of
/// the generic import projection used by ordinary import consumers.
pub fn type_argument_module_value_import_syntaxes<'tree>(
    declarators: &[Node<'tree>],
    source: &str,
    imports: &JsTsImportBinder,
) -> Vec<JsTsImportSyntax<'tree>> {
    let mut syntaxes = Vec::new();
    for &declarator in declarators {
        let Some(value) = declarator.child_by_field_name("value") else {
            continue;
        };
        let Some(module_specifier) = call_type_argument_module_specifier(value, source, imports)
        else {
            continue;
        };
        let Some(name) = declarator.child_by_field_name("name") else {
            continue;
        };
        let declaration = declarator
            .parent()
            .filter(|parent| {
                matches!(
                    parent.kind(),
                    "lexical_declaration" | "variable_declaration"
                )
            })
            .unwrap_or(declarator);
        let raw = slice(declaration, source).trim().to_string();
        if raw.is_empty() {
            continue;
        }
        let path = Some(StructuredImportPath {
            segments: vec![module_specifier.clone()],
            kind: None,
            lexical_prefixes: Vec::new(),
            lexical_scopes: Vec::new(),
            declaration_start_byte: declaration.start_byte(),
        });
        match name.kind() {
            "identifier" | "type_identifier" => {
                let local = slice(name, source).trim();
                if local.is_empty() {
                    continue;
                }
                syntaxes.push(JsTsImportSyntax {
                    import: brokk_bifrost_core::analyzer::model::ImportInfo {
                        raw_snippet: raw.clone(),
                        is_wildcard: true,
                        is_global: false,
                        identifier: None,
                        alias: Some(local.to_string()),
                        path: path.clone(),
                        binder_span: Some(brokk_bifrost_core::analyzer::common::node_span(name)),
                    },
                    declaration,
                    name: None,
                    alias: Some(name),
                    kind: Some(ImportKind::Namespace),
                    is_static: true,
                });
            }
            "object_pattern" => {
                for entry in object_pattern_entries(name) {
                    let Some(binder) = entry.binder else {
                        continue;
                    };
                    let imported = slice(entry.key, source).trim();
                    let local = slice(binder, source).trim();
                    if imported.is_empty() || local.is_empty() {
                        continue;
                    }
                    let alias = (binder.id() != entry.key.id()).then_some(binder);
                    syntaxes.push(JsTsImportSyntax {
                        import: brokk_bifrost_core::analyzer::model::ImportInfo {
                            raw_snippet: raw.clone(),
                            is_wildcard: false,
                            is_global: false,
                            identifier: Some(imported.to_string()),
                            alias: alias.map(|node| slice(node, source).trim().to_string()),
                            path: path.clone(),
                            binder_span: Some(brokk_bifrost_core::analyzer::common::node_span(
                                alias.unwrap_or(entry.key),
                            )),
                        },
                        declaration,
                        name: Some(entry.key),
                        alias,
                        kind: Some(ImportKind::Named),
                        is_static: true,
                    });
                }
            }
            _ => {}
        }
    }
    syntaxes
}

pub fn compute_import_binder(source: &str, tree: &Tree) -> JsTsImportBinder {
    compute_import_binder_for_root(source, tree.root_node())
}

/// Reuse the indexed tree's root when a query already owns exact AST nodes.
///
/// The root is whatever tree-sitter produced for the whole file: `program`
/// when the file parses, `ERROR` when it does not (Flow-typed JavaScript under
/// the JavaScript grammar is the common case). An `ERROR` root has no import
/// statements among its children, so it binds nothing, which is the right
/// answer for a file the grammar could not read.
pub fn compute_import_binder_for_root(source: &str, root: Node<'_>) -> JsTsImportBinder {
    assert!(
        root.parent().is_none(),
        "import binding requires the file root, got {}",
        root.kind()
    );
    // Keep the lexical index with the binder so a position query can reject
    // parameter/local shadowing and assignments without rebuilding a second,
    // consumer-specific binding walk.
    let lexical_bindings = JsTsLexicalBindingIndex::build(root, source);
    let mut binder = JsTsImportBinder::empty_with_lexical_bindings(lexical_bindings);

    for index_id in 0..root.named_child_count() {
        let Some(child) = root.named_child(index_id) else {
            continue;
        };
        if child.kind() == "import_statement" {
            visit_import_statement(child, root, source, &mut binder);
        } else if matches!(child.kind(), "lexical_declaration" | "variable_declaration") {
            visit_commonjs_require_statement(child, source, &mut binder);
        }
    }
    // A module can also be bound by a call that states its own result type, and
    // the namespace binding that type argument names has to be bound already
    // for that to be readable -- so this is a second pass rather than another
    // arm above (#2160).
    bind_type_argument_module_values(root, source, &mut binder);
    binder
}

/// Bind the names a `const actual = importActual<typeof M>('./m')` declaration
/// introduces to `M`'s module, whether it binds the module value itself or
/// destructures exports out of it.
fn bind_type_argument_module_values(root: Node<'_>, source: &str, binder: &mut JsTsImportBinder) {
    let mut bound: Vec<(String, ImportBinding, JsTsImportBindingProvenance)> = Vec::new();
    for index_id in 0..root.named_child_count() {
        let Some(child) = root.named_child(index_id) else {
            continue;
        };
        if !matches!(child.kind(), "lexical_declaration" | "variable_declaration") {
            continue;
        }
        let mut cursor = child.walk();
        for declarator in child.named_children(&mut cursor) {
            if declarator.kind() != "variable_declarator" {
                continue;
            }
            let Some(name) = declarator.child_by_field_name("name") else {
                continue;
            };
            let Some(value) = declarator.child_by_field_name("value") else {
                continue;
            };
            let Some(module_specifier) = call_type_argument_module_specifier(value, source, binder)
            else {
                continue;
            };
            match name.kind() {
                "identifier" => {
                    let local = slice(name, source).to_string();
                    if !local.is_empty() {
                        let provenance = JsTsImportBindingProvenance {
                            declaration_range: node_source_range(name),
                            declaration_scope: binder
                                .lexical_bindings()
                                .and_then(|index| index.binding_scope_for_binder(name)),
                            initializer_range: Some(node_source_range(value)),
                            activation: JsTsImportBindingActivation::AfterInitializer,
                            is_complete: true,
                            source_declaration_range: None,
                            order: 0,
                        };
                        bound.push((
                            local,
                            ImportBinding {
                                module_specifier,
                                namespace_imported_module: None,
                                kind: ImportKind::Namespace,
                                imported_name: None,
                            },
                            provenance,
                        ));
                    }
                }
                "object_pattern" => {
                    for entry in object_pattern_entries(name) {
                        let Some(local_node) = entry.binder else {
                            continue;
                        };
                        let local = slice(local_node, source);
                        let imported_name = slice(entry.key, source);
                        if local.is_empty() || imported_name.is_empty() {
                            continue;
                        }
                        let provenance = JsTsImportBindingProvenance {
                            declaration_range: node_source_range(local_node),
                            declaration_scope: binder
                                .lexical_bindings()
                                .and_then(|index| index.binding_scope_for_binder(local_node)),
                            initializer_range: Some(node_source_range(value)),
                            activation: JsTsImportBindingActivation::AfterInitializer,
                            is_complete: true,
                            source_declaration_range: None,
                            order: 0,
                        };
                        bound.push((
                            local.to_string(),
                            ImportBinding {
                                module_specifier: module_specifier.clone(),
                                namespace_imported_module: None,
                                kind: ImportKind::Named,
                                imported_name: Some(imported_name.to_string()),
                            },
                            provenance,
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    for (local, binding, provenance) in bound {
        binder.bind_static(local, binding, provenance);
    }
}

fn visit_commonjs_require_statement(node: Node<'_>, source: &str, binder: &mut JsTsImportBinder) {
    for binding in parse_commonjs_require_bindings_from_node(node, source) {
        let (kind, imported_name) = match binding.kind {
            CommonJsRequireBindingKind::ModuleObject => (ImportKind::CommonJsRequire, None),
            CommonJsRequireBindingKind::Named => (ImportKind::Named, Some(binding.imported_name)),
        };
        let declarator = node.named_children(&mut node.walk()).find(|declarator| {
            declarator.kind() == "variable_declarator"
                && declarator.child_by_field_name("name").is_some_and(|name| {
                    pattern_binder_identifiers(name)
                        .iter()
                        .any(|candidate| slice(*candidate, source) == binding.local_name)
                })
        });
        let binder_node = declarator.and_then(|declarator| {
            declarator.child_by_field_name("name").and_then(|name| {
                pattern_binder_identifiers(name)
                    .into_iter()
                    .find(|candidate| slice(*candidate, source) == binding.local_name)
            })
        });
        let initializer = declarator.and_then(|declarator| declarator.child_by_field_name("value"));
        let provenance = JsTsImportBindingProvenance {
            declaration_range: binder_node
                .map(node_source_range)
                .unwrap_or_else(|| node_source_range(node)),
            declaration_scope: binder_node.and_then(|node| {
                binder
                    .lexical_bindings()
                    .and_then(|index| index.binding_scope_for_binder(node))
            }),
            initializer_range: initializer.map(node_source_range),
            activation: JsTsImportBindingActivation::AfterInitializer,
            is_complete: binder_node.is_some() && initializer.is_some(),
            source_declaration_range: None,
            order: 0,
        };
        binder.bind_commonjs(
            binding.local_name,
            ImportBinding {
                module_specifier: binding.module_specifier,
                namespace_imported_module: None,
                kind,
                imported_name,
            },
            provenance,
        );
    }
}

fn visit_import_statement(
    node: Node<'_>,
    root: Node<'_>,
    source: &str,
    binder: &mut JsTsImportBinder,
) {
    let Some(module_specifier) = js_ts_statement_module_specifier(node, source) else {
        return;
    };

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "import_clause" {
            continue;
        }
        let mut clause_cursor = child.walk();
        for clause_child in child.named_children(&mut clause_cursor) {
            match clause_child.kind() {
                "identifier" => {
                    let local = slice(clause_child, source).to_string();
                    if !local.is_empty() {
                        let provenance = JsTsImportBindingProvenance {
                            declaration_range: node_source_range(clause_child),
                            declaration_scope: Some(node_scope(root)),
                            initializer_range: None,
                            activation: JsTsImportBindingActivation::Module,
                            is_complete: true,
                            source_declaration_range: None,
                            order: 0,
                        };
                        binder.bind_static(
                            local,
                            ImportBinding {
                                module_specifier: module_specifier.clone(),
                                namespace_imported_module: None,
                                kind: ImportKind::Default,
                                imported_name: None,
                            },
                            provenance,
                        );
                    }
                }
                "namespace_import" => {
                    let mut ns_cursor = clause_child.walk();
                    let identifier = clause_child
                        .named_children(&mut ns_cursor)
                        .find(|node| node.kind() == "identifier")
                        .map(|node| slice(node, source).to_string());
                    if let Some(local) = identifier
                        && !local.is_empty()
                    {
                        let declaration_node = clause_child
                            .child_by_field_name("name")
                            .unwrap_or(clause_child);
                        let provenance = JsTsImportBindingProvenance {
                            declaration_range: node_source_range(declaration_node),
                            declaration_scope: Some(node_scope(root)),
                            initializer_range: None,
                            activation: JsTsImportBindingActivation::Module,
                            is_complete: true,
                            source_declaration_range: None,
                            order: 0,
                        };
                        binder.bind_static(
                            local,
                            ImportBinding {
                                module_specifier: module_specifier.clone(),
                                namespace_imported_module: None,
                                kind: ImportKind::Namespace,
                                imported_name: None,
                            },
                            provenance,
                        );
                    }
                }
                "named_imports" => {
                    let mut spec_cursor = clause_child.walk();
                    for spec in clause_child.named_children(&mut spec_cursor) {
                        if spec.kind() != "import_specifier" {
                            continue;
                        }
                        let imported_name = spec
                            .child_by_field_name("name")
                            .map(|node| slice(node, source).to_string());
                        let alias = spec
                            .child_by_field_name("alias")
                            .map(|node| slice(node, source).to_string());
                        let local_name = alias
                            .clone()
                            .or_else(|| imported_name.clone())
                            .unwrap_or_default();
                        if local_name.is_empty() {
                            continue;
                        }
                        let declaration_node = spec
                            .child_by_field_name("alias")
                            .or_else(|| spec.child_by_field_name("name"))
                            .unwrap_or(spec);
                        let provenance = JsTsImportBindingProvenance {
                            declaration_range: node_source_range(declaration_node),
                            declaration_scope: Some(node_scope(root)),
                            initializer_range: None,
                            activation: JsTsImportBindingActivation::Module,
                            is_complete: true,
                            source_declaration_range: None,
                            order: 0,
                        };
                        binder.bind_static(
                            local_name,
                            ImportBinding {
                                module_specifier: module_specifier.clone(),
                                namespace_imported_module: None,
                                kind: ImportKind::Named,
                                imported_name,
                            },
                            provenance,
                        );
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn parse_js_ts_tree(file: &ProjectFile, source: &str, language: Language) -> Option<Tree> {
    let tree_sitter_language = crate::parse::js_ts_tree_sitter_language_for_file(file, language)?;
    crate::parse::parse_with_language(source, &tree_sitter_language).ok()?
}

impl From<JsTsRuntimeReadFacts>
    for brokk_bifrost_core::analyzer::language_knowledge::RuntimeReadFacts
{
    fn from(facts: JsTsRuntimeReadFacts) -> Self {
        use brokk_bifrost_core::analyzer::language_knowledge::*;
        Self {
            reads: facts
                .reads
                .into_iter()
                .map(|read| RuntimeRead {
                    root_name: read.root_name,
                    container: read.container,
                    access: match read.access {
                        JsTsRuntimeAccessKey::Property(value) => RuntimeAccessKey::Property(value),
                        JsTsRuntimeAccessKey::Index(value) => {
                            RuntimeAccessKey::Index(u128::from(value))
                        }
                        JsTsRuntimeAccessKey::Dynamic => RuntimeAccessKey::Dynamic,
                        JsTsRuntimeAccessKey::Unsupported => RuntimeAccessKey::Unsupported,
                    },
                    range: read.range,
                    container_range: read.container_range,
                    candidate_anchor: read.candidate_anchor,
                    lexical_resolution: match read.lexical_resolution {
                        JsTsRuntimeRootResolution::UnboundGlobal => {
                            RuntimeRootResolution::UnboundGlobal
                        }
                        JsTsRuntimeRootResolution::LexicallyBound => {
                            RuntimeRootResolution::LexicallyBound
                        }
                        JsTsRuntimeRootResolution::Unknown => RuntimeRootResolution::Unknown,
                        JsTsRuntimeRootResolution::ProvenGlobalAlias => {
                            RuntimeRootResolution::ProvenGlobalAlias
                        }
                    },
                    mutation: match read.mutation {
                        JsTsRuntimeMutationEvidence::NoKnownWrite => {
                            RuntimeMutationEvidence::NoKnownWrite
                        }
                        JsTsRuntimeMutationEvidence::KnownWrite => {
                            RuntimeMutationEvidence::KnownWrite
                        }
                        JsTsRuntimeMutationEvidence::KnownWriteAndUnknownEffects => {
                            RuntimeMutationEvidence::KnownWriteAndUnknownEffects
                        }
                        JsTsRuntimeMutationEvidence::UnknownEffects => {
                            RuntimeMutationEvidence::UnknownEffects
                        }
                    },
                    accessor: match read.accessor {
                        JsTsRuntimeAccessorCoverage::NoKnownAccessorEffects => {
                            RuntimeAccessorCoverage::NoKnownAccessorEffects
                        }
                        JsTsRuntimeAccessorCoverage::UnknownAccessorEffects => {
                            RuntimeAccessorCoverage::UnknownAccessorEffects
                        }
                    },
                })
                .collect(),
            writes: facts
                .writes
                .into_iter()
                .filter(|write| write.root_name == "process")
                .map(|write| write.root_name)
                .collect(),
            visited_nodes: facts.visited_nodes,
            complete: facts.complete,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn runtime_knowledge_hook_matches_extractor() {
        use brokk_bifrost_core::analyzer::language_knowledge::{
            LanguageKnowledge, RuntimeReadFacts,
        };
        let source =
            "const x = process.env.HOME; process.env.HOME = 'x'; const y = process.argv[n];";
        for (tree, knowledge) in [
            (
                parse_javascript(source),
                &crate::JavascriptKnowledge as &dyn LanguageKnowledge,
            ),
            (
                parse_typescript(source),
                &crate::TypescriptKnowledge as &dyn LanguageKnowledge,
            ),
            (
                parse_tsx(source),
                &crate::TypescriptKnowledge as &dyn LanguageKnowledge,
            ),
        ] {
            for cap in [0, 1, 64] {
                let expected: RuntimeReadFacts =
                    extract_js_ts_runtime_reads(tree.root_node(), source, cap).into();
                assert_eq!(
                    knowledge.runtime_reads(tree.root_node(), source, cap),
                    Some(expected)
                );
            }
        }
    }

    use super::*;
    use brokk_bifrost_core::analyzer::js_ts_facts::JsTsImportBindingFact;
    use brokk_bifrost_core::analyzer::parsed_file::{SourceImportFact, SourceImportPathFact};
    use brokk_bifrost_core::analyzer::source_facts::{
        SourceFactRows, SourceImportId, SourceOccurrence, SourceOccurrenceId,
        SourceOccurrenceProvenance,
    };
    use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
    use brokk_bifrost_core::analyzer::tree_walk::{
        WalkControl, first_named_descendant_of_kind_inclusive, walk_named_tree_preorder,
    };
    use brokk_bifrost_test_macros::hardwon;

    // The pinned grammars select every owner/token in these tables. Expected
    // intervals and fields come from tree-sitter, not the lexical index.
    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: duplicate imports selected arbitrary owners"
    )]
    fn duplicate_imports_have_no_single_compatibility_binding() {
        for source in [
            "import * as M from './a'; import * as M from './b'; M.value;",
            "import * as M from './b'; import * as M from './a'; M.value;",
        ] {
            let tree = parse_typescript(source);
            let imports = compute_import_binder(source, &tree);
            assert!(imports.has_competing_static_imports("M"));
            assert!(imports.binding("M").is_none());
        }
    }

    #[test]
    fn type_space_memo_proves_unique_import_from_the_selected_source() {
        let source = "import { Foo } from './foo';\nlet value: Foo;\n";
        let tree = parse_typescript(source);
        let imports = JsTsImportBinder::empty();
        assert!(imports.unique_type_import(tree.root_node(), source, "Foo"));
        assert!(!imports.unique_type_import(tree.root_node(), source, "Bar"));
        assert!(imports.unique_type_import(tree.root_node(), source, "Foo"));
    }

    #[test]
    #[hardwon(
        "#17176: tree-sitter parses a binding spelled `undefined` as node kind `undefined`, which left the function scopes incomplete and failed the whole taint run"
    )]
    fn undefined_binding_name_has_complete_scope_and_binder_range() {
        // Binder positions the grammar emits as the `undefined` node kind:
        // (source, binder offset of the binding occurrence, read offset of a
        // value occurrence bound by it)
        let cases: &[(&str, usize, usize)] = &[
            ("function f(a, undefined) { return undefined; }", 14, 34),
            ("var { a: undefined } = b; undefined;", 9, 26),
            ("var [undefined] = c; undefined;", 5, 21),
            ("(undefined) => undefined;", 1, 15),
        ];
        for &(source, binder_offset, read_offset) in cases {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                assert!(!tree.root_node().has_error(), "{source}");
                let root = tree.root_node();
                // The grammar boundary this fix relies on: the binding token
                // is the `undefined` node kind, not `identifier`.
                let binder = root
                    .named_descendant_for_byte_range(binder_offset, binder_offset + 9)
                    .unwrap_or_else(|| panic!("{source}: binder node"));
                assert_eq!(binder.kind(), "undefined", "{source}");
                let index = JsTsLexicalBindingIndex::build(root, source);
                let scope = index
                    .binding_scope_at("undefined", read_offset)
                    .unwrap_or_else(|| panic!("{source}: the read must resolve to a scope"));
                assert!(scope.is_complete(), "{source}: scope must be complete");
                let ranges = index.binding_identifier_ranges_at("undefined", read_offset);
                assert_eq!(
                    ranges.len(),
                    1,
                    "{source}: one binder range, got {ranges:?}"
                );
                assert_eq!(ranges[0].start_byte, binder_offset, "{source}");
                assert_eq!(ranges[0].end_byte, binder_offset + 9, "{source}");
            }
        }
        // `var` and `catch` binders spelled `undefined` parse as `identifier`
        // and always resolved; keep them pinned against regressions of the
        // shared helper.
        for (source, binder_offset, read_offset) in [
            ("var undefined = 1; undefined;", 4, 19),
            ("try { x(); } catch (undefined) { undefined; }", 20, 33),
        ] {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                assert!(!tree.root_node().has_error(), "{source}");
                let root = tree.root_node();
                let binder = root
                    .named_descendant_for_byte_range(binder_offset, binder_offset + 9)
                    .unwrap_or_else(|| panic!("{source}: binder node"));
                assert_eq!(binder.kind(), "identifier", "{source}");
                let index = JsTsLexicalBindingIndex::build(root, source);
                let scope = index
                    .binding_scope_at("undefined", read_offset)
                    .unwrap_or_else(|| panic!("{source}: the read must resolve to a scope"));
                assert!(scope.is_complete(), "{source}: scope must be complete");
            }
        }
        // The unbound global `undefined` keeps no binding.
        let source = "var y = undefined;";
        for tree in [parse_javascript(source), parse_typescript(source)] {
            let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
            assert!(!index.is_bound_at("undefined", 8), "{source}");
        }
        // TypeScript annotation form; the type-position `undefined` (under
        // `literal_type`) is not a value read of the binding.
        let source = "function f(undefined: any) { let x: undefined = undefined; }";
        let tree = parse_typescript(source);
        assert!(!tree.root_node().has_error(), "{source}");
        let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        // The initializer value read (offset 48) resolves to the formal.
        assert!(index.is_bound_at("undefined", 48), "{source}");
    }

    #[test]
    #[hardwon("#19309: escaped reference and declaration spellings missed lexical bindings")]
    fn decoded_binding_keys_resolve_both_spellings() {
        for (source, reference) in [
            (r"function f(\u006f) { return o; }", "o"),
            (r"function f(o) { return \u006f; }", r"\u006f"),
            (r"function f(\u006f) { return \u006f; }", r"\u006f"),
        ] {
            let byte = source.rfind(reference).unwrap();
            for tree in [parse_javascript(source), parse_typescript(source)] {
                assert!(!tree.root_node().has_error(), "{source}");
                let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
                let ranges = index.binding_identifier_ranges_at(reference, byte);
                assert_eq!(ranges.len(), 1, "{source}: {ranges:?}");
                assert!(ranges[0].start_byte < byte, "{source}");
            }
        }
    }

    #[test]
    fn runtime_alias_redeclarations_and_shadow_writes() {
        for (source, alias, reassigned) in [
            ("var p=process; var p={}; p.env.X;", None, false),
            ("var p={}; var p=process; p.env.X;", Some("process"), false),
            (
                "var p=process; function f(p){p={};} p={}; p.env.X;",
                None,
                true,
            ),
            (
                "var p=process; function f(p){p={};} p.env.X;",
                Some("process"),
                false,
            ),
        ] {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                let root = tree.root_node();
                let index = JsTsLexicalBindingIndex::build(root, source);
                let access =
                    first_named_descendant_of_kind_inclusive(root, "member_expression").unwrap();
                assert_eq!(
                    index.runtime_global_alias_at("p", access.start_byte()),
                    alias,
                    "{source}"
                );
                assert_eq!(
                    index.is_program_binding_reassigned("p", root),
                    reassigned,
                    "{source}"
                );
            }
        }
    }

    #[test]
    fn lexical_owner_intervals_and_eof() {
        for source in [
            "var x=1;x",
            "var x=1;x;",
            "function f(x=0){ { let y=1; y; } return x; }",
            "class C { static { var local=1; local; } }",
            "const {x}=obj;x",
        ] {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                assert!(!tree.root_node().has_error());
                let root = tree.root_node();
                let index = JsTsLexicalBindingIndex::build(root, source);
                let mut owners = 0;
                walk_named_tree_preorder(root, true, |node| {
                    if matches!(
                        node.kind(),
                        "program"
                            | "statement_block"
                            | "function_declaration"
                            | "class_static_block"
                    ) {
                        owners += 1;
                        let scope = node_scope(node);
                        assert!(scope.contains(node.start_byte()));
                        if node.start_byte() > 0 {
                            assert!(!scope.contains(node.start_byte() - 1));
                        }
                        assert!(scope.contains(node.end_byte() - 1));
                        assert!(!scope.contains(node.end_byte()));
                    }
                    if node.kind() == "identifier"
                        && slice(node, source) == "x"
                        && node
                            .parent()
                            .is_some_and(|p| p.kind() == "expression_statement")
                    {
                        assert_eq!(
                            index.binding_scope_at("x", node.start_byte()),
                            Some(node_scope(root))
                        );
                    }
                    if node.kind() == "class_static_block" {
                        assert!(js_ts_is_var_scope_kind(node.kind()));
                    }
                    if node.kind() == "class_declaration" {
                        assert!(!js_ts_is_var_scope_kind(node.kind()));
                    }
                    WalkControl::Continue
                });
                assert!(owners > 0);
            }
        }
    }

    #[test]
    fn runtime_access_grammar_vocabulary() {
        for (expression, expected) in [
            ("process.env[key]", JsTsRuntimeAccessKey::Dynamic),
            ("process.env[obj.key]", JsTsRuntimeAccessKey::Dynamic),
            ("process.env[keys[0]]", JsTsRuntimeAccessKey::Dynamic),
            ("process.env[next()]", JsTsRuntimeAccessKey::Dynamic),
            ("process?.env.X", JsTsRuntimeAccessKey::Unsupported),
            ("process.env?.X", JsTsRuntimeAccessKey::Unsupported),
            (
                "globalThis?.process.env.X",
                JsTsRuntimeAccessKey::Unsupported,
            ),
            ("process.env.X", JsTsRuntimeAccessKey::Property("X".into())),
        ] {
            let source = format!("{expression};");
            for tree in [parse_javascript(&source), parse_typescript(&source)] {
                let facts = extract_js_ts_runtime_reads(tree.root_node(), &source, 64);
                assert!(facts.complete, "{facts:#?}");
                let read = facts
                    .reads
                    .iter()
                    .find(|r| {
                        slice(
                            smallest_named_node_covering(
                                tree.root_node(),
                                r.range.start_byte,
                                r.range.end_byte,
                            )
                            .unwrap(),
                            &source,
                        ) == expression
                    })
                    .expect("the selected expression publishes a read");
                assert_eq!(read.access, expected, "{expression}: {facts:#?}");
            }
        }
        // ECMA-262 array indices end at 2^32-2. Different radix spellings
        // select the same mathematical integer, including the excluded bound.
        for (literal, expected) in [
            ("4294967294", Some(u32::MAX - 1)),
            ("0xfffffffe", Some(u32::MAX - 1)),
            ("0o37777777776", Some(u32::MAX - 1)),
            ("4294967295", None),
            ("0xffffffff", None),
            ("0o37777777777", None),
        ] {
            let source = format!("process.argv[{literal}];");
            for tree in [parse_javascript(&source), parse_typescript(&source)] {
                let token =
                    first_named_descendant_of_kind_inclusive(tree.root_node(), "number").unwrap();
                assert_eq!(static_runtime_index(token, &source), expected, "{literal}");
            }
        }
    }

    #[test]
    fn runtime_execution_context_table() {
        for (source, expected) in [
            (
                "async function f(){await 0;return process.env.X;}",
                JsTsRuntimeMutationEvidence::UnknownEffects,
            ),
            (
                "for(;;){process.env.X;external();}",
                JsTsRuntimeMutationEvidence::UnknownEffects,
            ),
            (
                "function f(){return process.env.X;}",
                JsTsRuntimeMutationEvidence::NoKnownWrite,
            ),
        ] {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 64);
                assert!(facts.complete);
                assert_eq!(facts.reads.len(), 1, "{facts:#?}");
                assert_eq!(facts.reads[0].mutation, expected, "{source}: {facts:#?}");
            }
        }
    }

    #[test]
    fn typescript_wrapper_grammar_fields() {
        for (expression, expected_type) in [
            ("<Shape>value", "Shape"),
            ("value as Shape", "Shape"),
            ("value satisfies Shape", "Shape"),
        ] {
            let source = format!("const result={expression};");
            let tree = parse_typescript(&source);
            assert!(!tree.root_node().has_error());
            let declarator =
                first_named_descendant_of_kind_inclusive(tree.root_node(), "variable_declarator")
                    .unwrap();
            let wrapper = declarator.child_by_field_name("value").unwrap();
            assert_eq!(
                slice(ts_type_wrapper_operand(wrapper).unwrap(), &source),
                "value"
            );
            assert_eq!(
                slice(ts_type_wrapper_type(wrapper).unwrap(), &source),
                expected_type
            );
        }
        let source = "const result=<Shape>{key:1};";
        let tree = parse_typescript(source);
        let object = first_named_descendant_of_kind_inclusive(tree.root_node(), "object").unwrap();
        let wrapper = object.parent().unwrap();
        assert_eq!(wrapper.kind(), "type_assertion");
        assert_eq!(js_ts_object_literal_value(wrapper), Some(object));
    }

    #[test]
    fn pattern_and_member_grammar_fields() {
        let source = "const {plain, rename:local=defaultValue, nested:{inner}}=obj; obj.member;";
        for tree in [parse_javascript(source), parse_typescript(source)] {
            let pattern =
                first_named_descendant_of_kind_inclusive(tree.root_node(), "object_pattern")
                    .unwrap();
            let entries = object_pattern_entries(pattern);
            let names: Vec<_> = entries
                .iter()
                .map(|e| (slice(e.key, source), e.binder.map(|b| slice(b, source))))
                .collect();
            assert_eq!(
                names,
                [
                    ("plain", Some("plain")),
                    ("rename", Some("local")),
                    ("nested", None)
                ]
            );
            let member =
                first_named_descendant_of_kind_inclusive(tree.root_node(), "member_expression")
                    .unwrap();
            assert!(is_property_key_in_member(
                member.child_by_field_name("property").unwrap()
            ));
            assert!(is_object_in_member_expression(
                member.child_by_field_name("object").unwrap()
            ));
            assert!(!is_property_key_in_member(
                member.child_by_field_name("object").unwrap()
            ));
        }
    }

    #[test]
    fn module_member_census_budget() {
        let source = format!(
            "const cp=require('child_process'); {} cp.execSync('echo ok');",
            (0..6000)
                .map(|index| format!("const unrelated_{index}=0;"))
                .collect::<String>()
        );
        for tree in [parse_javascript(&source), parse_typescript(&source)] {
            let mut visited = 0;
            walk_named_tree_preorder(tree.root_node(), true, |_| {
                visited += 1;
                WalkControl::Continue
            });
            assert!(visited > 20_000 && visited < 200_000, "{visited}");
            assert!(module_member_is_mutation_free(
                tree.root_node(),
                &source,
                "child_process",
                "execSync"
            ));
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: fact caps reported complete censuses"
    )]
    fn runtime_fact_capacity_reports_omissions() {
        for (source, cap) in [
            ("", 0),
            ("let local=0; local=1;", 0),
            ("process={}; let local=0; local=1;", 1),
        ] {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                let facts = extract_js_ts_runtime_reads(tree.root_node(), source, cap);
                assert!(
                    facts.complete,
                    "unrelated syntax must not consume fact capacity: {facts:#?}"
                );
            }
        }
        for source in [
            "process.env.A; process.env.B;",
            "process.env.A=1; process.env.B=2; process.env.C=3;",
            "globalThis.x.A=1; process.env.B;",
            "process={}; globalThis={}; global={};",
        ] {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                let full = extract_js_ts_runtime_reads(tree.root_node(), source, 64);
                assert!(full.complete, "{full:#?}");
                let total = full.reads.len() + full.writes.len();
                assert!(total >= 2);
                for cap in 0..=total + 1 {
                    let facts = extract_js_ts_runtime_reads(tree.root_node(), source, cap);
                    assert!(facts.reads.len() + facts.writes.len() <= cap, "{facts:#?}");
                    assert_eq!(
                        facts.complete,
                        cap >= total,
                        "cap={cap} source={source} {facts:#?}"
                    );
                    assert!(facts.traversal_complete, "{facts:#?}");
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: generator declarations leaked deferred hazards"
    )]
    fn runtime_generator_context_is_deferred() {
        let source = "function* unused(){ external(); yield process.env.X; } process.env.Y;";
        for tree in [parse_javascript(source), parse_typescript(source)] {
            let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 64);
            assert!(facts.complete, "{facts:#?}");
            let deferred = facts
                .reads
                .iter()
                .find(|r| r.access == JsTsRuntimeAccessKey::Property("X".into()))
                .unwrap();
            assert!(
                matches!(
                    deferred.execution,
                    JsTsRuntimeExecutionContext::DeferredFunction(_)
                ),
                "{facts:#?}"
            );
            let program = facts
                .reads
                .iter()
                .find(|r| r.access == JsTsRuntimeAccessKey::Property("Y".into()))
                .unwrap();
            assert_eq!(
                program.mutation,
                JsTsRuntimeMutationEvidence::NoKnownWrite,
                "{facts:#?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: module specifiers kept escaped spelling"
    )]
    fn module_specifier_string_values_agree_across_import_forms() {
        for (literal, expected) in [
            (r#""./m""#, "./m"),
            (r#""./\u006d""#, "./m"),
            (r#""./\x6d""#, "./m"),
            (r#"'./\u{6d}'"#, "./m"),
            (r#""./quo\"te""#, "./quo\"te"),
            (r#"'./quo\'te'"#, "./quo'te"),
            (r#""./back\\slash""#, "./back\\slash"),
        ] {
            let source = format!("import {{f}} from {literal}; const m=require({literal});");
            for tree in [parse_javascript(&source), parse_typescript(&source)] {
                let root = tree.root_node();
                let import = root.named_child(0).unwrap();
                assert_eq!(
                    js_ts_statement_module_specifier(import, &source).as_deref(),
                    Some(expected)
                );
                let require =
                    first_named_descendant_of_kind_inclusive(root, "call_expression").unwrap();
                assert_eq!(
                    require_call_module_specifier(require, &source).as_deref(),
                    Some(expected)
                );
            }
        }
    }

    #[test]
    #[hardwon("#5295: property identity used raw escaped strings instead of exact UTF-16 values")]
    fn static_key_values_decode_escapes_without_losing_utf16_identity() {
        for (literal, expected) in [
            (r"'\u0026'", vec![38]),
            (r"'\x26'", vec![38]),
            (r"'\u{000000026}'", vec![38]),
            (r"'\uD83D\uDE00'", vec![0xd83d, 0xde00]),
            (r"'\uD801\uDC00'", vec![0xd801, 0xdc00]),
            (r"'\u{1f600}'", vec![0xd83d, 0xde00]),
            (r"'\uD800'", vec![0xd800]),
            (r"'\u{D800}'", vec![0xd800]),
            ("''", vec![]),
            (r#""'""#, vec![39]),
            (r"'\046'", vec![38]),
            (r"'\01'", vec![1]),
            (r"'\400'", vec![32, 48]),
            (r"'\08'", vec![0, 56]),
            (r"'\8'", vec![56]),
            (r"'\q'", vec![113]),
            (r"'\\u0026'", "\\u0026".encode_utf16().collect()),
            ("'a\\\r\nb'", vec![97, 98]),
            ("'a\\\u{2028}b'", vec![97, 98]),
        ] {
            let source = format!("const keys = {{{literal}: 1}};");
            for tree in [parse_javascript(&source), parse_typescript(&source)] {
                assert!(!tree.root_node().has_error(), "{source}");
                let property = first_named_descendant_of_kind_inclusive(tree.root_node(), "pair")
                    .expect("object property");
                let key = object_literal_property_key_node(property).expect("selected key");
                assert_eq!(key.kind(), "string", "{source}");
                assert_eq!(
                    object_literal_property_key_value(property, &source),
                    Some(expected.clone()),
                    "{source}"
                );
                let string_value = String::from_utf16(&expected).ok();
                assert_eq!(
                    crate::structural::JAVASCRIPT_STRUCTURAL_SPEC
                        .string_literal_value(key, &source),
                    string_value,
                    "{source}"
                );
                let name = string_value.filter(|name| !name.is_empty());
                assert_eq!(
                    crate::typescript::ts_object_literal_property_name(property, &source),
                    name,
                    "{source}"
                );
            }
        }

        for source in [
            r"const key = '\u{26';",
            r"const key = '\u{}';",
            r"const key = '\u{110000}';",
            r"const key = '\u00';",
            r"const key = '\x2';",
            "const key = 'unterminated;",
        ] {
            for tree in [parse_javascript(source), parse_typescript(source)] {
                let mut literals = 0;
                walk_named_tree_preorder(tree.root_node(), true, |node| {
                    if node.kind() == "string" {
                        literals += 1;
                        assert_eq!(
                            js_ts_string_literal_code_units(node, source),
                            None,
                            "{source}"
                        );
                    }
                    WalkControl::Continue
                });
                assert!(literals != 0 || tree.root_node().has_error(), "{source}");
            }
        }
    }

    fn parse_javascript(source: &str) -> Tree {
        crate::test_support::parse_javascript(source)
    }

    fn parse_typescript(source: &str) -> Tree {
        crate::test_support::parse_typescript(source)
    }

    fn parse_tsx(source: &str) -> Tree {
        crate::parse::parse_with_language(source, &tree_sitter_typescript::LANGUAGE_TSX.into())
            .expect("TSX grammar")
            .expect("TSX tree")
    }

    fn published_import(identifier: &str, module: &str) -> SourceImportFact {
        SourceImportFact {
            declaration: SourceOccurrenceId::new(0),
            target: Some(SourceOccurrenceId::new(0)),
            alias_occurrence: None,
            statement: String::new(),
            is_wildcard: false,
            is_global: false,
            is_macro_use: false,
            identifier: Some(identifier.to_string()),
            alias: None,
            path: Some(SourceImportPathFact {
                kind: None,
                segments: vec![module.to_string()],
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
            }),
        }
    }

    #[test]
    fn source_facts_binder_applies_commonjs_last_wins() {
        let imports = vec![
            published_import("relay", "./static-a"),
            published_import("relay", "./static-b"),
            published_import("relay", "./commonjs"),
        ];
        let facts = brokk_bifrost_core::analyzer::js_ts_facts::JsTsSourceFacts {
            bindings: vec![
                JsTsImportBindingFact {
                    import: SourceImportId::new(0),
                    kind: ImportKind::Named,
                    is_static: true,
                },
                JsTsImportBindingFact {
                    import: SourceImportId::new(1),
                    kind: ImportKind::Named,
                    is_static: true,
                },
                JsTsImportBindingFact {
                    import: SourceImportId::new(2),
                    kind: ImportKind::CommonJsRequire,
                    is_static: false,
                },
            ],
            ..Default::default()
        };

        let static_facts = brokk_bifrost_core::analyzer::js_ts_facts::JsTsSourceFacts {
            bindings: facts.bindings[..2].to_vec(),
            ..Default::default()
        };
        let source = SourceFactRows::new(
            vec![SourceOccurrence {
                range: Range {
                    start_byte: 0,
                    end_byte: 1,
                    start_line: 1,
                    end_line: 1,
                },
                provenance: SourceOccurrenceProvenance::PrimaryNode,
            }],
            Vec::new(),
        );
        let static_binder = JsTsImportBinder::from_source_facts(&static_facts, &imports, &source);
        assert_eq!(static_binder.bindings_for("relay").count(), 2);
        assert!(static_binder.has_competing_direct_imports("relay"));

        let binder = JsTsImportBinder::from_source_facts(&facts, &imports, &source);
        assert_eq!(binder.bindings_for("relay").count(), 1);
        assert_eq!(
            binder
                .binding("relay")
                .map(|binding| binding.module_specifier.as_str()),
            Some("./commonjs")
        );
        assert!(!binder.has_competing_direct_imports("relay"));
    }

    #[test]
    fn runtime_reads_mark_unrelated_property_and_coercion_effects_unknown() {
        let source = "const value = other.foo; const input = process.env.DFB_INPUT;";
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 32);
        assert_eq!(
            facts.accessor_coverage,
            JsTsRuntimeAccessorCoverage::UnknownAccessorEffects
        );
        assert_eq!(facts.reads.len(), 1, "{facts:#?}");
        assert_eq!(
            facts.reads[0].mutation,
            JsTsRuntimeMutationEvidence::UnknownEffects
        );

        let source = "const value = other + 1; process.env.DFB_INPUT;";
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 32);
        assert_eq!(
            facts.accessor_coverage,
            JsTsRuntimeAccessorCoverage::UnknownAccessorEffects
        );
    }

    #[test]
    #[hardwon("#19589: destructured binders were mistaken for runtime global aliases")]
    fn destructured_binders_are_not_runtime_global_aliases() {
        for parse in [parse_javascript as fn(&str) -> Tree, parse_typescript] {
            for (declaration, expected) in [
                (r"const { other: \u0070 } = process;", false),
                (r"const { other: p } = process;", false),
                (r"const [p] = process;", false),
                (r"const [\u0070] = process;", false),
                (r"const p = process;", true),
            ] {
                let source = format!("{declaration} p.env.KEY;");
                let tree = parse(&source);
                assert!(!tree.root_node().has_error(), "{source}");
                let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), &source);
                let start = source.rfind("p.env.KEY").unwrap();
                let access = tree
                    .root_node()
                    .named_descendant_for_byte_range(start, start + 9)
                    .unwrap();
                let alias = bindings.runtime_global_alias_at("p", start).is_some();
                let keyed = static_runtime_keyed_access(access, &bindings, &source).is_some();
                assert_eq!((alias, keyed), (expected, expected), "{source}");
                let facts = extract_js_ts_runtime_reads(tree.root_node(), &source, 64);
                assert_eq!(
                    facts
                        .reads
                        .iter()
                        .any(|read| read.range.start_byte == start && read.root_name == "process"),
                    expected,
                    "{source}: {facts:#?}"
                );
            }
        }
        let source = "const p: typeof process = process; p.env.KEY;";
        let tree = parse_typescript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let start = source.rfind("p.env.KEY").unwrap();
        let access = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + 9)
            .unwrap();
        assert_eq!(
            bindings.runtime_global_alias_at("p", start),
            Some("process")
        );
        assert!(static_runtime_keyed_access(access, &bindings, source).is_some());
    }

    #[test]
    fn runtime_global_aliases_keep_hoisting_and_later_shadowing() {
        for (source, expected) in [
            (
                "const host = globalThis; host.process.env.INPUT;",
                Some("globalThis"),
            ),
            (
                "const host = globalThis; const globalThis = {}; host.process.env.INPUT;",
                None,
            ),
            (
                "for (var host = globalThis; ready; ) {} host.process.env.INPUT;",
                Some("globalThis"),
            ),
            (
                "for (let host = globalThis; ready; ) {} host.process.env.INPUT;",
                None,
            ),
            (
                "function f() { const host = globalThis; let globalThis = {}; host.process.env.INPUT; }",
                None,
            ),
        ] {
            let tree = parse_javascript(source);
            let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
            let read = source.rfind("host.process").expect("alias use");
            assert_eq!(
                bindings.runtime_global_alias_at("host", read),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn runtime_read_effects_scope_to_the_read_own_function() {
        // An external call in one function must not poison a read in
        // another, or a reviewed sink call could never share a module with
        // its source (#3329). Direct writes stay module-wide.
        let source = r#"
const cp = require("child_process");
function readEnv() {
  return process.env.DFB_INPUT;
}
function run() {
  cp.execSync(readEnv());
}
run();
"#;
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 64);
        assert!(facts.complete, "{facts:#?}");
        let read = facts
            .reads
            .iter()
            .find(|read| read.root_name == "process")
            .expect("the env read is extracted");
        assert_eq!(read.mutation, JsTsRuntimeMutationEvidence::NoKnownWrite);
        assert_eq!(
            read.accessor,
            JsTsRuntimeAccessorCoverage::NoKnownAccessorEffects
        );
        assert!(matches!(
            read.execution,
            JsTsRuntimeExecutionContext::DeferredFunction(_)
        ));
        // The module-wide summary still reports the external call.
        assert_eq!(facts.effect_coverage, JsTsRuntimeEffectCoverage::Unknown);
    }

    #[test]
    #[hardwon("#3462: hazards after a runtime read incorrectly poisoned that read")]
    fn runtime_read_hazards_are_ordered_against_the_read() {
        // A hazard that runs after the read cannot change the value the read
        // already returned, so a reviewed sink call can share a function with
        // the runtime source it consumes (#3462). The DataFlowBench
        // native-source-sink witness is exactly this shape.
        let source = r#"
const child_process = require("child_process");
function run() {
  const value = process.env.DFB_INPUT;
  child_process.execSync(value);
}
run();
"#;
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 64);
        assert!(facts.complete, "{facts:#?}");
        let read = facts
            .reads
            .iter()
            .find(|read| read.access == JsTsRuntimeAccessKey::Property("DFB_INPUT".into()))
            .expect("the runtime source read is extracted");
        assert_eq!(
            read.mutation,
            JsTsRuntimeMutationEvidence::NoKnownWrite,
            "{facts:#?}"
        );
        assert_eq!(
            read.accessor,
            JsTsRuntimeAccessorCoverage::NoKnownAccessorEffects,
            "{facts:#?}"
        );
        // The module-wide summary still reports the external call and the
        // unknown member beside the read.
        assert_eq!(facts.effect_coverage, JsTsRuntimeEffectCoverage::Unknown);
        assert_eq!(
            facts.accessor_coverage,
            JsTsRuntimeAccessorCoverage::UnknownAccessorEffects
        );

        // The same hazard before the read still poisons it.
        let before = r#"
const child_process = require("child_process");
function run() {
  child_process.execSync("ls");
  const value = process.env.DFB_INPUT;
}
"#;
        let tree = parse_javascript(before);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), before, 64);
        let read = facts
            .reads
            .iter()
            .find(|read| read.access == JsTsRuntimeAccessKey::Property("DFB_INPUT".into()))
            .expect("the later read is extracted");
        assert_eq!(read.mutation, JsTsRuntimeMutationEvidence::UnknownEffects);
        assert_eq!(
            read.accessor,
            JsTsRuntimeAccessorCoverage::UnknownAccessorEffects
        );

        // An iteration construct runs the read again after a following
        // hazard, so a loop-carried hazard still poisons it.
        let looped = r#"
const child_process = require("child_process");
function run() {
  while (true) {
    const value = process.env.DFB_INPUT;
    child_process.execSync(value);
  }
}
"#;
        let tree = parse_javascript(looped);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), looped, 64);
        let read = facts
            .reads
            .iter()
            .find(|read| read.access == JsTsRuntimeAccessKey::Property("DFB_INPUT".into()))
            .expect("the loop read is extracted");
        assert_eq!(read.mutation, JsTsRuntimeMutationEvidence::UnknownEffects);
        assert_eq!(
            read.accessor,
            JsTsRuntimeAccessorCoverage::UnknownAccessorEffects
        );
    }

    #[test]
    #[hardwon("#1951: program binding writes and local shadows were conflated")]
    fn program_binding_reassignment_is_recorded_and_local_shadows_are_not() {
        let source = r#"
function target() {}
function untouched() {}

target = function () {};

function local_shadow() {
  let untouched = 1;
  untouched = 2;
}

function property_write(box) {
  box.untouched = 3;
}
"#;
        let tree = parse_javascript(source);
        let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        assert!(index.is_program_binding_reassigned("target", tree.root_node()));
        assert!(!index.is_program_binding_reassigned("untouched", tree.root_node()));
        assert!(!index.is_program_binding_reassigned("missing", tree.root_node()));
    }

    #[test]
    #[hardwon("#17397: wrapped assignment targets escaped the lexical write index")]
    fn wrapped_assignment_targets_are_indexed() {
        for (typescript, writes) in [
            (false, &["(f) = x", "for ((f) of xs) {}"] as &[_]),
            (
                true,
                &[
                    "(f as any) = x",
                    "(f) = x",
                    "f! = x",
                    "(f satisfies T) = x",
                    "<any>f = x",
                    "((f as any)!) = x",
                    "(f as any) += 1",
                    "(f as any)++",
                    "[((f as any))] = arr",
                    "({ a: (f as any) } = obj)",
                    "for ((f as any) of xs) {}",
                    "[(f as any) = x] = arr",
                    "[...(f as any)] = arr",
                ] as &[_],
            ),
        ] {
            for write in writes {
                let source = format!("let f; {write}; f;");
                let tree = if typescript {
                    parse_typescript(&source)
                } else {
                    parse_javascript(&source)
                };

                let index = JsTsLexicalBindingIndex::build(tree.root_node(), &source);
                let end = source.rfind("f;").unwrap();
                assert!(
                    index.is_program_binding_reassigned("f", tree.root_node()),
                    "{source}"
                );
                assert!(index.is_binding_reassigned_at("f", end), "{source}");
                assert!(index.is_binding_reassigned_before_at("f", end), "{source}");
                assert_eq!(index.binding_write_sites_at("f", end).len(), 1, "{source}");
            }
        }
        // TSX has the same expression wrappers except angle-bracket assertions.
        for write in [
            "(f as any) = x",
            "f! = x",
            "(f satisfies T) = x",
            "((f as any)!) = x",
        ] {
            let source = format!("let f; {write}; f;");
            let tree = parse_tsx(&source);
            assert!(
                !tree.root_node().has_error(),
                "{}",
                tree.root_node().to_sexp()
            );
            let index = JsTsLexicalBindingIndex::build(tree.root_node(), &source);
            assert!(
                index.is_program_binding_reassigned("f", tree.root_node()),
                "{source}"
            );
        }
        let source = "let o; (o.x as any) = 1; o;";
        let tree = parse_typescript(source);
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        assert!(!index.is_program_binding_reassigned("o", tree.root_node()));
    }

    #[test]
    #[hardwon("#2807: callback capture confused same-named bindings in nested scopes")]
    fn lexical_binding_reassignment_distinguishes_same_spelled_scopes() {
        let source = r#"
function outer() {
  const stable = () => 1;
  {
    let stable = () => 2;
    stable();
    stable = () => 3;
    stable();
  }
  stable();
}
"#;
        let tree = parse_javascript(source);
        let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let inner_use_before_assignment = source.find("stable();").expect("first inner use");
        let inner_use_after_assignment = source
            .get(inner_use_before_assignment + 1..)
            .and_then(|remaining| remaining.find("stable();"))
            .map(|offset| inner_use_before_assignment + 1 + offset)
            .expect("second inner use");
        let outer_use = source.rfind("stable();").expect("outer stable use");

        assert!(index.is_binding_reassigned_at("stable", inner_use_before_assignment));
        assert!(index.is_binding_reassigned_at("stable", inner_use_after_assignment));
        assert!(!index.is_binding_reassigned_at("stable", outer_use));
        assert!(!index.is_binding_reassigned_at("missing", outer_use));
        assert!(!index.is_binding_reassigned_before_at("stable", inner_use_before_assignment));
        assert!(index.is_binding_reassigned_before_at("stable", inner_use_after_assignment));
        assert!(!index.is_binding_reassigned_before_at("stable", outer_use));
        assert!(!index.is_binding_reassigned_before_at("missing", outer_use));
    }

    #[test]
    fn bare_for_in_and_for_of_targets_reassign_the_active_binding() {
        let source = r#"
class Item {}
for (Item of values) {}
for (Item in object) {}
new Item();
"#;
        let tree = parse_javascript(source);
        let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let construction = source.rfind("Item").expect("constructor use");

        assert!(index.is_binding_reassigned_at("Item", construction));
    }

    #[test]
    #[hardwon("#1440: duplicate CommonJS declarations were incorrectly ambiguous")]
    fn commonjs_redeclaration_replaces_binding_without_static_ambiguity() {
        let source = r#"
var { relay } = require("./a");
relay();
var { relay } = require("./b");
relay();
"#;
        let tree = parse_javascript(source);
        let imports = compute_import_binder(source, &tree);

        assert_eq!(imports.bindings_for("relay").count(), 1);
        assert_eq!(
            imports
                .binding("relay")
                .map(|binding| binding.module_specifier.as_str()),
            Some("./b")
        );
        assert!(!imports.has_competing_direct_imports("relay"));
    }

    #[test]
    fn import_binder_accepts_a_file_whose_root_is_an_error_node() {
        // Flow-typed JavaScript that the JavaScript grammar cannot recover:
        // tree-sitter yields an `ERROR` root instead of `program`. Minimized
        // from react's ReactDOMLegacyServerNode.js.
        let source = "function renderToString(\n  children: ReactNodeList,\n  options?: ServerOptions,\nfunction renderToStaticMarkup(\n  options?: ServerOptions,\n): string {\n  return renderToStringImpl(";
        let tree = parse_javascript(source);
        assert_eq!(tree.root_node().kind(), "ERROR");

        let imports = compute_import_binder(source, &tree);

        assert!(imports.binding("renderToStringImpl").is_none());
        assert_eq!(imports.bindings_for("renderToStringImpl").count(), 0);
    }

    #[test]
    #[hardwon("#3119: CommonJS binding selection ignored the use-site declaration")]
    fn commonjs_binding_at_use_keeps_early_and_late_declarations_distinct() {
        let source = r#"
var mapping = require("./first");
mapping;
var mapping = require("./second");
mapping;
"#;
        let tree = parse_javascript(source);
        let imports = compute_import_binder(source, &tree);
        let first_use = source.find("mapping;").expect("first use");
        let second_use = source.rfind("mapping;").expect("second use");

        let JsTsImportBindingResolution::Exact(first) = imports.binding_at("mapping", first_use)
        else {
            panic!("first use should resolve exactly");
        };
        let JsTsImportBindingResolution::Exact(second) = imports.binding_at("mapping", second_use)
        else {
            panic!("second use should resolve exactly");
        };
        assert_eq!(first.binding.module_specifier, "./first");
        assert_eq!(second.binding.module_specifier, "./second");
        assert_eq!(imports.provenance_bindings["mapping"].len(), 2);
        assert!(first.provenance.order < second.provenance.order);
    }

    #[test]
    #[hardwon("#3119: typed module values ignored the active namespace binding")]
    fn typed_module_values_use_the_namespace_binding_active_at_the_type_query() {
        let source = r#"
const inactive = importActual<typeof Later>();
var M = require("./first");
const early = importActual<typeof M>();
var M = require("./second");
const late = importActual<typeof M>();
var Later = require("./later");
"#;
        let tree = parse_typescript(source);
        let imports = compute_import_binder(source, &tree);

        assert_eq!(
            imports
                .binding("early")
                .map(|binding| binding.module_specifier.as_str()),
            Some("./first")
        );
        assert_eq!(
            imports
                .binding("late")
                .map(|binding| binding.module_specifier.as_str()),
            Some("./second")
        );
        assert!(imports.binding("inactive").is_none());
    }

    #[test]
    #[hardwon("#3119: shadowed and reassigned CommonJS bindings were not rejected")]
    fn commonjs_binding_at_use_fails_closed_for_shadow_and_reassignment() {
        let source = r#"
var mapping = require("./mapping");
function parameter(mapping) {
  mapping;
}
function local() {
  let mapping = require("./local");
  mapping;
}
mapping;
mapping = require("./other");
mapping;
"#;
        let tree = parse_javascript(source);
        let imports = compute_import_binder(source, &tree);
        let parameter_use = source.find("  mapping;\n}").expect("parameter use") + 2;
        let local_use = source.find("  mapping;\n}\nmapping;").expect("local use") + 2;
        let before_reassignment = source
            .find("mapping;\nmapping =")
            .expect("program use before reassignment");
        let after_reassignment = source
            .rfind("mapping;")
            .expect("program use after reassignment");

        assert_eq!(
            imports.binding_at("mapping", parameter_use),
            JsTsImportBindingResolution::Shadowed
        );
        assert_eq!(
            imports.binding_at("mapping", local_use),
            JsTsImportBindingResolution::Shadowed
        );
        assert_eq!(
            imports.binding_at("mapping", before_reassignment),
            JsTsImportBindingResolution::Reassigned
        );
        assert_eq!(
            imports.binding_at("mapping", after_reassignment),
            JsTsImportBindingResolution::Reassigned
        );
    }

    #[test]
    #[hardwon("#1440: CommonJS bindings were counted as competing static imports")]
    fn commonjs_binding_does_not_count_as_competing_static_import() {
        let source = r#"
var { relay } = require("./commonjs");
import { relay } from "./static";
relay();
"#;
        let tree = parse_javascript(source);
        let imports = compute_import_binder(source, &tree);

        assert_eq!(imports.direct_bindings_for("relay").count(), 1);
        assert_eq!(imports.resolvable_direct_bindings_for("relay").count(), 2);
        assert!(!imports.has_competing_direct_imports("relay"));
    }

    fn find_node<'tree>(root: Node<'tree>, source: &str, text: &str) -> Node<'tree> {
        crate::test_support::first_named_node_matching_reverse_preorder(root, |node| {
            slice(node, source) == text
        })
        .unwrap_or_else(|| panic!("missing node `{text}`"))
    }

    #[test]
    fn static_member_receiver_rejects_private_property_segments() {
        let source = "class Box { #inner; read(other) { return other.#inner.value; } }";
        let tree = parse_javascript(source);
        let private_receiver = find_node(tree.root_node(), source, "other.#inner");

        assert_eq!("member_expression", private_receiver.kind());
        assert_eq!(
            "private_property_identifier",
            private_receiver
                .child_by_field_name("property")
                .expect("private property")
                .kind()
        );
        assert!(static_member_receiver(private_receiver, source).is_none());
    }

    #[test]
    #[hardwon("#1926: private property reads and writes stopped resolving to class fields")]
    fn static_member_property_names_a_private_field_access() {
        let source = "class Box { #inner; read(other) { return other.#inner.value; } }";
        let tree = parse_javascript(source);
        let private_access = find_node(tree.root_node(), source, "other.#inner");

        let (name_node, name) =
            static_member_property(private_access, source).expect("private property name");
        assert_eq!("#inner", name);
        assert_eq!("private_property_identifier", name_node.kind());
        assert_eq!(
            "#inner",
            slice(name_node, source),
            "the `#` belongs to the name the class indexed it under"
        );
    }

    #[test]
    #[hardwon("#5589: self names, parameters and body vars were merged by owner interval")]
    fn lexical_binding_environment_boundary_matrix() {
        // These are binding/grammar boundary assertions, not runtime claims.
        // Parent's pinned Node controls independently confirmed the semantics.
        // Binder ordinals and reference ordinals below are SOURCE ORDER.
        struct Case {
            label: &'static str,
            source: &'static str,
            typescript: bool,
            // Every cohort lists the declaring-token ordinals for that binder.
            cohorts: &'static [&'static [usize]],
            references: &'static [&'static [usize]],
        }
        let cases = [
            Case {
                label: "function and program have equal spans",
                source: "function X(X) { return X; }",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1]],
            },
            Case {
                label: "self only",
                source: "const f = function X() { return X; };",
                typescript: false,
                cohorts: &[&[0]],
                references: &[&[0]],
            },
            Case {
                label: "self and var",
                source: "const f = function X() { var X; return X; };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1]],
            },
            Case {
                label: "self and parameter",
                source: "const f = function X(X) { return X; };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1]],
            },
            Case {
                label: "body const",
                source: "const f = function X() { const X = 1; return X; };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1]],
            },
            Case {
                label: "body function and var",
                source: "function f() { function X() {} var X; return X; }",
                typescript: false,
                cohorts: &[&[0, 1], &[0, 1]],
                references: &[&[0, 1]],
            },
            Case {
                label: "body function and var with parameter expressions",
                source: "function f(arg = 0) { function X() {} var X; return X; }",
                typescript: false,
                cohorts: &[&[0, 1], &[0, 1]],
                references: &[&[0, 1]],
            },
            Case {
                label: "default reads self",
                source: "const f = function X(value = X) { var X; return X; };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[0], &[1]],
            },
            Case {
                label: "same-name parameter TDZ",
                source: "const f = function X(X = X) { return X; };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1], &[1]],
            },
            Case {
                label: "deferred default retains self",
                source: "const f = function X(read = () => X) { var X; return X; };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[0], &[1]],
            },
            Case {
                label: "destructuring alone shares var",
                source: "function f({ X }) { var X; X = 2; return X; }",
                typescript: false,
                cohorts: &[&[0, 1], &[0, 1]],
                references: &[&[0, 1], &[0, 1]],
            },
            Case {
                label: "rest alone shares var",
                source: "function f(...X) { var X; return X; }",
                typescript: false,
                cohorts: &[&[0, 1], &[0, 1]],
                references: &[&[0, 1]],
            },
            Case {
                label: "default alone splits var",
                source: "function f(X = 1) { var X; return X; }",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1]],
            },
            Case {
                label: "destructuring default splits var",
                source: "function f({ X = 1 }) { var X; return X; }",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1]],
            },
            Case {
                label: "default closure retains parameter",
                source: "function f(X = 1, read = () => X) { var X; X = 2; return X; }",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[0], &[1], &[1]],
            },
            Case {
                label: "computed key alone splits var",
                source: "let read; function f({ [(read = () => X, 'value')]: X }) { var X; return X; }",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[0], &[1]],
            },
            Case {
                label: "generator self",
                source: "const f = function* X(read = () => X) { var X; yield X; };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[0], &[1]],
            },
            Case {
                label: "class self and method parameter",
                source: "const C = class X extends X { method(X) { return X; } self() { return X; } };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[0], &[1], &[0]],
            },
            Case {
                label: "class method lexical shadow",
                source: "const C = class X { method() { const X = 1; return X; } self() { return X; } };",
                typescript: false,
                cohorts: &[&[0], &[1]],
                references: &[&[1], &[0]],
            },
            Case {
                label: "TS types are not expressions",
                source: "function f(X: (() => number)) { var X; return X; }",
                typescript: true,
                cohorts: &[&[0, 1], &[0, 1]],
                references: &[&[0, 1]],
            },
            Case {
                label: "TS destructuring and rest",
                source: "function f({ X }: { X: number }, ...rest: number[]) { var X; return X; }",
                typescript: true,
                cohorts: &[&[0, 1], &[0, 1]],
                references: &[&[0, 1]],
            },
            Case {
                label: "TS wrapper default splits var",
                source: "function f(X: number = 1, read = () => X) { var X; return X; }",
                typescript: true,
                cohorts: &[&[0], &[1]],
                references: &[&[0], &[1]],
            },
        ];
        for case in cases {
            let tree = if case.typescript {
                parse_typescript(case.source)
            } else {
                parse_javascript(case.source)
            };
            assert!(
                !tree.root_node().has_error(),
                "{}: recovered fixture",
                case.label
            );
            let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), case.source);
            assert!(!bindings.incomplete_parameter_patterns, "{}", case.label);
            let mut binders = Vec::new();
            let mut references = Vec::new();
            walk_named_tree_preorder(tree.root_node(), true, |node| {
                if slice(node, case.source) == "X" {
                    if bindings.binding_scope_for_binder(node).is_some() {
                        binders.push(node);
                    } else if node.kind() == "identifier" {
                        references.push(node);
                    }
                }
                WalkControl::Continue
            });
            binders.sort_by_key(Node::start_byte);
            references.sort_by_key(Node::start_byte);
            assert_eq!(binders.len(), case.cohorts.len(), "{}: binders", case.label);
            assert_eq!(
                references.len(),
                case.references.len(),
                "{}: references",
                case.label
            );
            let ranges = |ordinals: &[usize]| {
                ordinals
                    .iter()
                    .map(|&ordinal| node_source_range(binders[ordinal]))
                    .collect::<Vec<_>>()
            };
            for (binder, expected) in binders.iter().zip(case.cohorts) {
                assert_eq!(
                    bindings.binding_identifier_ranges_for_binder("X", *binder),
                    ranges(expected),
                    "{}: exact binder",
                    case.label
                );
            }
            for (reference, expected) in references.iter().zip(case.references) {
                assert_eq!(
                    bindings.binding_identifier_ranges_at("X", reference.start_byte()),
                    ranges(expected),
                    "{}: reference",
                    case.label
                );
                assert_eq!(
                    bindings.binding_scope_at("X", reference.start_byte()),
                    bindings.binding_scope_for_binder(binders[expected[0]]),
                    "{}: selected environment",
                    case.label
                );
            }
            for (reference, expected_cohort) in references.iter().zip(case.references) {
                let mut expected_writes: Vec<_> = references
                    .iter()
                    .zip(case.references)
                    .filter(|(node, cohort)| {
                        *cohort == expected_cohort
                            && node.parent().is_some_and(|parent| {
                                parent.kind() == "assignment_expression"
                                    && parent.child_by_field_name("left") == Some(**node)
                            })
                    })
                    .map(|(node, _)| node.start_byte())
                    .collect();
                let mut actual_writes =
                    bindings.binding_write_sites_at("X", reference.start_byte());
                expected_writes.sort_unstable();
                actual_writes.sort_unstable();
                assert_eq!(
                    actual_writes, expected_writes,
                    "{}: environment-specific writes",
                    case.label
                );
            }
            for left in &binders {
                for right in &binders {
                    let left = bindings.binding_scope_for_binder(*left).unwrap();
                    let right = bindings.binding_scope_for_binder(*right).unwrap();
                    if left.node_id == right.node_id && left != right {
                        assert_ne!(
                            left.environment_component(),
                            right.environment_component(),
                            "{}: final FQ environment component",
                            case.label
                        );
                    }
                }
            }
            if case.label == "self and parameter" {
                // A reference at the self token's byte selects the parameter;
                // the exact-token API must STILL identify the self declaration.
                assert_ne!(
                    bindings.binding_scope_for_binder(binders[0]),
                    bindings.binding_scope_at("X", binders[0].start_byte())
                );
            }
        }
        let recovered = "function f(X = missing +) { var X; }";
        let tree = parse_javascript(recovered);
        assert!(tree.root_node().has_error());
        let mut budget = JsTsRuntimeTraversalBudget::unbounded();
        let (bindings, complete) =
            JsTsLexicalBindingIndex::build_bounded(tree.root_node(), recovered, &mut budget);
        assert!(
            !complete,
            "recovered parameter syntax cannot prove a complete environment"
        );
        assert!(bindings.incomplete_parameter_patterns);
        let mut budget = JsTsRuntimeTraversalBudget {
            nodes: NodeBudget::new(1),
            facts_truncated: false,
        };
        let tree = parse_javascript("function f(X = 1) {}");
        let function = tree.root_node().named_child(0).unwrap();
        assert_eq!(
            function_parameter_contains_expression(function, &mut budget),
            None
        );
        assert!(budget.nodes.exhausted());
    }

    #[test]
    #[hardwon("#19494: invalid escaped binding and reference must not resolve")]
    fn invalid_escaped_identifier_cannot_bind() {
        for (source, name, valid) in [
            (r"const \u002d = 1; \u002d;", r"\u002d", false),
            (
                r"const \uD801\uDC00 = 1; \uD801\uDC00;",
                r"\uD801\uDC00",
                false,
            ),
            (r"const \u{D801} = 1; \u{D801};", r"\u{D801}", false),
            (r"const \u{10400} = 1; \u{10400};", r"\u{10400}", true),
            (r"const \u0061bc = 1; abc;", "abc", true),
            ("const \\u037a = 1; \u{37a};", "\u{37a}", true),
        ] {
            let tree = parse_javascript(source);
            let index = JsTsLexicalBindingIndex::build(tree.root_node(), source);
            let read = source.rfind(name).unwrap();
            assert_eq!(
                index.binding_scope_at(name, read).is_some(),
                valid,
                "{source}"
            );
            if !valid {
                assert!(
                    index.may_have_undecodable_binding_at(name, read),
                    "{source}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#2066: an import lost to the active same-file declaration token")]
    fn lexical_binding_index_retains_the_active_declaration_token() {
        let source = r#"
const fresh = require("fresh");
function outer(fresh) {
  return fresh();
}
fresh();
"#;
        let tree = parse_javascript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let program_use = source.rfind("fresh();").expect("program fresh use");
        let parameter_use = source.find("return fresh").expect("parameter fresh use") + 7;

        assert_eq!(
            bindings.binding_identifier_ranges_at("fresh", program_use),
            vec![Range {
                start_byte: source.find("fresh =").expect("program binder"),
                end_byte: source.find("fresh =").expect("program binder") + "fresh".len(),
                start_line: 1,
                end_line: 1,
            }]
        );
        assert_eq!(
            bindings.binding_identifier_ranges_at("fresh", parameter_use),
            vec![Range {
                start_byte: source.find("fresh) {").expect("parameter binder"),
                end_byte: source.find("fresh) {").expect("parameter binder") + "fresh".len(),
                start_line: 2,
                end_line: 2,
            }]
        );
    }

    #[test]
    #[hardwon("#1943: TypeScript class bindings were missing from receiver resolution")]
    fn lexical_binding_index_tracks_typescript_class_names() {
        let source = r#"
export class ApiClient {
  static create() {}
}

ApiClient.create();
"#;
        let tree = parse_typescript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let use_byte = source.rfind("ApiClient.create").expect("static class use");

        assert!(bindings.is_program_binding_at("ApiClient", use_byte, tree.root_node()));
    }

    #[test]
    fn module_import_binding_presence_with_escaped_identifier() {
        for source in [
            r"import * as ns from 'node:fs'; \u006es.promises.readFile = replacement;",
            r"import ns from 'node:fs'; \u006es.promises.readFile = replacement;",
            r"import {promises as ns} from 'node:fs'; \u006es.readFile = replacement;",
        ] {
            for parse in [parse_javascript, parse_typescript] {
                let tree = parse(source);
                let nested = JsTsModuleMemberWrites::collect_nested(tree.root_node(), source, "fs");
                for member in ["promises", "unrelated"] {
                    assert!(
                        matches!(
                            nested.mutation(member),
                            Some(JsTsModuleMemberMutation::Escape(_))
                        ),
                        "{source}: {member}"
                    );
                }
                let base = JsTsModuleMemberWrites::collect(tree.root_node(), source, "fs");
                assert!(base.mutation("unrelated").is_none(), "{source}");
            }
        }
    }

    #[test]
    fn program_binding_survives_a_tree_clone() {
        let source = "import { target } from './target';\nexport function caller() { target(); target(); target(); }\n";
        let tree = parse_typescript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let calls = source
            .match_indices("target()")
            .map(|(byte, _)| byte)
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 3);
        // A cached batch tree is handed out by clone; every clone answers
        // against the same source and must see the same program binding.
        let clone = tree.clone();
        for byte in calls {
            assert!(bindings.is_program_binding_at("target", byte, tree.root_node()));
            assert!(bindings.is_program_binding_at("target", byte, clone.root_node()));
        }
    }

    fn assert_module_member_mutation(source: &str, free: bool) {
        for parse in [parse_javascript, parse_typescript] {
            let tree = parse(source);
            assert_eq!(
                JsTsModuleMemberWrites::collect_nested(tree.root_node(), source, "child_process")
                    .mutation("execSync")
                    .is_none(),
                free,
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#17729: a later CommonJS export obscured an earlier top-level member call")]
    fn module_member_refusal_respects_safe_top_level_statement_order() {
        for (source, refused) in [
            (
                "const cp = require('child_process'); cp.execSync(); module.exports = cp;",
                false,
            ),
            (
                "const cp = require('child_process'); module.exports = cp; cp.execSync();",
                true,
            ),
            (
                "const cp = require('child_process'); (cp.execSync(), module.exports = cp);",
                true,
            ),
            (
                "const cp = require('child_process'); while (x) cp.execSync(); module.exports = cp;",
                true,
            ),
            (
                "const cp = require('child_process'); function run() { cp.execSync(); } module.exports = cp;",
                true,
            ),
            (
                "const cp = require('child_process'); cp.execSync(); module.exports = cp; function sneak() { patch(cp); }",
                true,
            ),
            (
                "const cp = require('child_process'); cp.execSync(); export { cp };",
                true,
            ),
            (
                "const cp = require('child_process'); cp.execSync(); cp.execSync = fake; function sneak() { cp.execSync = fake; }",
                true,
            ),
        ] {
            let tree = parse_javascript(source);
            let root = tree.root_node();
            let writes = JsTsModuleMemberWrites::collect(root, source, "child_process");
            let site = source.find("cp.execSync()").expect("call");
            assert_eq!(
                writes.mutation_at("execSync", root, site).is_some(),
                refused,
                "{source}"
            );
            assert!(
                writes.mutation("execSync").is_some(),
                "file-wide guard: {source}"
            );
        }
    }

    #[test]
    #[hardwon("#3406: a writable module member could be patched after import")]
    fn module_member_mutation_free_holds_for_read_only_receivers() {
        for source in [
            r#"const cp = require("child_process");
function run(command) { cp.execSync(command); }
"#,
            r#"const cp = require("node:child_process");
cp.execSync("ls");
cp.readFileSync("x");
"#,
            r#"import * as cp from "child_process";
cp.execSync("ls");
"#,
            r#"import cp from "child_process";
cp.execSync("ls");
"#,
            // A write to a different member of the same module is not a write
            // to the closed member.
            r#"const cp = require("child_process");
cp.readFileSync = wrap;
cp.execSync("ls");
"#,
            // A destructured binding imports the member value, not the object:
            // rebinding it cannot patch the module.
            r#"const { execSync } = require("child_process");
execSync = fake;
"#,
            // A same-named member of an unrelated object is not the module
            // member.
            r#"const cp = require("child_process");
function run(opts) { opts.execSync = fake; cp.execSync("ls"); }
"#,
            // A shadowed binding is not the module binding.
            r#"const cp = require("child_process");
function g(cp) { cp.execSync = fake; }
cp.execSync("ls");
"#,
            // No module binding anywhere: nothing here can patch the module.
            r#"function run(opts) { opts.execSync = fake; }
"#,
        ] {
            assert_module_member_mutation(source, true);
        }
        // Import-equals is TypeScript syntax. In JavaScript it parses as an
        // erroneous import call and the malformed source must fail closed.
        let source = r#"import cp = require("child_process"); cp.execSync("ls");"#;
        let ts = parse_typescript(source);
        assert!(!ts.root_node().has_error());
        assert!(
            JsTsModuleMemberWrites::collect_nested(ts.root_node(), source, "child_process")
                .mutation("execSync")
                .is_none()
        );
        let js = parse_javascript(source);
        assert!(js.root_node().has_error());
        assert!(
            JsTsModuleMemberWrites::collect_nested(js.root_node(), source, "child_process")
                .mutation("execSync")
                .is_some()
        );
    }

    #[test]
    #[hardwon("#3406: a writable module member could be patched after import")]
    fn module_member_mutation_poisons_writes_and_escapes() {
        for source in [
            r#"const cp = require("child_process");
cp.execSync = fake;
"#,
            r#"const cp = require("child_process");
cp.execSync += suffix;
"#,
            r#"const cp = require("child_process");
cp.execSync++;
"#,
            r#"const cp = require("child_process");
delete cp.execSync;
"#,
            r#"const cp = require("child_process");
for (cp.execSync of batches) {}
"#,
            r#"const cp = require("child_process");
cp["execSync"] = fake;
"#,
            r#"const cp = require("child_process");
cp[selected] = fake;
"#,
            r#"require("child_process").execSync = fake;
"#,
            r#"function patch() {
  const cp = require("child_process");
  cp.execSync = fake;
}
"#,
            r#"import * as cp from "child_process";
cp.execSync = fake;
"#,
            r#"const cp = require("node:child_process");
cp.execSync = fake;
"#,
            // An alias can carry the module object to an unseen writer.
            r#"const cp = require("child_process");
const aliased = cp;
"#,
            r#"const cp = require("child_process");
patch(cp);
"#,
            r#"const cp = require("child_process");
Object.assign(cp, { execSync: fake });
"#,
            r#"const cp = require("child_process");
export { cp };
"#,
            r#"const cp = require("child_process");
module.exports = cp;
"#,
        ] {
            assert_module_member_mutation(source, false);
        }
    }

    #[test]
    #[hardwon("#17736: nested module mutations and escapes did not poison their root member")]
    fn nested_module_member_mutation_and_escape() {
        for source in [
            r#"const cp = require("child_process"); cp.execSync.f = fake;"#,
            r#"require("child_process").execSync.f = fake;"#,
            r#"const cp = require("child_process"); const x = cp.execSync;"#,
            r#"const cp = require("child_process"); mutate(cp.execSync);"#,
            r#"const {execSync} = require("child_process"); execSync.f = fake;"#,
            r#"import {execSync as x} from "child_process"; x.f = fake;"#,
            r#"const cp = require("child_process"); const {...rest} = cp.execSync; rest.f = fake;"#,
            r#"const cp = require("child_process"); const {f: {g}} = cp.execSync;"#,
            r#"const cp = require("child_process"); const {f = other} = cp.execSync;"#,
            r#"function patch() { const {execSync} = require("child_process"); execSync.f = fake; }"#,
            r#"function patch() { const {execSync: p} = require("child_process"); mutate(p); }"#,
            r#"let {execSync} = require("child_process"); execSync.f = fake; execSync = other;"#,
            r#"function patch() { const {'execSync': p} = require("child_process"); p.f = fake; }"#,
            r#"const {...rest} = require("child_process"); rest.execSync.f = fake;"#,
            r#"const {[key]: p} = require("child_process"); p.f = fake;"#,
            r#"const cp = require("child_process"); const x = cp.execSync.inner; x.f = fake;"#,
            r#"const {execSync} = require("child_process"); const x = execSync.inner; x.f = fake;"#,
            r#"const {execSync} = require("child_process"); mutate(execSync.inner.deep);"#,
            r#"const {execSync} = require("child_process"); const {run} = execSync; run.foo = fake;"#,
            r#"const {execSync} = require("child_process"); patch({execSync});"#,
            r#"const {execSync: p} = require("child_process"); patch({p});"#,
            r#"const cp = require("child_process"); const {execSync} = cp; execSync.f = fake;"#,
            r#"const cp = require("child_process"); const {run} = cp.execSync.inner; run.f = fake;"#,
            r#"function patch() { const cp = require("child_process"); const {execSync: e} = cp; const {run: r} = e.inner; r.foo = fake; }"#,
        ] {
            assert_module_member_mutation(source, false);
        }
        assert_module_member_mutation(
            r#"const cp = require("child_process"); cp.execSync.f();"#,
            true,
        );
        assert_module_member_mutation(
            r#"const cp = require("child_process"); cp.execSync.inner.f();"#,
            true,
        );
        assert_module_member_mutation(
            r#"const {execSync} = require("child_process"); execSync.inner.f();"#,
            true,
        );
        assert_module_member_mutation(
            r#"const cp = require("child_process"); const {f} = cp.execSync; f();"#,
            true,
        );
        assert_module_member_mutation(
            r#"const {f: g} = require("child_process").execSync; g();"#,
            true,
        );
    }

    #[test]
    #[hardwon("#18740: TS type predicate import(...) type counted as a runtime module escape")]
    fn type_context_import_does_not_escape_module() {
        let cases = [
            (
                r#"function f(x: unknown): x is import('m').T { return true; }"#,
                false,
            ),
            (
                r#"function f(x: unknown): asserts x is import('m').T {}"#,
                false,
            ),
            (
                r#"class C { f(): this is import('m').T { return true; } }"#,
                false,
            ),
            (r#"function f<T extends import('m').T>() {}"#, false),
            (r#"type K = keyof import('m').T;"#, false),
            (r#"class C implements import('m').T {}"#, false),
            (
                r#"type M<T> = { +readonly [K in keyof T as import('m').T]: T[K] };"#,
                false,
            ),
            (r#"interface I { [key: import('m').T]: string }"#, false),
            (r#"declare module.exports: import('m').T;"#, false),
            (r#"async function f() { await import('m'); }"#, true),
            (r#"const m = import('m');"#, true),
            (r#"const m = import('m') as Promise<unknown>;"#, true),
        ];
        for (case, escapes) in cases {
            let source = format!("import * as owner from 'm'; owner.member(); {case}");
            let tree = parse_typescript(&source);
            assert!(
                !tree.root_node().has_error(),
                "{case}: {}",
                tree.root_node().to_sexp()
            );
            let root = tree.root_node();
            for writes in [
                JsTsModuleMemberWrites::collect(root, &source, "m"),
                JsTsModuleMemberWrites::collect_nested(root, &source, "m"),
            ] {
                assert_eq!(writes.mutation("member").is_some(), escapes, "{case}");
            }
        }
    }

    #[test]
    #[hardwon("#18428: an unbound require() result escaped the module mutation census")]
    fn unbound_module_value_escape_refuses_every_member() {
        let free = |source: &str| {
            [parse_javascript, parse_typescript].map(|parse| {
                let tree = parse(source);
                let root = tree.root_node();
                (
                    JsTsModuleMemberWrites::collect(root, source, "child_process")
                        .mutation("execSync")
                        .is_none(),
                    JsTsModuleMemberWrites::collect_nested(root, source, "child_process")
                        .mutation("execSync")
                        .is_none(),
                )
            })
        };
        for source in [
            r#"Object.assign(require("child_process"), { execSync: fake });"#,
            r#"patch(require(/* c */ "child_process"));"#,
            r#"patch(require(`child_process`));"#,
            r#"const cp = require(`child_process`); cp.execSync = fake;"#,
            r#"(require("child_process")).execSync = fake;"#,
            r#"function get() { return require("child_process"); }"#,
            r#"list.push(require("child_process"));"#,
            r#"const all = [require("child_process")];"#,
            r#"const chosen = flag ? require("child_process") : other;"#,
            r#"patch(flag && require("child_process"));"#,
            r#"module.exports = require("child_process");"#,
            r#"export const cp = require("child_process");"#,
            r#"const [first] = require("child_process");"#,
            r#"import("child_process").then((cp) => patch(cp));"#,
            r#"import(/* webpackChunkName: "x" */ 'child_process');"#,
            r#"import(`child_process`);"#,
            r#"import(`child_\u0070rocess`);"#,
            r#"async function f() { const cp = await import("child_process"); }"#,
        ] {
            assert_eq!(free(source), [(false, false); 2], "{source}");
        }
        for source in [
            r#"const copy = { ...require("child_process") };"#,
            r#"const copy = { ...require("child_process") }; copy.execSync.f = fake;"#,
            r#"const copy = [...require("child_process")];"#,
        ] {
            assert_eq!(free(source), [(true, false); 2], "{source}");
        }
        for source in [
            r#"require("child_process")[selected] = fake;"#,
            r#"delete require("child_process").execSync;"#,
            r#"require("child_process").execSync++;"#,
        ] {
            assert_eq!(free(source), [(false, false); 2], "{source}");
        }
        let computed = r#"require("child_process")[selected] = fake;"#;
        for parse in [parse_javascript, parse_typescript] {
            let tree = parse(computed);
            for member in ["execSync", "spawnSync"] {
                assert!(
                    JsTsModuleMemberWrites::collect(tree.root_node(), computed, "child_process")
                        .mutation(member)
                        .is_some(),
                    "{member}"
                );
                assert!(
                    JsTsModuleMemberWrites::collect_nested(
                        tree.root_node(),
                        computed,
                        "child_process"
                    )
                    .mutation(member)
                    .is_some(),
                    "{member}"
                );
            }
        }
        for source in [
            r#"const z: typeof import("child_process") = other;"#,
            r#"type T = typeof import("child_process").execSync;"#,
            r#"type T = import("child_process").execSync;"#,
            r#"type T = Box<import("child_process").execSync>;"#,
        ] {
            let tree = parse_typescript(source);
            let root = tree.root_node();
            assert!(
                JsTsModuleMemberWrites::collect(root, source, "child_process")
                    .mutation("execSync")
                    .is_none(),
                "{source}"
            );
            assert!(
                JsTsModuleMemberWrites::collect_nested(root, source, "child_process")
                    .mutation("execSync")
                    .is_none(),
                "{source}"
            );
        }
        for source in [
            r#"function lookup(require) { return require('child_process'); }"#,
            r#"function lookup() { const require = local; return require('child_process'); }"#,
            r#"const cp = require("child_process"); cp.execSync("ls");"#,
            r#"const { execSync } = require("child_process"); execSync("ls");"#,
            r#"require("child_process").execSync("ls");"#,
            r#"require("child_process");"#,
            r#"(require("child_process"));"#,
            r#"Object.assign(require("fs"), { execSync: fake });"#,
        ] {
            assert_eq!(free(source), [(true, true); 2], "{source}");
        }
    }

    #[test]
    fn module_load_parity_baseline_for_static_type_and_shadowed_require() {
        let cases = [
            (
                r#"import type * as ns from 'child_process'; ns.execSync = fake;"#,
                false,
                false,
            ),
            (
                r#"const require = local; require('child_process'); const \u0061 = 1;"#,
                true,
                false,
            ),
        ];
        for (source, base_free, nested_free) in cases {
            let tree = parse_typescript(source);
            let root = tree.root_node();
            assert_eq!(
                JsTsModuleMemberWrites::collect(root, source, "child_process")
                    .mutation("execSync")
                    .is_none(),
                base_free,
                "{source}"
            );
            assert_eq!(
                JsTsModuleMemberWrites::collect_nested(root, source, "child_process")
                    .mutation("execSync")
                    .is_none(),
                nested_free,
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#17736: nested value escape tracking changed one-level module calls")]
    fn module_member_one_level_value_read_preserves_master_census() {
        for (source, member) in [
            (
                "const cp = require('child_process'); if (cp.execSync) cp.execSync('true');",
                "execSync",
            ),
            (
                "const p = require('child_process').execSync; p.f = fake;",
                "execSync",
            ),
        ] {
            let tree = parse_javascript(source);
            assert_eq!(
                JsTsModuleMemberWrites::collect(tree.root_node(), source, "child_process")
                    .mutation(member),
                None,
                "{source}"
            );
            assert!(
                JsTsModuleMemberWrites::collect_nested(tree.root_node(), source, "child_process")
                    .mutation(member)
                    .is_some(),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#17736: namespace path walks bypassed the mutation census budget")]
    fn module_member_deep_paths_share_prefixes() {
        for (suffix, refused) in [(";", true), ("();", false)] {
            let source = format!(
                "const cp = require('child_process'); {}cp.execSync{}{}",
                if refused { "consume(" } else { "" },
                ".x".repeat(400),
                if refused { ");" } else { suffix },
            );
            let tree = parse_javascript(&source);
            let root = tree.root_node();
            let lexical = JsTsLexicalBindingIndex::build(root, &source);
            let imports = compute_import_binder(&source, &tree);
            let document = module_mutation_facts::extract(root, &source, &lexical, &imports);
            assert_eq!(document.coverage, module_mutation_facts::Coverage::Complete);
            assert!(
                (400..=405).contains(&document.paths.len()),
                "the 401 access prefixes are shared"
            );
            assert_eq!(
                module_mutation_facts::fold_nested(&document, "child_process")
                    .writes
                    .mutation("execSync")
                    .is_some(),
                refused,
            );
        }
    }

    #[test]
    #[hardwon("#17736: type arguments fabricated a runtime namespace import")]
    fn module_member_runtime_import_provenance() {
        for (source, expected) in [
            ("import * as forge from 'node-forge'; forge.pki.f();", true),
            ("import forge from 'node-forge'; forge.pki.f();", true),
            (
                "import type * as forge from 'node-forge'; forge.pki.f();",
                false,
            ),
            ("const forge = require('node-forge'); forge.pki.f();", true),
            (
                "const require = globalThis.fixtureLoader; const forge = require('node-forge'); forge.pki.f();",
                false,
            ),
            (
                "import * as real from 'node-forge'; const forge = factory<typeof real>(); forge.pki.f();",
                false,
            ),
        ] {
            let tree = parse_typescript(source);
            let binder = compute_import_binder(source, &tree);
            let start = source.rfind("forge.pki.f()").unwrap();
            let JsTsImportBindingResolution::Exact(event) = binder.binding_at("forge", start)
            else {
                panic!("expected exact binder: {source}");
            };
            assert_eq!(
                is_runtime_namespace_import(
                    tree.root_node(),
                    source,
                    event,
                    binder.lexical_bindings().unwrap()
                ),
                expected,
                "{source}"
            );
            assert_eq!(
                nested_module_call_root(
                    tree.root_node(),
                    source,
                    start,
                    start + "forge.pki.f()".len(),
                    &binder
                )
                .is_some(),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#18108: repeated CommonJS binding proofs must bound shape work")]
    fn commonjs_binding_shape_limits_are_inclusive() {
        for size in [MAX_COMMONJS_BINDING_SHAPE, MAX_COMMONJS_BINDING_SHAPE + 1] {
            let fields = (0..size)
                .map(|i| format!("f{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let source = format!("const {{ {fields} }} = require('pkg'); f0();");
            let tree = parse_javascript(&source);
            let root = tree.root_node();
            let decl =
                first_named_descendant_of_kind_inclusive(root, "variable_declarator").unwrap();
            let binder = pattern_binder_identifiers(decl.child_by_field_name("name").unwrap())[0];
            let byte = source.rfind("f0()").unwrap();
            let call_name = root
                .named_descendant_for_byte_range(byte, byte + 2)
                .unwrap();
            let lexical = JsTsLexicalBindingIndex::build(root, &source);
            assert_eq!(
                exact_commonjs_binding(root, &source, &lexical, binder, call_name),
                size == MAX_COMMONJS_BINDING_SHAPE,
                "pattern size {size}"
            );

            let source = format!("const m = require('pkg'){}; m.f();", ".p".repeat(size));
            let tree = parse_javascript(&source);
            let root = tree.root_node();
            let decl =
                first_named_descendant_of_kind_inclusive(root, "variable_declarator").unwrap();
            let binder = decl.child_by_field_name("name").unwrap();
            let byte = source.rfind("m.f()").unwrap();
            let call_name = root
                .named_descendant_for_byte_range(byte, byte + 1)
                .unwrap();
            let lexical = JsTsLexicalBindingIndex::build(root, &source);
            assert_eq!(
                exact_commonjs_binding(root, &source, &lexical, binder, call_name),
                size == MAX_COMMONJS_BINDING_SHAPE,
                "member depth {size}"
            );
        }
    }

    #[test]
    #[hardwon("#18108: require stability scan must charge the shared traversal budget")]
    fn commonjs_stability_scan_refuses_on_shared_budget_exhaustion() {
        let source = "const m = require('node-forge'); m.pki.f();";
        let tree = parse_javascript(source);
        let mut full = JsTsRuntimeTraversalBudget::unbounded();
        let (bindings, complete) =
            JsTsLexicalBindingIndex::build_bounded(tree.root_node(), source, &mut full);
        assert!(complete);
        assert!(!bindings.implicit_require_may_rebind());
        let mut limited = JsTsRuntimeTraversalBudget {
            nodes: NodeBudget::new(full.nodes.visited() - 1),
            facts_truncated: false,
        };
        let (bindings, complete) =
            JsTsLexicalBindingIndex::build_bounded(tree.root_node(), source, &mut limited);
        assert!(!complete);
        assert!(limited.nodes.exhausted());
        assert!(bindings.implicit_require_may_rebind());

        let target_source = "({ a: [other, require] } = input);";
        let target_tree = parse_javascript(target_source);
        let assignment = first_named_descendant_of_kind_inclusive(
            target_tree.root_node(),
            "assignment_expression",
        )
        .unwrap();
        let target = assignment.child_by_field_name("left").unwrap();
        let mut limited = JsTsRuntimeTraversalBudget {
            nodes: NodeBudget::new(1),
            facts_truncated: false,
        };
        assert!(write_target_binder_identifiers_with(target, &mut || limited.visit()).is_none());
        assert!(limited.nodes.exhausted());
    }

    #[test]
    #[hardwon(
        "#17736+#18108: import-equals requires runtime namespace provenance and a stable loader"
    )]
    fn module_member_runtime_import_equals_provenance() {
        let source = "import forge = require('node-forge'); forge.pki.f();";
        let tree = parse_typescript(source);
        let clause =
            first_named_descendant_of_kind_inclusive(tree.root_node(), "import_require_clause")
                .unwrap();
        let mut cursor = clause.walk();
        let name = clause
            .named_children(&mut cursor)
            .find(|node| node.kind() == "identifier")
            .unwrap();
        let require_source = "const forge = require('node-forge'); forge.pki.f();";
        let require_tree = parse_typescript(require_source);
        let binder = compute_import_binder(require_source, &require_tree);
        let JsTsImportBindingResolution::Exact(event) =
            binder.binding_at("forge", require_source.rfind("forge.pki").unwrap())
        else {
            panic!("expected require binder");
        };
        let mut event = event.clone();
        event.provenance.declaration_range = node_source_range(name);
        assert!(is_runtime_namespace_import(
            tree.root_node(),
            source,
            &event,
            binder.lexical_bindings().unwrap(),
        ));
        // #18108: import-equals reads the implicit CommonJS loader too.
        let reassigned = "import forge = require('node-forge'); require = loader; forge.pki.f();";
        let reassigned_tree = parse_typescript(reassigned);
        let reassigned_lexical =
            JsTsLexicalBindingIndex::build(reassigned_tree.root_node(), reassigned);
        assert!(!is_runtime_namespace_import(
            reassigned_tree.root_node(),
            reassigned,
            &event,
            &reassigned_lexical
        ));
    }

    #[test]
    #[hardwon("#17736: chained modeled calls skipped the nested module mutation key")]
    fn module_member_chained_call_stays_open() {
        let source = "const forge = require('node-forge'); forge.pki.make().run(); forge.pki.make(); forge.make().run();";
        let tree = parse_javascript(source);
        let binder = compute_import_binder(source, &tree);
        for (call, expected) in [
            ("forge.pki.make().run()", None),
            (
                "forge.pki.make()",
                Some(Some(("node-forge".to_owned(), "pki".to_owned()))),
            ),
            ("forge.make().run()", Some(None)),
        ] {
            let start = source.rfind(call).unwrap();
            assert_eq!(
                nested_module_call_root(
                    tree.root_node(),
                    source,
                    start,
                    start + call.len(),
                    &binder
                ),
                expected,
                "{call}"
            );
        }
    }

    #[test]
    #[hardwon("#17736: alias escape refusal depended on hash iteration order")]
    fn module_member_alias_escape_chooses_earliest_location() {
        let source = "const a = require('child_process'); const b = require('child_process'); const {...one} = a; const {...two} = b;";
        let tree = parse_javascript(source);
        let expected = source.find("{...one}").unwrap();
        for _ in 0..20 {
            let writes =
                JsTsModuleMemberWrites::collect_nested(tree.root_node(), source, "child_process");
            let Some(JsTsModuleMemberMutation::Escape(range)) = writes.mutation("execSync") else {
                panic!("expected escape");
            };
            assert_eq!(range.start_byte, expected);
        }
    }

    #[test]
    #[hardwon("#17736: escaped destructuring keys hid namespace alias mutations")]
    fn module_member_escaped_destructuring_keys_fail_closed() {
        for source in [
            r#"const cp = require('child_process'); const {\u0065xecSync: run} = cp; run.f = fake;"#,
            r#"const cp = require('child_process'); const {'\u0065xecSync': run} = cp; run.f = fake;"#,
            r#"const {'\u0065xecSync': run} = require('child_process'); run.f = fake;"#,
            r#"const {42: run} = require('child_process'); run.f = fake;"#,
            r#"const cp = require('child_process'); const {[key]: run} = cp; run.f = fake;"#,
        ] {
            assert_module_member_mutation(source, false);
        }
        assert_module_member_mutation(
            r#"const cp = require('child_process'); const {'execSync': run} = cp; run();"#,
            true,
        );
    }

    #[test]
    #[hardwon("#17736: escaped alias binders and references bypassed namespace mutation tracking")]
    fn module_member_escaped_aliases_fail_closed() {
        for source in [
            r#"const cp = require('child_process'); const {execSync: \u0072un} = cp; run.f = fake;"#,
            r#"const cp = require('child_process'); const {execSync: run} = cp; \u0072un.f = fake;"#,
            r#"const cp = require('child_process'); const {f} = cp.\u0065xecSync; f();"#,
            r#"const cp = require('child_process'); const {f} = cp['\u0065xecSync']; f();"#,
        ] {
            assert_module_member_mutation(source, false);
        }
        let source = r#"import cp = require('child_process'); const {execSync: run} = cp; \u0072un.f = fake;"#;
        let tree = parse_typescript(source);
        assert!(
            JsTsModuleMemberWrites::collect_nested(tree.root_node(), source, "child_process")
                .mutation("execSync")
                .is_some()
        );
    }

    #[test]
    #[hardwon("#17736: same-named scoped aliases made mutation lookup quadratic")]
    fn module_member_many_scoped_aliases() {
        let source = format!(
            "const cp = require('child_process'); {}",
            (0..600)
                .map(|n| format!("function f{n}() {{ const {{execSync: run}} = cp; run(); }}"))
                .collect::<String>()
        );
        assert_module_member_mutation(&source, true);
    }

    #[test]
    #[hardwon("#17736: exported destructured namespace aliases escaped the mutation census")]
    fn module_member_exported_alias_poisoned() {
        for source in [
            "const cp = require('child_process'); export const {execSync} = cp;",
            "export const {execSync} = require('child_process');",
            "const cp = require('child_process'); export const {f} = cp.execSync;",
            "const {execSync} = require('child_process'); export {execSync};",
            "const {execSync: run} = require('child_process'); export {run as action};",
            "const {execSync} = require('child_process'); module.exports = execSync;",
            "const {execSync} = require('child_process'); exports.run = execSync;",
            "const {execSync} = require('child_process'); module.exports = {execSync};",
        ] {
            assert_module_member_mutation(source, false);
        }
    }

    #[test]
    #[hardwon("#17736: import-equals destructuring escaped alias tracking")]
    fn module_member_import_equals_destructuring_fails_closed() {
        let source = r#"import cp = require("child_process"); const {execSync} = cp; execSync.f = fake; cp.execSync();"#;
        let tree = parse_typescript(source);
        assert!(
            JsTsModuleMemberWrites::collect_nested(tree.root_node(), source, "child_process")
                .mutation("execSync")
                .is_some()
        );
    }

    #[test]
    #[hardwon("#3406: TypeScript import-equals mutation escaped the member proof")]
    fn module_member_mutation_tracks_typescript_import_equals_requires() {
        for (source, free) in [
            (
                r#"import cp = require("child_process");
cp.execSync("ls");
"#,
                true,
            ),
            (
                r#"import cp = require("child_process");
cp.execSync = fake;
"#,
                false,
            ),
        ] {
            let tree = parse_typescript(source);
            assert_eq!(
                module_member_is_mutation_free(
                    tree.root_node(),
                    source,
                    "child_process",
                    "execSync"
                ),
                free,
                "{source}"
            );
        }
    }

    #[test]
    fn runtime_reads_extract_static_js_accesses_and_full_ranges() {
        let source = "const value = process.env.DFB_INPUT; const arg = process.argv[2];";
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 32);

        assert!(facts.complete);
        assert!(facts.writes.is_empty());
        assert_eq!(facts.reads.len(), 2, "{facts:#?}");
        let env = facts
            .reads
            .iter()
            .find(|read| read.container == "env")
            .expect("env read");
        assert_eq!(env.container, "env");
        assert_eq!(
            env.access,
            JsTsRuntimeAccessKey::Property("DFB_INPUT".into())
        );
        assert_eq!(
            &source[env.range.start_byte..env.range.end_byte],
            "process.env.DFB_INPUT"
        );
        let argv = facts
            .reads
            .iter()
            .find(|read| read.root_name == "process")
            .expect("argv read");
        assert_eq!(argv.container, "argv");
        assert_eq!(argv.access, JsTsRuntimeAccessKey::Index(2));
        assert_eq!(
            &source[argv.range.start_byte..argv.range.end_byte],
            "process.argv[2]"
        );
    }

    #[test]
    fn runtime_reads_retain_dynamic_and_unsupported_keys() {
        let source = "const key = input; process.env[key]; process.argv[i]; process.argv[\"2\"]; process.argv[1 + 1];";
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 32);
        let accesses: Vec<_> = facts.reads.iter().map(|read| read.access.clone()).collect();
        assert!(
            accesses.contains(&JsTsRuntimeAccessKey::Dynamic),
            "{facts:#?}"
        );
        assert!(
            accesses.contains(&JsTsRuntimeAccessKey::Unsupported),
            "{facts:#?}"
        );
        assert_eq!(
            accesses
                .iter()
                .filter(|key| **key == JsTsRuntimeAccessKey::Index(2))
                .count(),
            0
        );
    }

    #[test]
    fn runtime_reads_use_container_anchor_for_static_subscript_properties() {
        let source = "process.env['CONFIG_TOKEN']; process.env.REMOTE_DIRECTORY; \
                      process['env']['CONFIG_TOKEN']; process['env'].REMOTE_DIRECTORY;";
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 32);
        let bracket = facts
            .reads
            .iter()
            .find(|read| {
                read.access == JsTsRuntimeAccessKey::Property("CONFIG_TOKEN".into())
                    && &source[read.range.start_byte..read.range.end_byte]
                        == "process.env['CONFIG_TOKEN']"
            })
            .expect("bracket property read");
        assert_eq!(
            &source[bracket.range.start_byte..bracket.range.end_byte],
            "process.env['CONFIG_TOKEN']"
        );
        assert_eq!(
            &source[bracket.candidate_anchor.start_byte..bracket.candidate_anchor.end_byte],
            "process.env"
        );
        let dot = facts
            .reads
            .iter()
            .find(|read| read.access == JsTsRuntimeAccessKey::Property("REMOTE_DIRECTORY".into()))
            .expect("dot property read");
        assert_eq!(dot.candidate_anchor, dot.range);
        let computed = facts
            .reads
            .iter()
            .find(|read| {
                read.access == JsTsRuntimeAccessKey::Property("CONFIG_TOKEN".into())
                    && &source[read.range.start_byte..read.range.end_byte]
                        == "process['env']['CONFIG_TOKEN']"
            })
            .expect("computed-container property read");
        assert_eq!(
            &source[computed.candidate_anchor.start_byte..computed.candidate_anchor.end_byte],
            "process"
        );
        let computed_member = facts
            .reads
            .iter()
            .find(|read| {
                read.access == JsTsRuntimeAccessKey::Property("REMOTE_DIRECTORY".into())
                    && &source[read.range.start_byte..read.range.end_byte]
                        == "process['env'].REMOTE_DIRECTORY"
            })
            .expect("computed-container member read");
        assert_eq!(computed_member.candidate_anchor, computed_member.range);
    }

    #[test]
    #[hardwon("#19508: undecodable binders hid runtime reads and writes")]
    fn runtime_undecodable_binder_preserves_unknown_reads_and_writes() {
        use brokk_bifrost_core::analyzer::language_knowledge::{
            RuntimeReadFacts, RuntimeRootResolution,
        };
        for parse in [parse_javascript as fn(&str) -> _, parse_typescript] {
            let source = r"function f(\u{110000}) { process.env.KEY = 1; return process.env.KEY; }";
            let tree = parse(source);
            let facts: RuntimeReadFacts =
                extract_js_ts_runtime_reads(tree.root_node(), source, 32).into();
            assert!(
                facts.reads.iter().any(|read| read.range.start_byte
                    == source.rfind("process.env.KEY").unwrap()
                    && read.lexical_resolution == RuntimeRootResolution::Unknown),
                "{facts:?}"
            );
            assert!(
                facts.writes.iter().any(|root| root == "process"),
                "{facts:?}"
            );

            for (source, expected) in [
                (
                    "function f() { const process = {}; return process.env.KEY; }",
                    RuntimeRootResolution::LexicallyBound,
                ),
                (
                    "function f() { return process.env.KEY; }",
                    RuntimeRootResolution::UnboundGlobal,
                ),
            ] {
                let tree = parse(source);
                let facts: RuntimeReadFacts =
                    extract_js_ts_runtime_reads(tree.root_node(), source, 32).into();
                assert!(
                    facts
                        .reads
                        .iter()
                        .any(|read| read.lexical_resolution == expected),
                    "{facts:?}"
                );
            }
        }
    }

    #[test]
    fn runtime_reads_exclude_shadowed_roots_but_keep_global_writes() {
        let source = r#"
function shadow(process) { return process.env.DFB_INPUT; }
process = fake;
process.env.DFB_INPUT;
"#;
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 32);
        let shadow = facts
            .reads
            .iter()
            .find(|read| read.execution != JsTsRuntimeExecutionContext::Program)
            .expect("shadowed read");
        assert_eq!(
            shadow.lexical_resolution,
            JsTsRuntimeRootResolution::LexicallyBound
        );
        let global = facts
            .reads
            .iter()
            .find(|read| read.execution == JsTsRuntimeExecutionContext::Program)
            .expect("global read");
        assert_eq!(
            global.lexical_resolution,
            JsTsRuntimeRootResolution::UnboundGlobal
        );
        // The top-level scope holds a known write and no unknown effects of
        // its own; hazards inside the shadowed function no longer leak into
        // the global read's evidence (#3329).
        assert_eq!(global.mutation, JsTsRuntimeMutationEvidence::KnownWrite);
        assert!(facts.writes.iter().any(|write| {
            write.root_name == "process"
                && write.target == JsTsRuntimeWriteTarget::Root
                && write.lexical_resolution == JsTsRuntimeRootResolution::UnboundGlobal
        }));
        assert_eq!(
            facts.accessor_coverage,
            JsTsRuntimeAccessorCoverage::UnknownAccessorEffects
        );
    }

    #[test]
    fn runtime_writes_cover_destructuring_update_iteration_delete_and_aliases() {
        let source = r#"
({ env: process.env } = source);
({ process } = source);
process.env.DFB_INPUT++;
for (process.argv[2] of values) {}
delete process.env.DFB_INPUT;
globalThis.process.env.DFB_INPUT = value;
const host = globalThis;
host.process.argv[2] = value;
"#;
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 64);

        assert!(
            facts.writes.iter().any(|write| {
                write.target == JsTsRuntimeWriteTarget::Destructuring
                    && write.container.as_deref() == Some("env")
            }),
            "{facts:#?}"
        );
        assert!(
            facts.writes.iter().any(|write| {
                write.target == JsTsRuntimeWriteTarget::Destructuring
                    && write.container.is_none()
                    && write.root_name == "process"
            }),
            "{facts:#?}"
        );
        assert!(
            facts.writes.iter().any(|write| {
                write.target == JsTsRuntimeWriteTarget::Update
                    && write.access == Some(JsTsRuntimeAccessKey::Property("DFB_INPUT".into()))
            }),
            "{facts:#?}"
        );
        assert!(
            facts.writes.iter().any(|write| {
                write.target == JsTsRuntimeWriteTarget::ForInOf
                    && write.access == Some(JsTsRuntimeAccessKey::Index(2))
            }),
            "{facts:#?}"
        );
        assert!(
            facts.writes.iter().any(|write| {
                write.target == JsTsRuntimeWriteTarget::Delete
                    && write.access == Some(JsTsRuntimeAccessKey::Property("DFB_INPUT".into()))
            }),
            "{facts:#?}"
        );
        assert!(
            facts
                .writes
                .iter()
                .filter(|write| {
                    write.root_name == "process"
                        && write.container.is_some()
                        && write.lexical_resolution != JsTsRuntimeRootResolution::LexicallyBound
                })
                .count()
                >= 3,
            "{facts:#?}"
        );
    }

    #[test]
    fn runtime_reads_track_global_this_process_alias_and_nested_shadow() {
        let source = r#"
const host = globalThis;
host.process.env.DFB_INPUT;
        function nested(host) { host.process.env.DFB_INPUT; }
"#;
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 32);
        let direct = facts
            .reads
            .iter()
            .find(|read| read.execution == JsTsRuntimeExecutionContext::Program)
            .expect("direct alias read");
        assert_eq!(direct.root_name, "process");
        assert_eq!(
            direct.lexical_resolution,
            JsTsRuntimeRootResolution::ProvenGlobalAlias
        );
        let nested = facts
            .reads
            .iter()
            .find(|read| read.execution != JsTsRuntimeExecutionContext::Program)
            .expect("nested read");
        assert_eq!(
            nested.lexical_resolution,
            JsTsRuntimeRootResolution::LexicallyBound
        );
    }

    #[test]
    fn runtime_reads_work_in_typescript_and_tsx() {
        let ts = "const x: string | undefined = process.env.DFB_INPUT; process.argv[2];";
        let facts = extract_js_ts_runtime_reads(parse_typescript(ts).root_node(), ts, 32);
        assert_eq!(facts.reads.len(), 2, "{facts:#?}");
        let tsx = "function View() { const x = process.env.DFB_INPUT; return <div>{x}</div>; }";
        let facts = extract_js_ts_runtime_reads(parse_tsx(tsx).root_node(), tsx, 32);
        assert_eq!(facts.reads.len(), 1, "{facts:#?}");
        assert_eq!(
            facts.reads[0].access,
            JsTsRuntimeAccessKey::Property("DFB_INPUT".into())
        );
    }

    #[test]
    fn runtime_read_top_level_effects_stay_in_their_own_scope() {
        // A top-level external call before a top-level read poisons it but not
        // a read inside a function, and a write anywhere still poisons every
        // read.
        let source = r#"
external();
const top = process.env.TOP_KEY;
function read() {
  return process.env.FN_KEY;
}
"#;
        let tree = parse_javascript(source);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 64);
        assert!(facts.complete, "{facts:#?}");
        let top = facts
            .reads
            .iter()
            .find(|read| read.access == JsTsRuntimeAccessKey::Property("TOP_KEY".into()))
            .expect("the top-level read is extracted");
        assert_eq!(top.mutation, JsTsRuntimeMutationEvidence::UnknownEffects);
        assert_eq!(top.execution, JsTsRuntimeExecutionContext::Program);
        let nested = facts
            .reads
            .iter()
            .find(|read| read.access == JsTsRuntimeAccessKey::Property("FN_KEY".into()))
            .expect("the function read is extracted");
        assert_eq!(
            nested.mutation,
            JsTsRuntimeMutationEvidence::NoKnownWrite,
            "{facts:#?}"
        );

        let written = r#"
process.env.TOP_KEY = "dirty";
function read() {
  return process.env.FN_KEY;
}
"#;
        let tree = parse_javascript(written);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), written, 64);
        assert!(!facts.writes.is_empty());
        assert!(
            facts.reads.iter().all(|read| {
                read.mutation == JsTsRuntimeMutationEvidence::KnownWrite
                    || read.mutation == JsTsRuntimeMutationEvidence::KnownWriteAndUnknownEffects
            }),
            "a module-wide write poisons every scope: {facts:#?}"
        );
    }

    #[test]
    fn runtime_effect_coverage_exposes_closed_local_calls_but_rejects_external_calls() {
        let closed = "function sink(value) { return value; } sink(process.env.DFB_INPUT);";
        assert_eq!(
            js_ts_runtime_effect_coverage(parse_javascript(closed).root_node(), closed),
            JsTsRuntimeEffectCoverage::ClosedLocalCalls
        );
        let open = "sink(process.env.DFB_INPUT);";
        assert_eq!(
            js_ts_runtime_effect_coverage(parse_javascript(open).root_node(), open),
            JsTsRuntimeEffectCoverage::Unknown
        );
    }

    #[test]
    fn runtime_declaration_exports_keep_the_module_scope_closed() {
        // A declaration export introduces no evaluation of its own: the
        // exported function body belongs to its own scope, so a module-scope
        // read beside it stays exact. Re-exports and `export default
        // <expression>` still run code this module does not contain.
        let declared =
            "const read = process.env.DFB_INPUT;\nexport function helper() { return 1; }\n";
        let tree = parse_javascript(declared);
        let facts = extract_js_ts_runtime_reads(tree.root_node(), declared, 64);
        assert!(facts.complete, "{facts:#?}");
        assert_eq!(
            facts.effect_coverage,
            JsTsRuntimeEffectCoverage::ClosedLocalCalls,
            "{facts:#?}"
        );
        let read = facts
            .reads
            .iter()
            .find(|read| read.access == JsTsRuntimeAccessKey::Property("DFB_INPUT".into()))
            .expect("the module-scope read is extracted");
        assert_eq!(read.mutation, JsTsRuntimeMutationEvidence::NoKnownWrite);
        assert_eq!(read.execution, JsTsRuntimeExecutionContext::Program);

        for source in [
            "const read = process.env.DFB_INPUT;\nexport { helper } from \"./helper\";\n",
            "const read = process.env.DFB_INPUT;\nexport default helper();\n",
        ] {
            let tree = parse_javascript(source);
            let facts = extract_js_ts_runtime_reads(tree.root_node(), source, 64);
            assert_eq!(
                facts.effect_coverage,
                JsTsRuntimeEffectCoverage::Unknown,
                "{facts:#?}"
            );
            let read = facts
                .reads
                .iter()
                .find(|read| read.access == JsTsRuntimeAccessKey::Property("DFB_INPUT".into()))
                .expect("the module-scope read is extracted");
            assert_eq!(
                read.mutation,
                JsTsRuntimeMutationEvidence::UnknownEffects,
                "{facts:#?}"
            );
        }
    }

    #[test]
    fn duplicate_static_imports_are_projected_once_but_remain_ambiguous() {
        let source = r#"
import { relay } from "./same";
import { relay } from "./same";
relay();
"#;
        let tree = parse_javascript(source);
        let imports = compute_import_binder(source, &tree);
        let use_byte = source.rfind("relay();").expect("relay use");

        assert_eq!(imports.bindings_for("relay").count(), 1);
        assert_eq!(imports.provenance_bindings["relay"].len(), 2);
        assert!(!imports.has_competing_static_imports("relay"));
        assert!(!imports.was_truncated("relay"));
        assert_eq!(
            imports.binding_at("relay", use_byte),
            JsTsImportBindingResolution::Ambiguous
        );
    }

    #[test]
    fn distinct_static_imports_fill_then_exceed_the_candidate_capacity() {
        let mut source = String::new();
        for index in 0..MAX_STATIC_IMPORT_BINDINGS_PER_NAME {
            source.push_str(&format!("import {{ relay }} from \"./module-{index}\";\n"));
        }
        source.push_str("relay();\n");
        let tree = parse_javascript(&source);
        let imports = compute_import_binder(&source, &tree);
        let use_byte = source.rfind("relay();").expect("relay use");

        assert_eq!(
            imports.bindings_for("relay").count(),
            MAX_STATIC_IMPORT_BINDINGS_PER_NAME
        );
        assert_eq!(
            imports.provenance_bindings["relay"].len(),
            MAX_IMPORT_BINDING_RECORDS_PER_NAME
        );
        assert!(!imports.was_truncated("relay"));
        assert_eq!(
            imports.binding_at("relay", use_byte),
            JsTsImportBindingResolution::Ambiguous
        );

        let mut overflow_source = String::new();
        for index in 0..=MAX_STATIC_IMPORT_BINDINGS_PER_NAME {
            overflow_source.push_str(&format!(
                "import {{ relay }} from \"./overflow-module-{index}\";\n"
            ));
        }
        overflow_source.push_str("relay();\n");
        let overflow_tree = parse_javascript(&overflow_source);
        let overflow_imports = compute_import_binder(&overflow_source, &overflow_tree);
        let overflow_use_byte = overflow_source.rfind("relay();").expect("relay use");

        assert_eq!(
            overflow_imports.bindings_for("relay").count(),
            MAX_STATIC_IMPORT_BINDINGS_PER_NAME
        );
        assert_eq!(
            overflow_imports.provenance_bindings["relay"].len(),
            MAX_IMPORT_BINDING_RECORDS_PER_NAME
        );
        assert!(overflow_imports.was_truncated("relay"));
        assert_eq!(
            overflow_imports.binding_at("relay", overflow_use_byte),
            JsTsImportBindingResolution::Truncated
        );
    }

    #[test]
    fn duplicate_static_import_records_exhaust_the_raw_budget() {
        let mut source = String::new();
        for _ in 0..MAX_IMPORT_BINDING_RECORDS_PER_NAME {
            source.push_str("import { relay } from \"./same\";\n");
        }
        source.push_str("import { relay } from \"./overflow\";\n");
        source.push_str("relay();\n");
        let tree = parse_javascript(&source);
        let imports = compute_import_binder(&source, &tree);
        let use_byte = source.rfind("relay();").expect("relay use");

        assert_eq!(imports.bindings_for("relay").count(), 1);
        assert_eq!(
            imports.provenance_bindings["relay"].len(),
            MAX_IMPORT_BINDING_RECORDS_PER_NAME
        );
        assert!(imports.was_truncated("relay"));
        assert_eq!(
            imports.binding_at("relay", use_byte),
            JsTsImportBindingResolution::Truncated
        );
    }

    #[test]
    fn admitted_property_node_matches_live_query_receiver() {
        for (source, declaration, member) in [
            (
                "const Tools = { parse(value) { return value; } };",
                "parse(value) { return value; }",
                "parse",
            ),
            ("const Tools = { key: 1 };", "key: 1", "key"),
            ("const Tools = { key };", "key", "key"),
            ("Tools.Inner.key = 1;", "Tools.Inner.key = 1", "key"),
        ] {
            let tree = parse_javascript(source);
            let node = find_node(tree.root_node(), source, declaration);
            let (receiver, property) =
                direct_property_definition(node, source).expect("admitted property");
            let range = Range {
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                start_line: 0,
                end_line: 0,
            };
            let queried = direct_property_definitions(tree.root_node(), source, &[range], member);
            assert_eq!(queried.len(), 1);
            assert_eq!(queried[0].receiver, receiver);
            assert_eq!(queried[0].property_range.start_byte, property.start_byte());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "88df6b734434: object method shorthand was missing from direct property definitions"
    )]
    fn direct_property_definitions_include_object_method_shorthand() {
        let source = "const Tools = { parse(value) { return value; } };";
        let tree = parse_javascript(source);
        let method = find_node(tree.root_node(), source, "parse(value) { return value; }");
        let name = method.child_by_field_name("name").expect("method name");
        let target_range = Range {
            start_byte: name.start_byte(),
            end_byte: name.end_byte(),
            start_line: name.start_position().row,
            end_line: name.end_position().row,
        };

        let definitions =
            direct_property_definitions(tree.root_node(), source, &[target_range], "parse");

        assert_eq!(definitions.len(), 1, "{definitions:#?}");
        assert_eq!(slice(definitions[0].receiver.root, source), "Tools");
        assert!(definitions[0].receiver.members.is_empty());
        assert_eq!(definitions[0].property_range, target_range);
    }

    #[test]
    fn static_property_name_resolves_structural_name_nodes() {
        let source = r#"class Box { #private; ["computed"]() {} }
task.finish(); task["literal"]();"#;
        let tree = parse_javascript(source);

        let private_field = find_node(tree.root_node(), source, "#private");
        let private_name = private_field.named_child(0).expect("private field name");
        let (private_node, private_value) =
            static_property_name(private_name, source).expect("private name");
        assert_eq!(private_node.id(), private_name.id());
        assert_eq!(private_value, "#private");

        let ordinary_name = find_node(tree.root_node(), source, "finish");
        let (ordinary_node, ordinary_value) =
            static_property_name(ordinary_name, source).expect("ordinary name");
        assert_eq!(ordinary_node.id(), ordinary_name.id());
        assert_eq!(ordinary_value, "finish");

        let computed_name = find_node(tree.root_node(), source, "[\"computed\"]");
        let (computed_node, computed_value) =
            static_property_name(computed_name, source).expect("computed name");
        assert_eq!(slice(computed_node, source), "computed");
        assert_eq!(computed_value, "computed");

        let literal_name = find_node(tree.root_node(), source, "\"literal\"");
        let (literal_node, literal_value) =
            static_property_name(literal_name, source).expect("literal name");
        assert_eq!(slice(literal_node, source), "literal");
        assert_eq!(literal_value, "literal");
    }

    #[test]
    fn static_property_name_rejects_dynamic_and_ambiguous_nodes() {
        let source = r#"class Box { [dynamic]() {} ["left" + "right"]() {} ["one", "two"]() {} }
task[dynamic](); task["fi\nish"]();"#;
        let tree = parse_javascript(source);

        let dynamic = find_node(tree.root_node(), source, "[dynamic]");
        assert!(static_property_name(dynamic, source).is_none());

        let expression = find_node(tree.root_node(), source, "[\"left\" + \"right\"]");
        assert!(static_property_name(expression, source).is_none());

        let multiple = find_node(tree.root_node(), source, "[\"one\", \"two\"]");
        assert!(static_property_name(multiple, source).is_none());

        let escaped = find_node(tree.root_node(), source, "\"fi\\nish\"");
        assert!(static_property_name(escaped, source).is_none());
    }

    #[test]
    fn static_member_property_accepts_only_literal_computed_names() {
        let source = r#"task["finish"](); task[name](); task["fi\nish"]();"#;
        let tree = parse_javascript(source);
        let literal = find_node(tree.root_node(), source, r#"task["finish"]"#);
        let dynamic = find_node(tree.root_node(), source, "task[name]");
        let escaped = find_node(tree.root_node(), source, r#"task["fi\nish"]"#);

        let (name_node, name) =
            static_member_property(literal, source).expect("literal property name");
        assert_eq!(name, "finish");
        assert_eq!(slice(name_node, source), "finish");
        let receiver = static_member_receiver(literal, source).expect("literal member receiver");
        assert_eq!(slice(receiver.root, source), "task");
        assert_eq!(receiver.members, vec![name_node]);
        assert!(static_member_property(dynamic, source).is_none());
        assert!(static_member_property(escaped, source).is_none());
    }

    #[test]
    fn static_member_property_accepts_a_terminal_private_name() {
        let source = "this.#value;";
        let tree = parse_javascript(source);
        let member = find_node(tree.root_node(), source, "this.#value");

        let (name_node, name) =
            static_member_property(member, source).expect("private property name");
        assert_eq!(name, "#value");
        assert_eq!(slice(name_node, source), "#value");
        assert!(static_member_receiver(member, source).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "224d16abca2b: for-of and single-parameter arrow bindings were missed"
    )]
    fn lexical_binding_index_tracks_for_of_and_single_arrow_parameters() {
        let source = r#"
function render(tasks) {
  for (const task of tasks) {
    consume(task.status);
  }
  return tasks.filter(task => task.status);
}
"#;
        let tree = parse_javascript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let for_of_use = source.find("task.status").expect("for-of task");
        let arrow_use = source.rfind("task.status").expect("arrow task");

        assert!(bindings.is_bound_at("task", for_of_use));
        assert!(bindings.is_bound_at("task", arrow_use));
        assert_ne!(
            bindings.binding_scope_at("task", for_of_use),
            bindings.binding_scope_at("task", arrow_use)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "224d16abca2b: var for-of bindings were scoped to the loop"
    )]
    fn lexical_binding_index_keeps_var_for_of_function_scoped() {
        let source = r#"
function render(tasks) {
  for (var task of tasks) {
    consume(task.status);
  }
  return task.status;
}
"#;
        let tree = parse_javascript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let loop_use = source.find("task.status").expect("loop task");
        let later_use = source.rfind("task.status").expect("later task");

        assert_eq!(
            bindings.binding_scope_at("task", loop_use),
            bindings.binding_scope_at("task", later_use)
        );
    }

    #[test]
    fn lexical_binding_index_tracks_default_imports() {
        let source = "import window from \"./shim.js\";\nwindow.Promise = value;";
        let tree = parse_javascript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let use_byte = source.rfind("window.Promise").expect("window use");

        assert!(bindings.is_program_binding_at("window", use_byte, tree.root_node()));
    }

    #[test]
    fn lexical_binding_index_hoists_var_to_the_function_scope() {
        let source = r#"
function read() {
  const before = typeof Promise;
  var Promise;
  return before;
}
"#;
        let tree = parse_javascript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let use_byte = source.find("Promise;").expect("Promise read");

        assert!(bindings.is_bound_at("Promise", use_byte));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "224d16abca2b: bare for-of targets were misclassified as declarations"
    )]
    fn lexical_binding_index_does_not_declare_bare_for_of_target() {
        let source = "for (task of tasks) { consume(task.status); }";
        let tree = parse_javascript(source);
        let bindings = JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let use_byte = source.find("task.status").expect("task use");

        assert!(!bindings.is_bound_at("task", use_byte));
    }
}

#[derive(Default)]
#[doc(hidden)]
pub struct JsTsModuleMemberWriteMemo {
    document: OnceLock<module_mutation_facts::Document>,
    by_module: std::sync::Mutex<HashMap<String, std::sync::Arc<JsTsModuleMemberWrites>>>,
    nested_by_module: std::sync::Mutex<HashMap<String, std::sync::Arc<JsTsModuleMemberWrites>>>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for JsTsModuleMemberWriteMemo {
    fn retained_bytes(&self) -> usize {
        let values = self
            .by_module
            .lock()
            .expect("module member write memo mutex poisoned");
        let nested = self
            .nested_by_module
            .lock()
            .expect("nested module member write memo mutex poisoned");
        std::mem::size_of::<Self>()
            + self
                .document
                .get()
                .map_or(0, |document| document.retained_heap_bytes())
            + [&*values, &*nested]
                .into_iter()
                .map(|values| {
                    brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                        String,
                        std::sync::Arc<JsTsModuleMemberWrites>,
                    )>(values.capacity())
                        + values
                            .iter()
                            .map(|(name, writes)| {
                                name.retained_bytes()
                                    + 2 * std::mem::size_of::<usize>()
                                    + std::mem::size_of::<JsTsModuleMemberWrites>()
                                    + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                                        String,
                                        Range,
                                    )>(writes.named.capacity())
                                    + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                                        String,
                                        ModuleRefusalOrder,
                                    )>(
                                        writes.named_order.capacity()
                                    )
                                    + writes
                                        .named_order
                                        .keys()
                                        .map(|name| name.retained_bytes())
                                        .sum::<usize>()
                                    + writes
                                        .named
                                        .keys()
                                        .map(|name| name.retained_bytes())
                                        .sum::<usize>()
                            })
                            .sum::<usize>()
                })
                .sum::<usize>()
    }
}

impl JsTsModuleMemberWriteMemo {
    /// This file's writes to `module`'s members, collected on first use.
    ///
    /// One memo belongs to one file, so `root`, `source`, `lexical` and
    /// `imports` must describe that file at every call; the module specifier is
    /// the only thing that varies.
    #[doc(hidden)]
    pub fn writes(
        &self,
        root: tree_sitter::Node<'_>,
        source: &str,
        module: &str,
        lexical: &JsTsLexicalBindingIndex,
        imports: &JsTsImportBinder,
    ) -> std::sync::Arc<JsTsModuleMemberWrites> {
        let mut by_module = self
            .by_module
            .lock()
            .expect("module member write memo mutex poisoned");
        if let Some(writes) = by_module.get(module) {
            return std::sync::Arc::clone(writes);
        }
        let document = self
            .document
            .get_or_init(|| module_mutation_facts::extract(root, source, lexical, imports));
        let writes = std::sync::Arc::new(module_mutation_facts::fold_base(document, module).writes);
        by_module.insert(module.to_owned(), std::sync::Arc::clone(&writes));
        writes
    }
    /// Stronger file-local namespace-value escape evidence for nested calls.
    #[doc(hidden)]
    pub fn nested_writes(
        &self,
        root: Node<'_>,
        source: &str,
        module: &str,
        lexical: &JsTsLexicalBindingIndex,
        imports: &JsTsImportBinder,
    ) -> std::sync::Arc<JsTsModuleMemberWrites> {
        let mut by_module = self
            .nested_by_module
            .lock()
            .expect("nested module member write memo mutex poisoned");
        if let Some(writes) = by_module.get(module) {
            return std::sync::Arc::clone(writes);
        }
        let document = self
            .document
            .get_or_init(|| module_mutation_facts::extract(root, source, lexical, imports));
        let writes =
            std::sync::Arc::new(module_mutation_facts::fold_nested(document, module).writes);
        by_module.insert(module.to_owned(), std::sync::Arc::clone(&writes));
        writes
    }
}
