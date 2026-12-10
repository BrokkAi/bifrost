//! Whole-workspace inverted edge builder for JavaScript / TypeScript.
//!
//! The per-symbol path scans every importer of a symbol once per symbol; this
//! walks each file once and resolves every reference to the callee it names, via
//! the shared [`build_edges`] driver. JS/TS node fqns are bare names (`Anchor`,
//! `AxisDomain.constructor`), so resolving a reference means finding the exported
//! name it binds to:
//!
//! - a bare identifier bound by a named import resolves to the import's *exported*
//!   name; bound by a same-file declaration, to that name;
//! - `ns.member` where `ns` is a namespace import resolves to `member`;
//! - `Class.member` where `Class` is an imported/same-file class resolves to
//!   `Class.member`.
//!
//! Local variables and parameters shadow imports/declarations and are skipped.
//! Default-import and instance-typed-receiver resolution are not handled yet (they
//! need module/default-export and type inference); those references are simply not
//! emitted, mirroring a recall gap rather than a wrong edge.

use super::receiver_analysis::JsTsReceiverFactProvider;
use super::resolver::{
    JsTsUsageIndex, browser_global_property_shape, unbound_browser_global_property,
};
use crate::parse::flow_dialect_blocks_extraction;
use crate::providers::{JsTsSource, with_usage_definitions};
use crate::syntax::{
    JsTsImportBinder, JsTsLexicalBindingIndex, introduces_js_ts_scope, is_declaration_identifier,
    is_object_in_member_expression, is_property_key_in_member,
    lexically_nested_type_declaration_name, nested_type_identifier_parts, slice,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::{TreeWalkAction, walk_tree_iterative};
use brokk_bifrost_core::analyzer::usages::inverted_edges::{
    FileEdgeScanInput, JsTsScopedNodeStatus, NodeKey, PerFileEdges, RelativeImportGap,
    RelativeImportGapKind, UsageNodeKey,
};
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::model::{ExportEntry, ImportKind};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverAnalysisOutcome,
};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

/// Build every JS/TS `caller -> callee` edge in one parse-on-demand pass over the
/// workspace files, using the shared [`build_edges`] driver for all the
/// language-agnostic accounting.
/// The per-file half of the non-scoped inverted scan.
///
/// The parallel fan-out over files -- `build_edge_output` / `parse_and_collect`
/// and the per-callee cap, dedup and merge behind them -- stays in
/// `brokk-bifrost-analysis`, which drives this per file. `declarations_index` is
/// the *dispatching* analyzer (a `MultiAnalyzer` in a mixed workspace) so the
/// file's declaration set is the same one the pre-extraction scan read; `host`
/// is the JS/TS analyzer for `language`.
pub fn scan_file(
    host: &dyn JsTsSource,
    token: QueryToken<'_>,
    declarations_index: &dyn CodeUnitIndex,
    language: Language,
    file: &ProjectFile,
    input: &FileEdgeScanInput<'_>,
) -> PerFileEdges {
    let source = input.source;
    if flow_dialect_blocks_extraction(file, input.root(), source) {
        // A call token error recovery demoted into `ERROR` soup is not a call
        // this file makes; no edge from it is worth having (#1786).
        return PerFileEdges::default();
    }

    // Per-file resolution context: which bare names resolve to which
    // exported name, and which locals are namespace imports.
    let Some(facts) = host.source_facts(file) else {
        return PerFileEdges::default();
    };
    let declarations = declarations_index.declarations(file);
    let (same_file, browser_globals, lexical_bindings) = file_declaration_names(
        declarations_index,
        language,
        &declarations,
        input.root(),
        source,
    );
    let binder = JsTsImportBinder::from_source_facts_with_lexical_bindings(
        &facts.facts,
        &facts.imports,
        &facts.source,
        input.root(),
        lexical_bindings
            .clone()
            .unwrap_or_else(|| JsTsLexicalBindingIndex::build(input.root(), source)),
    );
    let mut named_imports: HashMap<String, String> = HashMap::default();
    let mut namespace_locals: HashSet<String> = HashSet::default();
    for (local, binding) in binder.all_bindings() {
        match binding.kind {
            ImportKind::Named => {
                named_imports.insert(
                    local.to_string(),
                    binding
                        .imported_name
                        .clone()
                        .unwrap_or_else(|| local.to_string()),
                );
            }
            ImportKind::Namespace | ImportKind::CommonJsRequire | ImportKind::Glob => {
                namespace_locals.insert(local.to_string());
            }
            // Default imports need the target module's default-export name.
            ImportKind::Default => {}
        }
    }

    with_usage_definitions(host, token, |definitions| {
        let mut ctx = TsScan {
            host,
            file,
            source,
            import_binder: binder.clone(),
            receiver_provider: JsTsReceiverFactProvider::new(
                host,
                definitions,
                language,
                file,
                source,
                input.root(),
                binder.clone(),
            ),
            named_imports,
            namespace_locals,
            same_file,
            browser_globals,
            lexical_bindings,
            type_shadow_scopes: vec![HashSet::default()],
            input,
            edges: PerFileEdges::default(),
        };
        let mut locals = LocalInferenceEngine::new(LocalInferenceConfig::default());
        scan_node(input.root(), &mut ctx, &mut locals);
        ctx.edges
    })
}

/// The workspace-wide state a scoped scan resolves through, built once before
/// the per-file fan-out.
pub struct ScopedScanPrep {
    declarations: ScopedDeclarations,
    imports_by_file: HashMap<ProjectFile, ScopedImportBindings>,
    /// Whether each requested node is resolvable, ambiguous, or unseedable.
    pub node_status: BTreeMap<UsageNodeKey, JsTsScopedNodeStatus>,
}

/// Build the scoped scan's workspace state: the file+name declaration map, each
/// requested node's status, and the per-file scoped import bindings.
///
/// `declarations_index` must span both dialects -- a scoped edge set merges
/// TypeScript and JavaScript, and a JS file can import a name a TS file
/// declares.
pub fn prepare_scoped_scan(
    declarations_index: &dyn CodeUnitIndex,
    index: &JsTsUsageIndex,
    nodes: &HashSet<UsageNodeKey>,
) -> ScopedScanPrep {
    let declarations = scoped_declarations_by_file_and_name(declarations_index);
    let node_status = scoped_node_status(index, nodes, &declarations);
    let imports_by_file = scoped_import_bindings_by_file(index, &declarations);
    ScopedScanPrep {
        declarations,
        imports_by_file,
        node_status,
    }
}

/// The per-file state a scoped scan needs, derived from the file's own tree.
pub struct ScopedFilePrep {
    imports: ScopedImportBindings,
    same_file: HashMap<String, UsageNodeKey>,
    browser_globals: HashMap<String, UsageNodeKey>,
    lexical_bindings: Option<JsTsLexicalBindingIndex>,
}

/// Derive the per-file scoped scan state for `file` from its parsed tree.
pub fn prepare_scoped_file(
    prep: &ScopedScanPrep,
    declarations_index: &dyn CodeUnitIndex,
    file: &ProjectFile,
    language: Language,
    root: Node<'_>,
    source: &str,
) -> ScopedFilePrep {
    let imports = prep.imports_by_file.get(file).cloned().unwrap_or_default();
    let (same_file, browser_globals, lexical_bindings) =
        scoped_same_file_declarations(declarations_index, file, language, root, source);
    ScopedFilePrep {
        imports,
        same_file,
        browser_globals,
        lexical_bindings,
    }
}

/// The per-file half of the scoped inverted scan. As with [`scan_file`], the
/// fan-out stays on the analysis side.
#[allow(clippy::too_many_arguments)]
pub fn scan_scoped_file(
    host: &dyn JsTsSource,
    token: QueryToken<'_>,
    index: &JsTsUsageIndex,
    prep: &ScopedScanPrep,
    file_prep: ScopedFilePrep,
    language: Language,
    file: &ProjectFile,
    input: &FileEdgeScanInput<'_, UsageNodeKey>,
) -> PerFileEdges<UsageNodeKey> {
    if flow_dialect_blocks_extraction(file, input.root(), input.source) {
        return PerFileEdges::default();
    }
    let receiver_binder = index
        .binders_by_file
        .get(file)
        .cloned()
        .unwrap_or_default()
        .with_lexical_bindings(
            input.root(),
            file_prep
                .lexical_bindings
                .clone()
                .unwrap_or_else(|| JsTsLexicalBindingIndex::build(input.root(), input.source)),
        );
    with_usage_definitions(host, token, |definitions| {
        let mut ctx = ScopedTsScan {
            host,
            file,
            source: input.source,
            import_binder: receiver_binder.clone(),
            receiver_provider: JsTsReceiverFactProvider::new(
                host,
                definitions,
                language,
                file,
                input.source,
                input.root(),
                receiver_binder,
            ),
            index,
            declarations: &prep.declarations,
            imports: file_prep.imports,
            same_file: file_prep.same_file,
            browser_globals: file_prep.browser_globals,
            lexical_bindings: file_prep.lexical_bindings,
            type_shadow_scopes: vec![HashSet::default()],
            private_names: None,
            input,
            edges: PerFileEdges::default(),
        };
        let mut locals = LocalInferenceEngine::new(LocalInferenceConfig::default());
        scan_scoped_node(input.root(), &mut ctx, &mut locals);
        ctx.edges
    })
}

#[derive(Clone, Default)]
struct ScopedImportBindings {
    named: HashMap<String, UsageNodeKey>,
    namespace: HashMap<String, ProjectFile>,
}

#[derive(Default)]
struct PrivateBinding {
    members: Vec<PrivateMember>,
}

struct PrivateMember {
    role: u8,
    is_static: bool,
    keys: Vec<UsageNodeKey>,
    is_signature: bool,
    is_implementation: bool,
    no_runtime_brand: bool,
    order: usize,
}

#[derive(Default)]
struct PrivateClass {
    names: HashMap<String, PrivateBinding>,
    undecodable: Vec<UsageNodeKey>,
    has_undecodable: bool,
    all: Vec<UsageNodeKey>,
}

#[derive(Default)]
struct PrivateFile {
    names: HashMap<String, Vec<UsageNodeKey>>,
    undecodable: Vec<UsageNodeKey>,
    all: Vec<UsageNodeKey>,
}

struct PrivateNames {
    file: Option<PrivateFile>,
    member_keys: HashMap<usize, Vec<UsageNodeKey>>,
    classes: HashMap<usize, PrivateClass>,
}

fn private_member_for_range(root: Node<'_>, start: usize, end: usize) -> Option<Node<'_>> {
    let node = root.descendant_for_byte_range(start, end)?;
    let node = if node.kind() == "private_property_identifier" {
        node.parent()?
    } else {
        node
    };
    if node.parent()?.kind() != "class_body" {
        return None;
    }
    let name = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("property"))?;
    if name.kind() != "private_property_identifier" {
        return None;
    }
    let span = (start, end);
    (span == (node.start_byte(), node.end_byte()) || span == (name.start_byte(), name.end_byte()))
        .then_some(node)
}

fn private_name<'a>(node: Node<'_>, source: &'a str) -> Option<std::borrow::Cow<'a, str>> {
    let spelling = slice(node, source).strip_prefix('#')?;
    crate::syntax::decoded_identifier(spelling)
}

impl PrivateNames {
    fn new(input: &FileEdgeScanInput<'_, UsageNodeKey>) -> Self {
        let mut member_keys: HashMap<usize, Vec<UsageNodeKey>> = HashMap::default();
        for (start, end, key) in &input.declarations.enclosers {
            let Some(unit) = input
                .declarations
                .enclosing_units
                .get(&(*start, *end, key.clone()))
            else {
                continue;
            };
            if !(unit.is_field() || unit.is_function()) {
                continue;
            }
            let Some(node) = private_member_for_range(input.root(), *start, *end) else {
                continue;
            };
            member_keys.entry(node.id()).or_default().push(key.clone());
        }
        Self {
            file: None,
            member_keys,
            classes: HashMap::default(),
        }
    }

    fn file(&mut self, node: Node<'_>, source: &str) -> &PrivateFile {
        if self.file.is_none() {
            let mut root = node;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            let mut file = PrivateFile::default();
            let mut stack = vec![root];
            while let Some(current) = stack.pop() {
                if current.kind() == "class_body" {
                    let class = self.class(current, source);
                    file.all.extend(class.all.iter().cloned());
                    file.undecodable.extend(class.undecodable.iter().cloned());
                    for (name, binding) in &class.names {
                        file.names.entry(name.clone()).or_default().extend(
                            binding
                                .members
                                .iter()
                                .flat_map(|member| member.keys.iter().cloned()),
                        );
                    }
                }
                let mut cursor = current.walk();
                stack.extend(current.named_children(&mut cursor));
            }
            self.file = Some(file);
        }
        self.file.as_ref().expect("file index initialized")
    }

    fn class(&mut self, body: Node<'_>, source: &str) -> &PrivateClass {
        self.classes.entry(body.id()).or_insert_with(|| {
            let mut class = PrivateClass::default();
            let mut ancestor = body.parent();
            let mut ambient = false;
            while let Some(node) = ancestor {
                if node.kind() == "ambient_declaration" {
                    ambient = true;
                    break;
                }
                ancestor = node.parent();
            }
            let mut cursor = body.walk();
            for (order, member) in body
                .named_children(&mut cursor)
                .filter(|node| !node.is_extra())
                .enumerate()
            {
                let Some(name) = member
                    .child_by_field_name("name")
                    .or_else(|| member.child_by_field_name("property"))
                else {
                    continue;
                };
                if name.kind() != "private_property_identifier" {
                    continue;
                }
                let keys = self
                    .member_keys
                    .get(&member.id())
                    .cloned()
                    .unwrap_or_default();
                class.all.extend(keys.iter().cloned());
                let Some(name) = private_name(name, source) else {
                    class.has_undecodable = true;
                    class.undecodable.extend(keys);
                    continue;
                };
                let mut children = member.walk();
                let kinds: Vec<_> = member.children(&mut children).map(|n| n.kind()).collect();
                // The JavaScript grammar emits one `static get` token when a line
                // break separates `get` from the name; it is both static and a getter.
                let role = if kinds
                    .iter()
                    .any(|kind| matches!(*kind, "get" | "static get"))
                {
                    1
                } else if kinds.contains(&"set") {
                    2
                } else {
                    0
                };
                let is_static = crate::typescript::is_static_ts_member(member);
                class
                    .names
                    .entry(name.into_owned())
                    .or_default()
                    .members
                    .push(PrivateMember {
                        role,
                        is_static,
                        keys,
                        is_signature: crate::typescript::is_class_method_signature(member),
                        is_implementation: member.kind() == "method_definition" && role == 0,
                        no_runtime_brand: ambient
                            || kinds.contains(&"declare")
                            || kinds.contains(&"abstract")
                            || !(crate::typescript::is_class_method_signature(member)
                                || matches!(
                                    member.kind(),
                                    "public_field_definition" | "field_definition"
                                )
                                || (member.kind() == "method_definition"
                                    && member.child_by_field_name("body").is_some())),
                        order,
                    });
            }
            class
        })
    }
}

struct ScopedTsScan<'a> {
    host: &'a dyn JsTsSource,
    file: &'a ProjectFile,
    import_binder: JsTsImportBinder,
    source: &'a str,
    receiver_provider: JsTsReceiverFactProvider<'a, 'a>,
    index: &'a JsTsUsageIndex,
    declarations: &'a ScopedDeclarations,
    imports: ScopedImportBindings,
    same_file: HashMap<String, UsageNodeKey>,
    browser_globals: HashMap<String, UsageNodeKey>,
    lexical_bindings: Option<JsTsLexicalBindingIndex>,
    type_shadow_scopes: Vec<HashSet<String>>,
    private_names: Option<PrivateNames>,
    input: &'a FileEdgeScanInput<'a, UsageNodeKey>,
    edges: PerFileEdges<UsageNodeKey>,
}

impl<'a> ScopedTsScan<'a> {
    fn bare_callee(&self, text: &str, byte: usize) -> Option<UsageNodeKey> {
        bare_callee(
            text,
            byte,
            &self.imports.named,
            &self.browser_globals,
            self.lexical_bindings.as_ref(),
            &self.import_binder,
            |name| self.same_file.get(name).cloned(),
        )
    }

    fn browser_global_member_callee(
        &self,
        object: &str,
        member: &str,
        byte: usize,
    ) -> Option<UsageNodeKey> {
        browser_global_member_callee(
            object,
            member,
            byte,
            &self.browser_globals,
            self.lexical_bindings.as_ref(),
        )
    }

    fn namespace_member_callee(&self, namespace: &str, member: &str) -> Option<UsageNodeKey> {
        let target_file = self.imports.namespace.get(namespace)?;
        single_key(canonical_export_keys(
            self.index,
            self.declarations,
            target_file,
            member,
        ))
    }

    fn scoped_member_declaration_keys(
        &self,
        owner: &UsageNodeKey,
        member: &str,
    ) -> Vec<UsageNodeKey> {
        member_declaration_candidate(&owner.fqn, member, |fqn, local_name| {
            let key = UsageNodeKey::new(owner.file.clone(), fqn.to_string());
            self.declarations
                .by_name
                .get(&(owner.file.clone(), local_name.to_string()))
                .is_some_and(|keys| keys.contains(&key))
                .then_some(key)
        })
        .into_iter()
        .collect()
    }

    fn record(&mut self, callee: UsageNodeKey, node: Node<'_>) {
        self.edges.record_reference(self.input, callee, node);
    }

    fn is_type_shadowed(&self, name: &str) -> bool {
        super::is_name_shadowed_in_scopes(&self.type_shadow_scopes, name)
    }
}

struct TsScan<'a> {
    host: &'a dyn JsTsSource,
    file: &'a ProjectFile,
    import_binder: JsTsImportBinder,
    source: &'a str,
    receiver_provider: JsTsReceiverFactProvider<'a, 'a>,
    named_imports: HashMap<String, String>,
    namespace_locals: HashSet<String>,
    same_file: HashSet<String>,
    browser_globals: HashMap<String, String>,
    lexical_bindings: Option<JsTsLexicalBindingIndex>,
    type_shadow_scopes: Vec<HashSet<String>>,
    input: &'a FileEdgeScanInput<'a>,
    edges: PerFileEdges,
}

impl TsScan<'_> {
    fn member_declaration_keys(&self, owner: &str, member: &str) -> Vec<String> {
        member_declaration_candidate(owner, member, |fqn, _| {
            let fqn = fqn.to_string();
            self.input.is_node(&fqn).then_some(fqn)
        })
    }

    fn browser_global_member_callee(
        &self,
        object: &str,
        member: &str,
        byte: usize,
    ) -> Option<String> {
        browser_global_member_callee(
            object,
            member,
            byte,
            &self.browser_globals,
            self.lexical_bindings.as_ref(),
        )
    }

    fn is_type_shadowed(&self, name: &str) -> bool {
        super::is_name_shadowed_in_scopes(&self.type_shadow_scopes, name)
    }
}

fn bare_callee<T: Clone>(
    text: &str,
    byte: usize,
    imports: &HashMap<String, T>,
    browser_globals: &HashMap<String, T>,
    lexical_bindings: Option<&JsTsLexicalBindingIndex>,
    import_binder: &JsTsImportBinder,
    same_file: impl FnOnce(&str) -> Option<T>,
) -> Option<T> {
    if let Some(key) = imports.get(text) {
        return matches!(
            import_binder.binding_at(text, byte),
            crate::syntax::JsTsImportBindingResolution::Exact(_)
        )
        .then(|| key.clone());
    }
    if let Some(key) =
        unshadowed_browser_global(text, text, byte, browser_globals, lexical_bindings)
    {
        return Some(key);
    }
    same_file(text)
}

fn missing_relative_module(
    host: &dyn JsTsSource,
    file: &ProjectFile,
    binding: &crate::syntax::JsTsImportBinding,
) -> Option<RelativeImportGap> {
    let specifier = &binding.binding.module_specifier;
    if !binding.is_static || !specifier.starts_with('.') {
        return None;
    }
    let outside = brokk_bifrost_core::path_utils::normalize_relative_path_from(
        &file.parent(),
        std::path::Path::new(specifier),
    )
    .is_none();
    let candidate = ProjectFile::new(file.root(), file.parent().join(specifier));
    // Source changes start a new generation; non-source assets may retain a stale
    // reason until the next generation. Creation fails closed; deletion had no code edge.
    let absent = matches!(
        host.project().lookup_literal(candidate.rel_path()).1,
        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Absent
    );
    (outside || absent)
        .then_some(())
        .filter(|_| {
            [Language::JavaScript, Language::TypeScript]
                .into_iter()
                .all(|language| {
                    crate::imports::resolve_js_ts_module_specifier(
                        host.project(),
                        file,
                        specifier,
                        language,
                        Some(host.alias_resolver()),
                    )
                    .is_empty()
                })
        })
        .map(|_| RelativeImportGap {
            target: specifier.clone(),
            kind: if outside {
                RelativeImportGapKind::OutsideWorkspace
            } else {
                RelativeImportGapKind::Absent
            },
        })
}

fn unshadowed_browser_global<T: Clone>(
    binding_name: &str,
    lookup_name: &str,
    byte: usize,
    browser_globals: &HashMap<String, T>,
    lexical_bindings: Option<&JsTsLexicalBindingIndex>,
) -> Option<T> {
    if lexical_bindings.is_some_and(|bindings| bindings.is_bound_at(binding_name, byte)) {
        return None;
    }
    browser_globals.get(lookup_name).cloned()
}

fn browser_global_member_callee<T: Clone>(
    object: &str,
    member: &str,
    byte: usize,
    browser_globals: &HashMap<String, T>,
    lexical_bindings: Option<&JsTsLexicalBindingIndex>,
) -> Option<T> {
    (object == "window")
        .then(|| unshadowed_browser_global(object, member, byte, browser_globals, lexical_bindings))
        .flatten()
}

fn member_declaration_candidate<T>(
    owner: &str,
    member: &str,
    mut lookup: impl FnMut(&str, &str) -> Option<T>,
) -> Vec<T> {
    let static_name = format!("{member}$static");
    let static_fqn = format!("{owner}.{static_name}");
    if let Some(candidate) = lookup(&static_fqn, &static_name) {
        return vec![candidate];
    }
    let plain_fqn = format!("{owner}.{member}");
    lookup(&plain_fqn, member).into_iter().collect()
}

// Both projections live for one graph query. Module export lookup uses the
// analyzer's published top-level relation; member lookup retains descendants.
struct ScopedDeclarations {
    by_name: HashMap<(ProjectFile, String), BTreeSet<UsageNodeKey>>,
    module_bindings: HashSet<UsageNodeKey>,
}

fn scoped_declarations_by_file_and_name(analyzer: &dyn CodeUnitIndex) -> ScopedDeclarations {
    let mut out: HashMap<(ProjectFile, String), BTreeSet<UsageNodeKey>> = HashMap::default();
    for declaration in analyzer.all_declarations().filter(|unit| {
        matches!(
            brokk_bifrost_core::analyzer::common::language_for_file(unit.source()),
            Language::JavaScript | Language::TypeScript
        )
    }) {
        out.entry((
            declaration.source().clone(),
            declaration.identifier().to_string(),
        ))
        .or_default()
        .insert(UsageNodeKey::new(
            declaration.source().clone(),
            declaration.fq_name(),
        ));
    }
    let files = out.keys().map(|(file, _)| file).collect::<HashSet<_>>();
    let module_bindings = files
        .into_iter()
        .flat_map(|file| analyzer.top_level_declarations(file))
        .map(|unit| UsageNodeKey::new(unit.source().clone(), unit.fq_name()))
        .collect();
    ScopedDeclarations {
        by_name: out,
        module_bindings,
    }
}

fn scoped_same_file_declarations(
    analyzer: &dyn CodeUnitIndex,
    file: &ProjectFile,
    language: Language,
    root: Node<'_>,
    source: &str,
) -> (
    HashMap<String, UsageNodeKey>,
    HashMap<String, UsageNodeKey>,
    Option<JsTsLexicalBindingIndex>,
) {
    let declarations: BTreeSet<_> = analyzer
        .declarations(file)
        .into_iter()
        .filter(|unit| {
            brokk_bifrost_core::analyzer::common::language_for_file(unit.source()) == language
        })
        .collect();
    let mut grouped: HashMap<String, BTreeSet<UsageNodeKey>> = HashMap::default();
    for declaration in &declarations {
        // A parentless `window.name`/`globalThis.name` declaration is not an
        // ordinary same-file bare binding. It becomes reachable through
        // `browser_globals` below only when the receiver and read are both
        // lexically unbound. Keeping it in `same_file` would let that fallback
        // bypass the binding check for imports, TDZ declarations, and hoisted
        // `var` declarations.
        if browser_global_property_shape(declaration).is_some() {
            continue;
        }
        let key = UsageNodeKey::new(declaration.source().clone(), declaration.fq_name());
        grouped
            .entry(declaration.identifier().to_string())
            .or_default()
            .insert(key);
    }
    let same_file = grouped
        .into_iter()
        .filter_map(|(name, keys)| single_key(keys).map(|key| (name, key)))
        .collect();
    let (browser_globals, lexical_bindings) =
        browser_global_declarations(analyzer, language, &declarations, root, source);
    let browser_globals = browser_globals
        .into_iter()
        .map(|(name, fqn)| (name, UsageNodeKey::new(file.clone(), fqn)))
        .collect();
    (same_file, browser_globals, lexical_bindings)
}

fn file_declaration_names(
    analyzer: &dyn CodeUnitIndex,
    language: Language,
    declarations: &BTreeSet<CodeUnit>,
    root: Node<'_>,
    source: &str,
) -> (
    HashSet<String>,
    HashMap<String, String>,
    Option<JsTsLexicalBindingIndex>,
) {
    let same_file = declarations
        .iter()
        .map(|unit| unit.identifier().to_string())
        .collect();
    let (browser_globals, lexical_bindings) =
        browser_global_declarations(analyzer, language, declarations, root, source);
    (same_file, browser_globals, lexical_bindings)
}

fn browser_global_declarations(
    analyzer: &dyn CodeUnitIndex,
    language: Language,
    declarations: &BTreeSet<CodeUnit>,
    root: Node<'_>,
    source: &str,
) -> (HashMap<String, String>, Option<JsTsLexicalBindingIndex>) {
    if language != Language::JavaScript {
        return (HashMap::default(), None);
    }

    let candidates: Vec<_> = declarations
        .iter()
        .filter(|declaration| browser_global_property_shape(declaration).is_some())
        .collect();
    if candidates.is_empty() {
        return (HashMap::default(), None);
    }

    let lexical_bindings = JsTsLexicalBindingIndex::build(root, source);
    let mut grouped: HashMap<String, BTreeSet<String>> = HashMap::default();
    for declaration in candidates {
        if let Some((_, property)) =
            unbound_browser_global_property(analyzer, declaration, root, source, &lexical_bindings)
        {
            grouped
                .entry(property.to_string())
                .or_default()
                .insert(declaration.fq_name());
        }
    }
    let globals: HashMap<String, String> = grouped
        .into_iter()
        .filter_map(|(name, fqns)| {
            let mut iter = fqns.into_iter();
            let fqn = iter.next()?;
            iter.next().is_none().then_some((name, fqn))
        })
        .collect();
    if globals.is_empty() {
        (globals, None)
    } else {
        (globals, Some(lexical_bindings))
    }
}

fn scoped_import_bindings_by_file(
    index: &JsTsUsageIndex,
    declarations: &ScopedDeclarations,
) -> HashMap<ProjectFile, ScopedImportBindings> {
    let mut grouped_named: HashMap<ProjectFile, HashMap<String, BTreeSet<UsageNodeKey>>> =
        HashMap::default();
    let mut grouped_namespace: HashMap<ProjectFile, HashMap<String, BTreeSet<ProjectFile>>> =
        HashMap::default();
    for edges in index.importer_reverse.values() {
        for edge in edges {
            match &edge.kind {
                brokk_bifrost_core::analyzer::usages::ImportEdgeKind::Named(name) => {
                    let keys = canonical_export_keys(index, declarations, &edge.target_file, name);
                    grouped_named
                        .entry(edge.importer.clone())
                        .or_default()
                        .entry(edge.local_name.clone())
                        .or_default()
                        .extend(keys);
                }
                brokk_bifrost_core::analyzer::usages::ImportEdgeKind::Default => {
                    let keys =
                        canonical_export_keys(index, declarations, &edge.target_file, "default");
                    grouped_named
                        .entry(edge.importer.clone())
                        .or_default()
                        .entry(edge.local_name.clone())
                        .or_default()
                        .extend(keys);
                }
                brokk_bifrost_core::analyzer::usages::ImportEdgeKind::Namespace
                | brokk_bifrost_core::analyzer::usages::ImportEdgeKind::CommonJsRequire(_) => {
                    grouped_namespace
                        .entry(edge.importer.clone())
                        .or_default()
                        .entry(edge.local_name.clone())
                        .or_default()
                        .insert(edge.target_file.clone());
                }
            }
        }
    }

    let mut out: HashMap<ProjectFile, ScopedImportBindings> = HashMap::default();
    for (file, named) in grouped_named {
        out.entry(file).or_default().named = named
            .into_iter()
            .filter_map(|(name, keys)| single_key(keys).map(|key| (name, key)))
            .collect();
    }
    for (file, namespace) in grouped_namespace {
        out.entry(file).or_default().namespace = namespace
            .into_iter()
            .filter_map(|(name, files)| single_project_file(files).map(|file| (name, file)))
            .collect();
    }
    out
}

fn scoped_node_status(
    index: &JsTsUsageIndex,
    nodes: &HashSet<UsageNodeKey>,
    declarations: &ScopedDeclarations,
) -> BTreeMap<UsageNodeKey, JsTsScopedNodeStatus> {
    let seed_index = ScopedDeclarationSeedIndex::new(declarations);
    nodes
        .iter()
        .map(|node| {
            let seed_names = seed_index.names_for_node(node);
            let mut keys = BTreeSet::new();
            let mut ambiguous = false;
            for seed_name in &seed_names {
                keys.extend(canonical_export_keys(
                    index,
                    declarations,
                    &node.file,
                    seed_name,
                ));
                ambiguous |= ambiguous_alias_for_node(index, declarations, node, seed_name);
            }
            let status = if keys.is_empty() {
                JsTsScopedNodeStatus::Unseedable
            } else if ambiguous {
                JsTsScopedNodeStatus::Ambiguous
            } else if keys
                .iter()
                .any(|key| key == node || node.fqn.starts_with(&format!("{}.", key.fqn)))
            {
                JsTsScopedNodeStatus::Resolved
            } else {
                JsTsScopedNodeStatus::Ambiguous
            };
            (node.clone(), status)
        })
        .collect()
}

#[derive(Default)]
struct ScopedDeclarationSeedIndex {
    by_file: HashMap<ProjectFile, DeclarationSeedTrie>,
}

impl ScopedDeclarationSeedIndex {
    fn new(declarations: &ScopedDeclarations) -> Self {
        let mut index = Self::default();
        for ((file, identifier), keys) in &declarations.by_name {
            let trie = index.by_file.entry(file.clone()).or_default();
            for key in keys {
                trie.insert(&key.fqn, identifier);
            }
        }
        index
    }

    fn names_for_node(&self, node: &UsageNodeKey) -> BTreeSet<String> {
        self.by_file
            .get(&node.file)
            .and_then(|trie| trie.shortest_prefix(&node.fqn))
            .cloned()
            .unwrap_or_else(|| BTreeSet::from([top_level_name(&node.fqn)]))
    }
}

struct DeclarationSeedTrie {
    nodes: Vec<DeclarationSeedTrieNode>,
}

#[derive(Default)]
struct DeclarationSeedTrieNode {
    children: HashMap<u8, usize>,
    identifiers: BTreeSet<String>,
}

impl Default for DeclarationSeedTrie {
    fn default() -> Self {
        Self {
            nodes: vec![DeclarationSeedTrieNode::default()],
        }
    }
}

impl DeclarationSeedTrie {
    fn insert(&mut self, fqn: &str, identifier: &str) {
        let mut node_index = 0;
        for byte in fqn.bytes() {
            let next_index = if let Some(index) = self.nodes[node_index].children.get(&byte) {
                *index
            } else {
                let index = self.nodes.len();
                self.nodes.push(DeclarationSeedTrieNode::default());
                self.nodes[node_index].children.insert(byte, index);
                index
            };
            node_index = next_index;
        }
        self.nodes[node_index]
            .identifiers
            .insert(identifier.to_string());
    }

    fn shortest_prefix(&self, fqn: &str) -> Option<&BTreeSet<String>> {
        let bytes = fqn.as_bytes();
        let mut node_index = 0;
        for (offset, byte) in bytes.iter().copied().enumerate() {
            node_index = *self.nodes[node_index].children.get(&byte)?;
            let at_boundary = offset + 1 == bytes.len() || bytes[offset + 1] == b'.';
            if at_boundary && !self.nodes[node_index].identifiers.is_empty() {
                return Some(&self.nodes[node_index].identifiers);
            }
        }
        None
    }
}

fn ambiguous_alias_for_node(
    index: &JsTsUsageIndex,
    declarations: &ScopedDeclarations,
    node: &UsageNodeKey,
    export_name: &str,
) -> bool {
    let direct_key = (node.file.clone(), export_name.to_string());
    if let Some(aliases) = index.reexport_edges.get(&direct_key) {
        for (alias_file, alias_name) in aliases {
            let keys = canonical_export_keys(index, declarations, alias_file, alias_name);
            if keys.len() > 1 {
                return true;
            }
        }
    }
    if let Some(star_files) = index.star_reexports.get(&node.file) {
        for star_file in star_files {
            let keys = canonical_export_keys(index, declarations, star_file, export_name);
            if keys.len() > 1 {
                return true;
            }
        }
    }
    false
}

fn canonical_export_keys(
    index: &JsTsUsageIndex,
    declarations: &ScopedDeclarations,
    file: &ProjectFile,
    export_name: &str,
) -> BTreeSet<UsageNodeKey> {
    enum Frame {
        Visit(ProjectFile, String),
        Direct(ProjectFile, String, usize),
        Stars(usize),
    }
    let mut seen = BTreeSet::new();
    let mut stack = vec![Frame::Visit(file.clone(), export_name.to_string())];
    let mut results: Vec<BTreeSet<UsageNodeKey>> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit(file, name) => {
                let current = (file.clone(), name.clone());
                if !seen.insert(current.clone()) {
                    results.push(BTreeSet::new());
                    continue;
                }
                let local = index
                    .exports_by_file
                    .get(&file)
                    .and_then(|exports| exports.exports_by_name.get(&name))
                    .and_then(|entry| match entry {
                        ExportEntry::Local { local_name }
                        | ExportEntry::Default {
                            local_name: Some(local_name),
                        } => Some(local_name.as_str()),
                        ExportEntry::Default { local_name: None } => Some("default"),
                        ExportEntry::ReexportedNamed { .. }
                        | ExportEntry::ReexportedModule { .. } => None,
                    });
                if let Some(local) = local
                    && let Some(keys) = declarations.by_name.get(&(file.clone(), local.to_string()))
                {
                    results.push(
                        keys.iter()
                            .filter(|key| declarations.module_bindings.contains(*key))
                            .cloned()
                            .collect(),
                    );
                    continue;
                }
                // Anonymous defaults have no star fallback, even when their
                // synthetic declaration is absent from this scoped selection.
                if local == Some("default") && name == "default" {
                    results.push(BTreeSet::new());
                    continue;
                }
                let targets = index
                    .direct_reexport_edges
                    .get(&current)
                    .map_or(&[][..], Vec::as_slice);
                stack.push(Frame::Direct(file, name, targets.len()));
                stack.extend(
                    targets
                        .iter()
                        .rev()
                        .map(|(file, name)| Frame::Visit(file.clone(), name.clone())),
                );
            }
            Frame::Direct(file, name, count) => {
                let mut out = BTreeSet::new();
                for child in results.drain(results.len() - count..) {
                    out.extend(child);
                }
                let stars = index
                    .direct_star_reexports
                    .get(&file)
                    .map_or(&[][..], Vec::as_slice);
                if out.is_empty() && !stars.is_empty() {
                    stack.push(Frame::Stars(stars.len()));
                    stack.extend(
                        stars
                            .iter()
                            .rev()
                            .map(|file| Frame::Visit(file.clone(), name.clone())),
                    );
                } else {
                    results.push(out);
                }
            }
            Frame::Stars(count) => {
                let mut out = BTreeSet::new();
                for child in results.drain(results.len() - count..) {
                    out.extend(child);
                }
                results.push(out);
            }
        }
    }
    assert_eq!(results.len(), 1, "each re-export traversal has one result");
    results.pop().expect("completed re-export traversal")
}

fn single_key(keys: BTreeSet<UsageNodeKey>) -> Option<UsageNodeKey> {
    let mut iter = keys.into_iter();
    let first = iter.next()?;
    iter.next().is_none().then_some(first)
}

fn single_project_file(files: BTreeSet<ProjectFile>) -> Option<ProjectFile> {
    let mut iter = files.into_iter();
    let first = iter.next()?;
    iter.next().is_none().then_some(first)
}

fn top_level_name(fqn: &str) -> String {
    fqn.split('.').next().unwrap_or(fqn).to_string()
}

impl TsScan<'_> {
    /// The callee fqn a bare name refers to: a named import's exported name, or a
    /// same-file declaration's own name. `None` when the name is neither.
    fn bare_callee(&self, text: &str, byte: usize) -> Option<String> {
        bare_callee(
            text,
            byte,
            &self.named_imports,
            &self.browser_globals,
            self.lexical_bindings.as_ref(),
            &self.import_binder,
            |name| self.same_file.contains(name).then(|| name.to_string()),
        )
    }

    fn record(&mut self, callee: String, node: Node<'_>) {
        self.edges.record_reference(self.input, callee, node);
    }
}

fn scan_node(node: Node<'_>, ctx: &mut TsScan<'_>, locals: &mut LocalInferenceEngine<String>) {
    scan_ts_tree(node, ctx, locals, scan_node_enter, |ctx, locals| {
        locals.exit_scope();
        ctx.type_shadow_scopes.pop();
    });
}

fn scan_ts_tree<C>(
    node: Node<'_>,
    ctx: &mut C,
    locals: &mut LocalInferenceEngine<String>,
    mut enter: impl FnMut(Node<'_>, &mut C, &mut LocalInferenceEngine<String>) -> Option<bool>,
    mut exit: impl FnMut(&mut C, &mut LocalInferenceEngine<String>),
) {
    let mut state = (ctx, locals);
    walk_tree_iterative(
        node,
        &mut state,
        |node, (ctx, locals)| match enter(node, ctx, locals) {
            Some(true) => TreeWalkAction::DescendWithExit,
            Some(false) => TreeWalkAction::Descend,
            None => TreeWalkAction::Skip,
        },
        |(ctx, locals)| exit(ctx, locals),
    );
}

fn scan_node_enter(
    node: Node<'_>,
    ctx: &mut TsScan<'_>,
    locals: &mut LocalInferenceEngine<String>,
) -> Option<bool> {
    let introduces_scope = enter_ts_scan_node(
        node,
        ctx.source,
        &ctx.import_binder,
        &mut ctx.type_shadow_scopes,
        locals,
    )?;

    match node.kind() {
        "nested_type_identifier" => handle_nested_type_identifier(node, ctx, locals),
        "identifier" | "type_identifier" | "shorthand_property_identifier" => {
            handle_identifier(node, ctx, locals)
        }
        "property_identifier" | "pair" => handle_contextual_object_key(node, ctx),
        "object" => handle_contextual_object_literal(node, ctx),
        "member_expression" => handle_member(node, ctx, locals),
        "jsx_opening_element" | "jsx_self_closing_element" => record_jsx_attributes(node, ctx),
        _ => {}
    }
    Some(introduces_scope)
}

fn scan_scoped_node(
    node: Node<'_>,
    ctx: &mut ScopedTsScan<'_>,
    locals: &mut LocalInferenceEngine<String>,
) {
    scan_ts_tree(node, ctx, locals, scan_scoped_node_enter, |ctx, locals| {
        locals.exit_scope();
        ctx.type_shadow_scopes.pop();
    });
}

fn scan_scoped_node_enter(
    node: Node<'_>,
    ctx: &mut ScopedTsScan<'_>,
    locals: &mut LocalInferenceEngine<String>,
) -> Option<bool> {
    let introduces_scope = enter_ts_scan_node(
        node,
        ctx.source,
        &ctx.import_binder,
        &mut ctx.type_shadow_scopes,
        locals,
    )?;

    match node.kind() {
        "nested_type_identifier" => handle_scoped_nested_type_identifier(node, ctx, locals),
        "identifier" | "type_identifier" | "shorthand_property_identifier" => {
            handle_scoped_identifier(node, ctx, locals)
        }
        "property_identifier" | "pair" => handle_scoped_contextual_object_key(node, ctx),
        "object" => handle_scoped_contextual_object_literal(node, ctx),
        "member_expression" => handle_scoped_member(node, ctx, locals),
        "binary_expression" => handle_scoped_private_brand(node, ctx),
        "jsx_opening_element" | "jsx_self_closing_element" => {
            record_scoped_jsx_attributes(node, ctx)
        }
        _ => {}
    }
    Some(introduces_scope)
}

fn enter_ts_scan_node(
    node: Node<'_>,
    source: &str,
    import_binder: &JsTsImportBinder,
    type_shadow_scopes: &mut Vec<HashSet<String>>,
    locals: &mut LocalInferenceEngine<String>,
) -> Option<bool> {
    let kind = node.kind();
    register_lexical_type_shadow(node, source, type_shadow_scopes);
    let introduces_scope = introduces_js_ts_scope(kind)
        || kind == "for_in_statement"
        || node.child_by_field_name("type_parameters").is_some();
    if introduces_scope {
        locals.enter_scope();
        type_shadow_scopes.push(HashSet::default());
        declare_scope_parameter_shadows(node, source, locals);
        super::for_each_type_parameter_name(node, source, |name| {
            type_shadow_scopes
                .last_mut()
                .expect("entered type scope")
                .insert(name.to_string());
        });
    }

    if matches!(
        kind,
        "import_statement"
            | "import_clause"
            | "import_specifier"
            | "namespace_import"
            | "export_clause"
            | "export_specifier"
    ) {
        if introduces_scope {
            locals.exit_scope();
            type_shadow_scopes.pop();
        }
        return None;
    }
    if kind == "variable_declarator"
        && let Some(name) = node.child_by_field_name("name")
    {
        for binder in crate::syntax::pattern_binder_identifiers(name) {
            let text = slice(binder, source);
            let is_import = matches!(import_binder.binding_at(text, node.end_byte()), crate::syntax::JsTsImportBindingResolution::Exact(binding)
                if binding.provenance.declaration_range.start_byte == binder.start_byte()
                    && binding.provenance.declaration_range.end_byte == binder.end_byte());
            if !is_import && !text.is_empty() {
                locals.declare_shadow(text.to_string());
            }
        }
    }
    Some(introduces_scope)
}

fn declare_scope_parameter_shadows(
    node: Node<'_>,
    source: &str,
    locals: &mut LocalInferenceEngine<String>,
) {
    if let Some(parameters) = node.child_by_field_name("parameters") {
        declare_pattern_shadows(parameters, source, locals);
    }
    if node.kind() == "for_in_statement"
        && let Some(pattern) = node.child_by_field_name("left")
    {
        declare_pattern_shadows(pattern, source, locals);
    }
    if node.kind() == "catch_clause"
        && let Some(parameter) = node.child_by_field_name("parameter")
    {
        declare_pattern_shadows(parameter, source, locals);
    }
}

/// Declare every identifier bound by a parameter / declaration pattern as a local
/// shadow, so later references to those names are not mistaken for imports.
fn declare_pattern_shadows(
    node: Node<'_>,
    source: &str,
    locals: &mut LocalInferenceEngine<String>,
) {
    for binder in crate::syntax::pattern_binder_identifiers(node) {
        let name = slice(binder, source);
        if !name.is_empty() {
            locals.declare_shadow(name.to_string());
        }
    }
}

fn handle_identifier(node: Node<'_>, ctx: &mut TsScan<'_>, locals: &LocalInferenceEngine<String>) {
    let Some(text) =
        identifier_reference_candidate(node, ctx.source, &ctx.type_shadow_scopes, locals)
    else {
        return;
    };
    if matches!(
        ctx.import_binder.binding_at(text, node.start_byte()),
        crate::syntax::JsTsImportBindingResolution::Ambiguous
    ) {
        ctx.edges
            .record_unproven_name_at_node(ctx.input, text, node);
        return;
    }
    if let crate::syntax::JsTsImportBindingResolution::Exact(binding) =
        ctx.import_binder.binding_at(text, node.start_byte())
        && ctx.edges.record_missing_relative_import_site(
            ctx.input,
            text,
            binding,
            node,
            |binding| missing_relative_module(ctx.host, ctx.file, binding),
        )
    {
        return;
    }
    if let Some(callee) = ctx.bare_callee(text, node.start_byte()) {
        ctx.record(callee, node);
    }
}

fn handle_scoped_identifier(
    node: Node<'_>,
    ctx: &mut ScopedTsScan<'_>,
    locals: &LocalInferenceEngine<String>,
) {
    let Some(text) =
        identifier_reference_candidate(node, ctx.source, &ctx.type_shadow_scopes, locals)
    else {
        return;
    };
    if matches!(
        ctx.import_binder.binding_at(text, node.start_byte()),
        crate::syntax::JsTsImportBindingResolution::Ambiguous
    ) {
        ctx.edges
            .record_unproven_name_at_node(ctx.input, text, node);
        return;
    }
    if let crate::syntax::JsTsImportBindingResolution::Exact(binding) =
        ctx.import_binder.binding_at(text, node.start_byte())
        && ctx.edges.record_missing_relative_import_site(
            ctx.input,
            text,
            binding,
            node,
            |binding| missing_relative_module(ctx.host, ctx.file, binding),
        )
    {
        return;
    }
    if let Some(callee) = ctx.bare_callee(text, node.start_byte()) {
        ctx.record(callee, node);
    }
}

fn identifier_reference_candidate<'source>(
    node: Node<'_>,
    source: &'source str,
    type_shadow_scopes: &[HashSet<String>],
    locals: &LocalInferenceEngine<String>,
) -> Option<&'source str> {
    let qualified_part = super::qualified_type_part(node);
    if qualified_part == Some(super::QualifiedTypePart::Member) {
        return None;
    }
    let text = slice(node, source);
    let shadowed = if node.kind() == "type_identifier"
        || qualified_part == Some(super::QualifiedTypePart::Owner)
    {
        super::is_name_shadowed_in_scopes(type_shadow_scopes, text)
    } else {
        locals.is_shadowed(text)
    };
    (!text.is_empty()
        && !shadowed
        && !is_declaration_identifier(node)
        && !is_property_key_in_member(node)
        && !is_object_in_member_expression(node))
    .then_some(text)
}

fn handle_nested_type_identifier(
    node: Node<'_>,
    ctx: &mut TsScan<'_>,
    _locals: &LocalInferenceEngine<String>,
) {
    let Some((module, name, name_text)) = nonempty_nested_type_identifier(node, ctx.source) else {
        return;
    };

    if let Some(owner) = type_qualification_owner_callee(module, ctx) {
        for member in ctx.member_declaration_keys(&owner, name_text) {
            ctx.record(member, name);
        }
    } else if module.kind() == "identifier" {
        let module_text = slice(module, ctx.source);
        if !module_text.is_empty()
            && !ctx.is_type_shadowed(module_text)
            && ctx.namespace_locals.contains(module_text)
        {
            ctx.record(name_text.to_string(), name);
        }
    }
}

fn handle_scoped_nested_type_identifier(
    node: Node<'_>,
    ctx: &mut ScopedTsScan<'_>,
    _locals: &LocalInferenceEngine<String>,
) {
    let Some((module, name, name_text)) = nonempty_nested_type_identifier(node, ctx.source) else {
        return;
    };

    if let Some(owner) = scoped_type_qualification_owner_callee(module, ctx) {
        for member in ctx.scoped_member_declaration_keys(&owner, name_text) {
            ctx.record(member, name);
        }
    } else if module.kind() == "identifier" {
        let module_text = slice(module, ctx.source);
        if !module_text.is_empty()
            && !ctx.is_type_shadowed(module_text)
            && let Some(callee) = ctx.namespace_member_callee(module_text, name_text)
        {
            ctx.record(callee, name);
        }
    }
}

fn nonempty_nested_type_identifier<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, Node<'tree>, &'source str)> {
    let (module, name) = nested_type_identifier_parts(node)?;
    let name_text = slice(name, source);
    (!name_text.is_empty()).then_some((module, name, name_text))
}

fn type_qualification_owner_callee(module: Node<'_>, ctx: &TsScan<'_>) -> Option<String> {
    let module_text = type_qualification_name(module, ctx.source, &ctx.type_shadow_scopes)?;
    ctx.bare_callee(module_text, module.start_byte())
}

fn scoped_type_qualification_owner_callee(
    module: Node<'_>,
    ctx: &ScopedTsScan<'_>,
) -> Option<UsageNodeKey> {
    let module_text = type_qualification_name(module, ctx.source, &ctx.type_shadow_scopes)?;
    ctx.bare_callee(module_text, module.start_byte())
}

fn type_qualification_name<'source>(
    module: Node<'_>,
    source: &'source str,
    type_shadow_scopes: &[HashSet<String>],
) -> Option<&'source str> {
    if module.kind() != "identifier" {
        return None;
    }
    let text = slice(module, source);
    (!text.is_empty() && !super::is_name_shadowed_in_scopes(type_shadow_scopes, text))
        .then_some(text)
}

fn register_lexical_type_shadow(node: Node<'_>, source: &str, scopes: &mut [HashSet<String>]) {
    if let Some(name) = lexically_nested_type_declaration_name(node, source)
        && let Some(scope) = scopes.last_mut()
    {
        scope.insert(name.to_string());
    }
}

fn handle_member(node: Node<'_>, ctx: &mut TsScan<'_>, locals: &LocalInferenceEngine<String>) {
    let (Some(object), Some(property)) = (
        node.child_by_field_name("object"),
        node.child_by_field_name("property"),
    ) else {
        return;
    };
    let object_text = slice(object, ctx.source);
    let property_text = slice(property, ctx.source);
    if property_text.is_empty() {
        return;
    }

    // A typed local needs receiver proof; keep imported namespace and static
    // members on their cheap, exact paths below.
    if (object.kind() != "identifier" || locals.is_shadowed(object_text))
        && record_receiver_member(node, object, property, property_text, ctx)
    {
        return;
    }

    if object.kind() != "identifier" || object_text.is_empty() || locals.is_shadowed(object_text) {
        return;
    }

    if let Some(callee) =
        ctx.browser_global_member_callee(object_text, property_text, object.start_byte())
    {
        ctx.record(callee, property);
        return;
    }

    // `ns.member` — namespace import access resolves to the exported member.
    if ctx.namespace_locals.contains(object_text) {
        if matches!(
            ctx.import_binder
                .binding_at(object_text, object.start_byte()),
            crate::syntax::JsTsImportBindingResolution::Exact(_)
        ) {
            ctx.record(property_text.to_string(), property);
        }
        return;
    }
    // `Class.member` — static access on an imported / same-file class resolves to
    // the member's `Owner.member` fqn.
    if let Some(class) = ctx.bare_callee(object_text, object.start_byte()) {
        let members = ctx.member_declaration_keys(&class, property_text);
        if members.is_empty() {
            record_receiver_member(node, object, property, property_text, ctx);
        }
        for member in members {
            ctx.record(member, property);
        }
    }
}

fn handle_contextual_object_key(node: Node<'_>, ctx: &mut TsScan<'_>) {
    let result = contextual_object_literal_key_targets(&ctx.receiver_provider, node);
    let key = crate::syntax::object_literal_property_key_node(node).unwrap_or(node);
    if result.incomplete {
        ctx.edges
            .record_unproven_name_at_node(ctx.input, slice(key, ctx.source), key);
        for target in result.targets {
            ctx.edges.record_unproven(
                ctx.input,
                target.fq_name(),
                key.start_byte(),
                key.end_byte(),
            );
        }
    } else {
        for target in result.targets {
            ctx.record(target.fq_name(), key);
        }
    }
}

fn contextual_object_literal_key_targets<'tree>(
    provider: &JsTsReceiverFactProvider<'tree, '_>,
    node: Node<'tree>,
) -> super::receiver_analysis::ReceiverMemberTargets {
    provider.resolve_contextual_object_literal_key_targets(node, ReceiverAnalysisBudget::default())
}

fn handle_contextual_object_literal(node: Node<'_>, ctx: &mut TsScan<'_>) {
    for_each_named_child(node, |child| handle_contextual_object_key(child, ctx));
}

fn handle_scoped_private_brand(node: Node<'_>, ctx: &mut ScopedTsScan<'_>) {
    let (Some(left), Some(operator)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("operator"),
    ) else {
        return;
    };
    if left.kind() != "private_property_identifier" || operator.kind() != "in" {
        return;
    }
    let private_names = ctx
        .private_names
        .get_or_insert_with(|| PrivateNames::new(ctx.input));
    for (key, unproven) in private_brand_targets(private_names, left, ctx.source) {
        if !unproven
            && ctx
                .input
                .enclosing(left.start_byte(), left.end_byte())
                .is_some()
        {
            ctx.edges.record_reference(ctx.input, key, left);
        } else {
            ctx.edges
                .record_unproven(ctx.input, key, left.start_byte(), left.end_byte());
        }
    }
}

fn private_brand_targets(
    private_names: &mut PrivateNames,
    left: Node<'_>,
    source: &str,
) -> Vec<(UsageNodeKey, bool)> {
    let name = private_name(left, source);
    let mut result = Vec::new();
    let mut uncertain = name.is_none();
    let mut ancestor = left.parent();
    while let Some(node) = ancestor {
        ancestor = node.parent();
        if node.kind() == "decorator" {
            // Decorator attachment shapes vary. Conservatively consider the
            // whole file unless a nested class already resolved the name.
            let file = private_names.file(node, source);
            if let Some(name) = name.as_deref() {
                result.extend(file.undecodable.iter().cloned().map(|key| (key, true)));
                if let Some(keys) = file.names.get(name) {
                    result.extend(keys.iter().cloned().map(|key| (key, true)));
                }
            } else {
                result.extend(file.all.iter().cloned().map(|key| (key, true)));
            }
            break;
        }
        if node.kind() != "class_body" {
            continue;
        }
        let class = private_names.class(node, source);
        if name.is_none() {
            result.extend(class.all.iter().cloned().map(|key| (key, true)));
            continue;
        }
        if class.has_undecodable {
            uncertain = true;
            result.extend(class.undecodable.iter().cloned().map(|key| (key, true)));
        }
        if let Some(binding) = class.names.get(name.as_deref().expect("name checked")) {
            let signatures = binding
                .members
                .iter()
                .filter(|member| member.is_signature)
                .count();
            let valid = if binding.members.iter().any(|member| member.no_runtime_brand) {
                false
            } else if signatures > 0 {
                let last = binding.members.last().expect("signature present");
                last.is_implementation
                    && signatures + 1 == binding.members.len()
                    && binding
                        .members
                        .iter()
                        .all(|member| member.role == 0 && member.is_static == last.is_static)
                    && binding
                        .members
                        .windows(2)
                        .all(|pair| pair[0].order + 1 == pair[1].order)
            } else {
                binding.members.len() == 1
                    || (binding.members.len() == 2
                        && binding.members[0].role != 0
                        && binding.members[1].role != 0
                        && binding.members[0].role != binding.members[1].role
                        && binding.members[0].is_static == binding.members[1].is_static)
            };
            result.extend(
                binding
                    .members
                    .iter()
                    .flat_map(|member| member.keys.iter().cloned())
                    .map(|key| (key, !valid || uncertain)),
            );
            break;
        }
    }
    result
}

fn handle_scoped_member(
    node: Node<'_>,
    ctx: &mut ScopedTsScan<'_>,
    locals: &LocalInferenceEngine<String>,
) {
    let (Some(object), Some(property)) = (
        node.child_by_field_name("object"),
        node.child_by_field_name("property"),
    ) else {
        return;
    };
    let property_text = slice(property, ctx.source);
    if property_text.is_empty() {
        return;
    }

    if object.kind() == "identifier" {
        let object_text = slice(object, ctx.source);
        if object_text.is_empty() {
            return;
        }

        if locals.is_shadowed(object_text) {
            record_scoped_receiver_member(node, object, property, property_text, ctx);
            return;
        }

        if let Some(callee) =
            ctx.browser_global_member_callee(object_text, property_text, object.start_byte())
        {
            ctx.record(callee, property);
            return;
        }

        if let Some(callee) = scoped_namespace_member_callee(node, ctx, locals) {
            ctx.record(callee, property);
            return;
        }
        if let Some(class) = ctx.bare_callee(object_text, object.start_byte()) {
            let members = ctx.scoped_member_declaration_keys(&class, property_text);
            if members.is_empty() {
                record_scoped_receiver_member(node, object, property, property_text, ctx);
            }
            for member in members {
                ctx.record(member, property);
            }
        }
        return;
    }

    if record_scoped_receiver_member(node, object, property, property_text, ctx) {
        return;
    }

    if object.kind() == "member_expression"
        && let Some(class) = scoped_namespace_member_callee(object, ctx, locals)
    {
        for member in ctx.scoped_member_declaration_keys(&class, property_text) {
            ctx.record(member, property);
        }
    }
}

fn handle_scoped_contextual_object_key(node: Node<'_>, ctx: &mut ScopedTsScan<'_>) {
    let result = contextual_object_literal_key_targets(&ctx.receiver_provider, node);
    let key = crate::syntax::object_literal_property_key_node(node).unwrap_or(node);
    if result.incomplete {
        ctx.edges
            .record_unproven_name_at_node(ctx.input, slice(key, ctx.source), key);
        for target in result.targets {
            ctx.edges.record_unproven(
                ctx.input,
                UsageNodeKey::from_unit(&target),
                key.start_byte(),
                key.end_byte(),
            );
        }
    } else {
        for target in result.targets {
            ctx.record(UsageNodeKey::from_unit(&target), key);
        }
    }
}

fn handle_scoped_contextual_object_literal(node: Node<'_>, ctx: &mut ScopedTsScan<'_>) {
    for_each_named_child(node, |child| {
        handle_scoped_contextual_object_key(child, ctx)
    });
}

fn for_each_named_child<'tree>(node: Node<'tree>, mut visit: impl FnMut(Node<'tree>)) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        visit(child);
    }
}

fn record_receiver_member(
    node: Node<'_>,
    object: Node<'_>,
    property: Node<'_>,
    property_text: &str,
    ctx: &mut TsScan<'_>,
) -> bool {
    if object.kind() == "this" {
        // `this.member` is a same-owner reference (#1138): record it as unproven
        // inbound rather than dropping it (matched-but-unrecorded), so a member
        // reachable only through same-owner access reads INCONCLUSIVE, never
        // confidently dead.
        ctx.edges.record_unproven_name(
            ctx.input,
            property_text,
            property.start_byte(),
            property.end_byte(),
        );
        return true;
    }
    let outcome = ctx.receiver_provider.resolve_member_targets(
        object,
        property_text,
        node.start_byte(),
        ReceiverAnalysisBudget::default(),
    );
    record_receiver_member_outcome(outcome, property, property_text, ctx.input, &mut ctx.edges)
}

fn record_scoped_receiver_member(
    node: Node<'_>,
    object: Node<'_>,
    property: Node<'_>,
    property_text: &str,
    ctx: &mut ScopedTsScan<'_>,
) -> bool {
    if object.kind() == "this" {
        // `this.member` is a same-owner reference (#1138): record it as unproven
        // inbound rather than dropping it (matched-but-unrecorded), so a member
        // reachable only through same-owner access reads INCONCLUSIVE, never
        // confidently dead.
        ctx.edges.record_unproven_name(
            ctx.input,
            property_text,
            property.start_byte(),
            property.end_byte(),
        );
        return true;
    }
    let outcome = ctx.receiver_provider.resolve_member_targets(
        object,
        property_text,
        node.start_byte(),
        ReceiverAnalysisBudget::default(),
    );
    record_receiver_member_outcome(outcome, property, property_text, ctx.input, &mut ctx.edges)
}

// Both graph projections must preserve an open receiver result. In particular,
// an ambiguous empty candidate set means unknown owners, not proof of no use.
fn record_receiver_member_outcome<K: NodeKey>(
    outcome: ReceiverAnalysisOutcome<CodeUnit>,
    property: Node<'_>,
    property_text: &str,
    input: &FileEdgeScanInput<'_, K>,
    edges: &mut PerFileEdges<K>,
) -> bool {
    match outcome {
        ReceiverAnalysisOutcome::Precise(targets) => {
            for target in targets {
                edges.record_reference(input, K::from_unit(&target), property);
            }
            true
        }
        ReceiverAnalysisOutcome::Ambiguous(targets) => {
            if targets.is_empty() {
                edges.record_unproven_name_at_node(input, property_text, property);
            }
            for target in targets {
                edges.record_unproven(
                    input,
                    K::from_unit(&target),
                    property.start_byte(),
                    property.end_byte(),
                );
            }
            true
        }
        ReceiverAnalysisOutcome::Incomplete { candidates } => {
            edges.record_unproven_name_at_node(input, property_text, property);
            for target in candidates {
                edges.record_unproven(
                    input,
                    K::from_unit(&target),
                    property.start_byte(),
                    property.end_byte(),
                );
            }
            true
        }
        ReceiverAnalysisOutcome::Unsupported { .. }
        | ReceiverAnalysisOutcome::Stopped { .. }
        | ReceiverAnalysisOutcome::ExceededBudget { .. } => {
            edges.record_unproven_name_at_node(input, property_text, property);
            true
        }
        ReceiverAnalysisOutcome::Unknown => {
            edges.record_unproven_name_at_node(input, property_text, property);
            false
        }
    }
}

fn scoped_namespace_member_callee(
    node: Node<'_>,
    ctx: &ScopedTsScan<'_>,
    locals: &LocalInferenceEngine<String>,
) -> Option<UsageNodeKey> {
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    if object.kind() != "identifier" {
        return None;
    }
    let namespace = slice(object, ctx.source);
    if namespace.is_empty()
        || locals.is_shadowed(namespace)
        || !matches!(
            ctx.import_binder.binding_at(namespace, object.start_byte()),
            crate::syntax::JsTsImportBindingResolution::Exact(_)
        )
    {
        return None;
    }
    let class_name = slice(property, ctx.source);
    if class_name.is_empty() {
        return None;
    }
    ctx.namespace_member_callee(namespace, class_name)
}

fn record_jsx_attributes(node: Node<'_>, ctx: &mut TsScan<'_>) {
    let (provider, edges) = (&ctx.receiver_provider, &mut ctx.edges);
    let input = ctx.input;
    for_each_jsx_attribute_target(node, provider, |result, name| {
        if result.incomplete {
            edges.record_unproven_name_at_node(input, slice(name, input.source), name);
        }
        for target in result.targets {
            if result.incomplete {
                edges.record_unproven(input, target.fq_name(), name.start_byte(), name.end_byte());
            } else {
                edges.record_reference(input, target.fq_name(), name);
            }
        }
    });
}

fn record_scoped_jsx_attributes(node: Node<'_>, ctx: &mut ScopedTsScan<'_>) {
    let (provider, edges) = (&ctx.receiver_provider, &mut ctx.edges);
    let input = ctx.input;
    for_each_jsx_attribute_target(node, provider, |result, name| {
        if result.incomplete {
            edges.record_unproven_name_at_node(input, slice(name, input.source), name);
        }
        for target in result.targets {
            if result.incomplete {
                edges.record_unproven(
                    input,
                    UsageNodeKey::from_unit(&target),
                    name.start_byte(),
                    name.end_byte(),
                );
            } else {
                edges.record_reference(input, UsageNodeKey::from_unit(&target), name);
            }
        }
    });
}

fn for_each_jsx_attribute_target<'tree>(
    node: Node<'tree>,
    provider: &JsTsReceiverFactProvider<'tree, '_>,
    mut record: impl FnMut(super::receiver_analysis::ReceiverMemberTargets, Node<'tree>),
) {
    let mut cursor = node.walk();
    for attribute in node
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "jsx_attribute")
    {
        let Some(name) = attribute.named_child(0) else {
            continue;
        };
        let Some(targets) =
            provider.resolve_jsx_attribute_targets(name, ReceiverAnalysisBudget::default())
        else {
            continue;
        };
        record(targets, name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::Parser;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: acyclic reexports used unbounded Rust recursion"
    )]
    fn reexport_chain_is_stack_safe() {
        let root = std::env::current_dir().expect("absolute root");
        let files = (0..10000)
            .map(|i| ProjectFile::new(root.clone(), format!("module{i}.ts")))
            .collect::<Vec<_>>();
        let mut index = JsTsUsageIndex::default();
        for pair in files.windows(2) {
            index.direct_reexport_edges.insert(
                (pair[0].clone(), "Public".into()),
                vec![(pair[1].clone(), "Public".into())],
            );
        }
        let last = files.last().expect("last module");
        let mut exports = brokk_bifrost_core::analyzer::usages::model::ExportIndex::empty();
        exports.exports_by_name.insert(
            "Public".into(),
            ExportEntry::Local {
                local_name: "actual".into(),
            },
        );
        index.exports_by_file.insert(last.clone(), exports);
        let target = UsageNodeKey::new(last.clone(), "actual".into());
        let by_name = HashMap::from_iter([(
            (last.clone(), "actual".into()),
            BTreeSet::from([target.clone()]),
        )]);
        let declarations = ScopedDeclarations {
            by_name,
            module_bindings: HashSet::from_iter([target.clone()]),
        };
        assert_eq!(
            canonical_export_keys(&index, &declarations, &files[0], "Public"),
            BTreeSet::from([target])
        );
        // A cycle without any local binding completes with no declaration.
        index.direct_reexport_edges.insert(
            (last.clone(), "Missing".into()),
            vec![(files[0].clone(), "Missing".into())],
        );
        assert!(canonical_export_keys(&index, &declarations, last, "Missing").is_empty());
    }

    #[test]
    fn pattern_shadows_only_structured_binding_positions() {
        let source = r#"
function use({ [COMPUTED]: [{ deep = DEFAULT } = FALLBACK], bound }, plain = DEFAULT) {}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .expect("JavaScript parser language");
        let tree = parser.parse(source, None).expect("parsed JS fixture");
        let function = tree
            .root_node()
            .named_child(0)
            .expect("function declaration");
        let parameters = function
            .child_by_field_name("parameters")
            .expect("function parameters");
        let mut locals = LocalInferenceEngine::<String>::new(LocalInferenceConfig::default());

        declare_pattern_shadows(parameters, source, &mut locals);

        for binding in ["deep", "bound", "plain"] {
            assert!(locals.is_shadowed(binding), "missing binder {binding}");
        }
        for read in ["COMPUTED", "DEFAULT", "FALLBACK"] {
            assert!(!locals.is_shadowed(read), "{read} must remain a read");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19600: nested declarations were attributed to an enclosing private member"
    )]
    fn private_member_range_excludes_nested_declarations() {
        let source = "class C { #m() { function unused() {} } #x; }";
        for language in [
            tree_sitter_javascript::LANGUAGE.into(),
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        ] {
            let mut parser = Parser::new();
            parser.set_language(&language).unwrap();
            let tree = parser.parse(source, None).unwrap();
            let root = tree.root_node();
            let class = root.named_child(0).unwrap();
            let body = class.child_by_field_name("body").unwrap();
            let method = body.named_child(0).unwrap();
            let name = method.child_by_field_name("name").unwrap();
            let nested = method
                .child_by_field_name("body")
                .unwrap()
                .named_child(0)
                .unwrap();
            let field = body.named_child(1).unwrap();
            let field_name = field
                .child_by_field_name("property")
                .or_else(|| field.child_by_field_name("name"))
                .unwrap();
            for node in [method, name, field_name] {
                assert!(
                    private_member_for_range(root, node.start_byte(), node.end_byte()).is_some()
                );
            }
            assert!(
                private_member_for_range(root, nested.start_byte(), nested.end_byte()).is_none()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19600: decorator ancestor incorrectly overrode a nearer private class environment"
    )]
    fn decorator_resolution_preserves_nearest_private_environment() {
        for (language, typescript) in [
            (tree_sitter_javascript::LANGUAGE.into(), false),
            (tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(), true),
        ] {
            for (source, expected_owner, unproven) in [
                (
                    "@dec(class C { #x; has(o) { return #x in o; } }) class Host { #x; } export class D { #x; }",
                    "C",
                    false,
                ),
                (
                    "@dec(#x in {}, #x in {}) export class C { #x; } export class D { #x; }",
                    "C,D",
                    true,
                ),
                (
                    "@dec(#x in {}) abstract class C { #x; } export class D { #x; }",
                    "C,D",
                    true,
                ),
            ] {
                if source.contains("abstract class") && !typescript {
                    continue;
                }
                let mut parser = Parser::new();
                parser.set_language(&language).unwrap();
                let tree = parser.parse(source, None).unwrap();
                let file = ProjectFile::new(std::env::current_dir().unwrap(), "brand.js");
                let mut names = PrivateNames {
                    file: None,
                    member_keys: HashMap::default(),
                    classes: HashMap::default(),
                };
                let mut stack = vec![tree.root_node()];
                let mut checks = Vec::new();
                while let Some(node) = stack.pop() {
                    if node.kind() == "binary_expression"
                        && node
                            .child_by_field_name("left")
                            .is_some_and(|left| left.kind() == "private_property_identifier")
                    {
                        checks.push(node.child_by_field_name("left").unwrap());
                    }
                    if node.kind() == "class_body" {
                        let owner = node
                            .parent()
                            .and_then(|parent| parent.child_by_field_name("name"))
                            .unwrap();
                        let owner = slice(owner, source);
                        let mut cursor = node.walk();
                        for member in node.named_children(&mut cursor) {
                            let Some(name) = member
                                .child_by_field_name("name")
                                .or_else(|| member.child_by_field_name("property"))
                            else {
                                continue;
                            };
                            if name.kind() == "private_property_identifier" {
                                names
                                    .member_keys
                                    .entry(member.id())
                                    .or_default()
                                    .push(UsageNodeKey::new(file.clone(), format!("{owner}.#x")));
                            }
                        }
                    }
                    let mut cursor = node.walk();
                    stack.extend(node.named_children(&mut cursor));
                }
                assert!(!checks.is_empty(), "{source}");
                for check in checks {
                    let mut targets = private_brand_targets(&mut names, check, source);
                    targets.sort_by_key(|(key, _)| format!("{key:?}"));
                    assert_eq!(
                        targets,
                        expected_owner
                            .split(',')
                            .map(|owner| (
                                UsageNodeKey::new(file.clone(), format!("{owner}.#x")),
                                unproven
                            ))
                            .collect::<Vec<_>>(),
                        "{source}"
                    );
                }
            }
        }
    }

    fn check_private_overload(source: &str, expected: bool) {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let file = ProjectFile::new(std::env::current_dir().unwrap(), "brand.ts");
        let mut names = PrivateNames {
            file: None,
            member_keys: HashMap::default(),
            classes: HashMap::default(),
        };
        let mut stack = vec![tree.root_node()];
        let mut checks = Vec::new();
        let mut index = 0;
        while let Some(node) = stack.pop() {
            if node.kind() == "binary_expression"
                && let Some(left) = node
                    .child_by_field_name("left")
                    .filter(|n| n.kind() == "private_property_identifier")
            {
                checks.push(left);
            }
            if node.kind() == "class_body" {
                let mut cursor = node.walk();
                for member in node.named_children(&mut cursor) {
                    if member
                        .child_by_field_name("name")
                        .or_else(|| member.child_by_field_name("property"))
                        .is_some_and(|n| n.kind() == "private_property_identifier")
                    {
                        names
                            .member_keys
                            .entry(member.id())
                            .or_default()
                            .push(UsageNodeKey::new(file.clone(), format!("key{index}")));
                        index += 1;
                    }
                }
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert_eq!(checks.len(), 1, "{source}");
        let targets = private_brand_targets(&mut names, checks[0], source);
        assert!(!targets.is_empty(), "{source}");
        assert!(
            targets.iter().all(|(_, unproven)| *unproven == expected),
            "{source}: {targets:?}"
        );
        assert_eq!(targets.len(), index, "all declared keys retained: {source}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19692: instance overload signatures obscured the runtime private brand"
    )]
    fn private_brand_instance_overload() {
        check_private_overload(
            "class C { #m(a: string): void; #m(a: number): void; #m(a: unknown) {} static has(o) { return #m in o; } }",
            false,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19692: static overload signatures obscured the runtime private brand"
    )]
    fn private_brand_static_overload() {
        check_private_overload(
            "class C { static #m(a: string): void; static #m(a: number): void; static #m(a: unknown) {} static has(o) { return #m in o; } }",
            false,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19692: a signature after its implementation falsely proved a private brand"
    )]
    fn private_brand_overload_signature_after_implementation() {
        check_private_overload(
            "class C { #m(a: unknown) {} #m(a: string): void; has(o) { return #m in o; } }",
            true,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19692: an intervening member falsely joined private overloads"
    )]
    fn private_brand_overload_intervening_member() {
        check_private_overload(
            "class C { #m(a: string): void; foo() {} #m(a: unknown) {} has(o) { return #m in o; } }",
            true,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19692: abstract private signatures falsely proved a brand"
    )]
    fn private_brand_abstract_signature() {
        check_private_overload(
            "abstract class C { abstract #m(): void; has(o) { return #m in o; } }",
            true,
        );
    }

    #[test]
    fn private_brand_overload_controls() {
        for source in [
            "abstract class C { abstract #m(): void; #m() {} has(o) { return #m in o; } }",
            "abstract class C { abstract #m: number; has(o) { return #m in o; } }",
            "class C { declare #m: number; has(o) { return #m in o; } }",
            "declare class C { #m: number; has(o) { return #m in o; } }",
            "class C { static #m(a: string): void; #m(a: unknown) {} has(o) { return #m in o; } }",
            "class C { #m(a: string): void; get #m() { return 1; } has(o) { return #m in o; } }",
            "class C { #m(a: string): void; #m = 1; has(o) { return #m in o; } }",
            "class C { #m(a: string): void; has(o) { return #m in o; } }",
            "class C { #m(a: string) {} #m(a: number) {} has(o) { return #m in o; } }",
        ] {
            check_private_overload(source, true);
        }
        for source in [
            "class C { #m(a: string): void; /* comment */ #m(a: unknown) {} has(o) { return #m in o; } }",
            "class C { async #m(a: string): Promise<void>; async #m(a: unknown) {} has(o) { return #m in o; } }",
            "class C { *#m(a: string): IterableIterator<number>; *#m(a: unknown) {} has(o) { return #m in o; } }",
            r"class C { #\u006d(a: string): void; #m(a: unknown) {} has(o) { return #m in o; } }",
        ] {
            check_private_overload(source, false);
        }
    }

    #[test]
    fn private_brand_orphan_shadows_outer_and_abstract_parse() {
        for source in [
            "class Outer { #m() {} method(o) { class Inner { #m(a: string): void; has() { return #m in o; } } } }",
            "class Outer { #m() {} method(o) { abstract class Inner { abstract #m(): void; has() { return #m in o; } } } }",
        ] {
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let file = ProjectFile::new(std::env::current_dir().unwrap(), "brand.ts");
            let mut names = PrivateNames {
                file: None,
                member_keys: HashMap::default(),
                classes: HashMap::default(),
            };
            let mut stack = vec![tree.root_node()];
            let mut check = None;
            while let Some(node) = stack.pop() {
                if node.kind() == "binary_expression" {
                    check = node.child_by_field_name("left");
                }
                if node.kind() == "class_body" {
                    let owner = node.parent().unwrap().child_by_field_name("name").unwrap();
                    let mut cursor = node.walk();
                    for member in node.named_children(&mut cursor) {
                        if member
                            .child_by_field_name("name")
                            .is_some_and(|n| n.kind() == "private_property_identifier")
                        {
                            names.member_keys.entry(member.id()).or_default().push(
                                UsageNodeKey::new(file.clone(), slice(owner, source).to_string()),
                            );
                        }
                    }
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            assert_eq!(
                private_brand_targets(&mut names, check.unwrap(), source),
                vec![(UsageNodeKey::new(file, "Inner".to_string()), true)]
            );
        }
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let abstract_tree = parser
            .parse("abstract class C { abstract #m(): void; }", None)
            .unwrap();
        assert!(
            abstract_tree
                .root_node()
                .to_sexp()
                .contains("abstract_method_signature name: (private_property_identifier)")
        );
    }

    #[test]
    fn declaration_seed_trie_selects_the_shortest_exact_fqn_prefix() {
        let mut trie = DeclarationSeedTrie::default();
        trie.insert("Service", "Service");
        trie.insert("Service.run", "run");
        trie.insert("window.Promise", "Promise");
        trie.insert("window.fetch", "fetch");

        assert_eq!(
            trie.shortest_prefix("Service.run.local"),
            Some(&BTreeSet::from(["Service".to_string()]))
        );
        assert_eq!(
            trie.shortest_prefix("window.Promise.then"),
            Some(&BTreeSet::from(["Promise".to_string()]))
        );
        assert_eq!(trie.shortest_prefix("window.Headers"), None);
    }
}
