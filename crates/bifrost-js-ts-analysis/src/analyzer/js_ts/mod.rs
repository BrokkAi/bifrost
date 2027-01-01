//! The JS/TS shim.
//!
//! The language knowledge moved to `brokk-bifrost-js-ts`. What stays is what
//! needs an analyzer: the moka memo bucket ([`cache`]), the memoizing provider
//! wrappers and the one downcast ([`providers`]), the two analyzer-guarded
//! diagnostic entry points ([`diagnostics`]), the `ReceiverFactsFactory`
//! boundary adapter ([`receiver_facts`]), the clone-candidate entry point
//! ([`clones`]), the two `LanguageSupport` registrations below, and the bands
//! parked on `analyzer::semantic` ([`semantic`]) and `semantic_model`
//! ([`external`]).

pub mod analyzer;
pub(crate) mod cache;
mod call_conversion;
pub(crate) mod clones;
pub mod dependency_evidence;
pub(crate) mod diagnostics;
pub(crate) mod external;
pub(crate) mod providers;
mod workspace_facts;
use brokk_bifrost_analysis::analyzer::usages::inverted_edges::EdgeNodeDomain;
use brokk_bifrost_core::analyzer::project::Project;
// Workspace capture uses compiled-in 32 MiB lockfile and 4 MiB config bounds,
// independent of the runtime dependency discovery max_lockfile_bytes setting.
fn js_ts_configuration_input_max_bytes(path: &Path) -> Option<usize> {
    let name = path.file_name()?.to_str()?;
    if matches!(
        name,
        "package-lock.json" | "npm-shrinkwrap.json" | "pnpm-lock.yaml" | "yarn.lock"
    ) {
        Some(
            usize::try_from(
                brokk_bifrost_core::analyzer::config::JsTsDependencyDiscoveryConfig::default()
                    .max_lockfile_bytes,
            )
            .unwrap_or(usize::MAX),
        )
    } else if name == "package.json" || brokk_bifrost_js_ts::tsconfig::is_workspace_config(path) {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency_evidence as evidence;
        Some(evidence::DependencyFileEvidenceLimits::default().max_file_bytes)
    } else {
        None
    }
}
fn js_ts_metadata_directories<'a>(
    files: impl IntoIterator<Item = &'a ProjectFile>,
) -> std::collections::BTreeSet<std::path::PathBuf> {
    brokk_bifrost_analysis::analyzer::store::metadata_ancestor_directories(
        files.into_iter().filter(|file| {
            file.rel_path()
                .file_name()
                .is_some_and(|n| n == "package.json")
        }),
    )
}

const JS_TS_METADATA_NAMES: [&str; 5] = [
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
];

fn include_js_ts_metadata_paths(
    project: &dyn Project,
    inputs: &mut std::collections::BTreeSet<ProjectFile>,
) -> std::io::Result<()> {
    for dir in js_ts_metadata_directories(inputs.iter()) {
        for name in JS_TS_METADATA_NAMES {
            let file = ProjectFile::new(project.root(), dir.join(name));
            brokk_bifrost_analysis::analyzer::store::admit_optional_metadata_rel(
                project,
                file.rel_path(),
                inputs,
            )?;
        }
    }
    Ok(())
}

fn include_js_ts_metadata_paths_capturing_unavailable(
    project: &dyn Project,
    inputs: &mut std::collections::BTreeSet<ProjectFile>,
    unavailable: &mut std::collections::BTreeMap<
        ProjectFile,
        brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause,
    >,
) -> std::io::Result<()> {
    use brokk_bifrost_analysis::analyzer::store::{
        OptionalMetadata, classify_optional_metadata_rel,
    };
    for dir in js_ts_metadata_directories(inputs.iter().chain(unavailable.keys())) {
        for name in JS_TS_METADATA_NAMES {
            let file = ProjectFile::new(project.root(), dir.join(name));
            if unavailable.contains_key(&file) {
                inputs.remove(&file);
                continue;
            }
            match classify_optional_metadata_rel(project, file.rel_path()) {
                OptionalMetadata::Present(found) => {
                    inputs.insert(found);
                }
                OptionalMetadata::Absent => {}
                OptionalMetadata::Unavailable(cause) => {
                    inputs.remove(&file);
                    unavailable.insert(file, cause);
                }
            }
        }
    }
    Ok(())
}
impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for JavascriptSupport {
    fn include_native_metadata_paths(
        &self,
        project: &dyn Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
    ) -> std::io::Result<()> {
        include_js_ts_metadata_paths(project, inputs)
    }
    fn include_native_metadata_paths_capturing_unavailable(
        &self,
        project: &dyn Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
        unavailable: &mut std::collections::BTreeMap<
            ProjectFile,
            brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause,
        >,
    ) -> std::io::Result<()> {
        include_js_ts_metadata_paths_capturing_unavailable(project, inputs, unavailable)
    }
    fn captures_unavailable_configuration_inputs(&self) -> bool {
        true
    }
    fn configuration_input_max_bytes(&self, rel_path: &Path) -> Option<usize> {
        js_ts_configuration_input_max_bytes(rel_path)
    }
    fn selected_dependency_file_evidence(
        &self,
        _root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let selected = selected
            .iter()
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        dependency_evidence::js_ts_selected_dependency_file_evidence(&selected, limits)
    }
    fn is_configuration_input_path(&self, path: &Path) -> bool {
        dependency_evidence::is_js_ts_dependency_input(path)
            || brokk_bifrost_js_ts::tsconfig::is_workspace_config(path)
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for TypescriptSupport {
    fn include_native_metadata_paths(
        &self,
        project: &dyn Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
    ) -> std::io::Result<()> {
        include_js_ts_metadata_paths(project, inputs)
    }
    fn include_native_metadata_paths_capturing_unavailable(
        &self,
        project: &dyn Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
        unavailable: &mut std::collections::BTreeMap<
            ProjectFile,
            brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause,
        >,
    ) -> std::io::Result<()> {
        include_js_ts_metadata_paths_capturing_unavailable(project, inputs, unavailable)
    }
    fn captures_unavailable_configuration_inputs(&self) -> bool {
        true
    }
    fn configuration_input_max_bytes(&self, rel_path: &Path) -> Option<usize> {
        js_ts_configuration_input_max_bytes(rel_path)
    }
    fn selected_dependency_file_evidence(
        &self,
        _root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let selected = selected
            .iter()
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        dependency_evidence::js_ts_selected_dependency_file_evidence(&selected, limits)
    }
    fn is_configuration_input_path(&self, path: &Path) -> bool {
        dependency_evidence::is_js_ts_dependency_input(path)
            || brokk_bifrost_js_ts::tsconfig::is_workspace_config(path)
    }
}

mod file_initializer;
#[cfg(test)]
mod receiver_analysis_tests;
pub(crate) mod receiver_facts;
#[cfg(test)]
pub(crate) mod refusing_project;
#[doc(hidden)]
pub mod semantic;
#[cfg(test)]
mod source_acquisition_tests;
#[doc(hidden)]
pub mod source_storage;
mod structural;
mod type_flow;

use crate::JsTsExportUsageGraphStrategy;
use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::usages::inverted_edges::NodeKey;
pub use brokk_bifrost_js_ts::structural::JsTsCallResultUseIndex;
pub use brokk_bifrost_js_ts::syntax::{
    JsTsLexicalBindingIndex, JsTsLexicalBindingScope, JsTsModuleMemberWriteMemo,
    static_member_property, static_property_name,
};
pub use brokk_bifrost_js_ts::typescript::ts_object_literal_property_name;
pub use external::{
    JsTsDependencyPackAdapter, TYPESCRIPT_STDLIB_PACKAGE, TYPESCRIPT_STDLIB_VERSION,
    TypeScriptDeclarationPackProducer, TypeScriptLibraryActivationOutcome,
    resolve_js_ts_semantic_pack_dependencies,
};
use std::sync::LazyLock;

// Query execution shares these grammar helpers through its analysis boundary.

use brokk_bifrost_analysis::analyzer::cognitive_complexity;
use brokk_bifrost_analysis::analyzer::structural::identity::wrapper_content;

use brokk_bifrost_core::analyzer::common::language_for_target;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkEdges;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkPreflight;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkProof;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeRouting;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeSupport;

use brokk_bifrost_analysis::analyzer::languages::EdgePassId;

use brokk_bifrost_analysis::analyzer::languages::EdgeSiteScanCtx;

use brokk_bifrost_analysis::analyzer::languages::EdgeWeightScanCtx;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgePass;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeSites;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeWeights;

use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;

use brokk_bifrost_analysis::analyzer::languages::LocalDeclarationBindingScope;

use brokk_bifrost_analysis::analyzer::languages::LocalDeclarationVisibility;

use brokk_bifrost_analysis::analyzer::languages::{HeaderBinder, ScopeHeader};

use brokk_bifrost_analysis::analyzer::languages::ReceiverFactsFactory;

use brokk_bifrost_analysis::analyzer::languages::analyzable_file_count;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageNodeKey;

use crate::analyzer::usages::js_ts_graph::JsTsReceiverFacts;

use crate::analyzer::usages::js_ts_graph::build_jsts_scoped_usage_edges;

use crate::analyzer::usages::js_ts_graph::build_rooted_jsts_scoped_usage_edges;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use crate::analyzer::JavascriptAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use crate::analyzer::TypescriptAnalyzer;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::SummaryFileProjection;

use brokk_bifrost_core::analyzer::usages::model::ImportKind;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::imports::js_ts_module_identity;
use brokk_bifrost_js_ts::model::module_code_unit;

use brokk_bifrost_js_ts::syntax::compute_import_binder as compute_js_ts_import_binder;
use brokk_bifrost_js_ts::syntax::js_ts_var_declarator_binding_scope;
use brokk_bifrost_js_ts::syntax::js_ts_variable_declarator_binding_scope;
use std::path::Component;
use std::path::Path;
use std::sync::Arc;

pub(crate) fn is_typescript_declaration_path(path: &Path) -> bool {
    let declaration_extension = path
        .file_stem()
        .and_then(|stem| Path::new(stem).extension())
        .is_some_and(|extension| extension == "d");
    declaration_extension
        && path
            .extension()
            .is_some_and(|extension| matches!(extension.to_str(), Some("ts" | "mts" | "cts")))
}

fn js_ts_local_declaration_binding_scope<'tree>(
    node: tree_sitter::Node<'tree>,
) -> Option<LocalDeclarationBindingScope<'tree>> {
    let scope = js_ts_variable_declarator_binding_scope(node)?;
    let visibility = if js_ts_var_declarator_binding_scope(node).is_some() {
        LocalDeclarationVisibility::Hoisted
    } else {
        LocalDeclarationVisibility::Lexical
    };
    Some(LocalDeclarationBindingScope { scope, visibility })
}

/// A catch parameter (an identifier or a destructuring pattern, with an
/// optional TypeScript annotation in a separate field) is visible only in its
/// catch body: not in the try block, the finally block or after the try
/// statement (ECMAScript, the catch clause's block scope). `catch { }` binds
/// nothing.
fn js_ts_scope_header<'tree>(node: tree_sitter::Node<'tree>) -> Option<ScopeHeader<'tree>> {
    if node.kind() != "catch_clause" {
        return None;
    }
    let pattern = node.child_by_field_name("parameter")?;
    let body = node.child_by_field_name("body")?;
    Some(ScopeHeader::new(
        node,
        vec![HeaderBinder {
            declaration: node,
            pattern,
        }],
        body,
        None,
    ))
}

static JS_TS_COGNITIVE_CONFIG: LazyLock<cognitive_complexity::Config> =
    LazyLock::new(|| cognitive_complexity::Config {
        if_types: &["if_statement"],
        loop_types: &[
            "for_statement",
            "for_in_statement",
            "while_statement",
            "do_statement",
        ],
        catch_types: &["catch_clause"],
        conditional_types: &["ternary_expression"],
        case_types: &["switch_case"],
        default_case_types: &["switch_default"],
        binary_types: &["binary_expression"],
        logical_operators: &["&&", "||", "??"],
        jump_types: &["break_statement", "continue_statement"],
        named_function_boundary_types: &[
            "function_declaration",
            "function_expression",
            "generator_function",
            "generator_function_declaration",
            "method_definition",
            "arrow_function",
        ],
        else_clause_types: &["else_clause"],
        ..cognitive_complexity::Config::empty()
    });

pub(crate) fn cognitive_complexity_config() -> &'static cognitive_complexity::Config {
    &JS_TS_COGNITIVE_CONFIG
}

fn has_strong_test_root(file: &ProjectFile) -> bool {
    let rel = brokk_bifrost_core::path_utils::rel_path_string(file);
    Path::new(&rel).components().any(|component| {
        let Component::Normal(name) = component else {
            return false;
        };
        let name = name.to_string_lossy();
        name.eq_ignore_ascii_case("test")
            || name.eq_ignore_ascii_case("tests")
            || name.eq_ignore_ascii_case("__tests__")
            || name.eq_ignore_ascii_case("spec")
            || name.eq_ignore_ascii_case("specs")
    })
}

fn has_node_test_filename(file: &ProjectFile) -> bool {
    let Some(file_name) = file.rel_path().file_name() else {
        return false;
    };
    let Some(extension) = file.rel_path().extension() else {
        return false;
    };
    let file_name = file_name.to_string_lossy();
    let extension = extension.to_string_lossy();
    let node_extension = extension.eq_ignore_ascii_case("js")
        || extension.eq_ignore_ascii_case("mjs")
        || extension.eq_ignore_ascii_case("cjs");
    node_extension
        && (file_name
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("test-"))
            || file_name
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("test_")))
}

pub(crate) fn path_contains_tests(file: &ProjectFile) -> bool {
    let Some(file_name) = file.rel_path().file_name() else {
        return false;
    };
    let file_name = file_name.to_string_lossy().to_ascii_lowercase();
    // Keep the existing suffix conventions for all JS/TS layouts. Node's
    // `test-*.js`/`test_*.js` convention is intentionally narrower: those
    // names are accepted only below a strong test root. In particular,
    // `testData/`, `fixtures/`, and arbitrary production directories do not
    // become test roots merely because a file starts with `test-`.
    file_name.contains(".test.")
        || file_name.contains(".spec.")
        || (has_strong_test_root(file) && has_node_test_filename(file))
}

pub(crate) fn hydrate_contains_tests(stored: bool, file: &ProjectFile) -> bool {
    stored || path_contains_tests(file)
}

pub(crate) fn contains_tests(file: &ProjectFile, source: &str, tree: &tree_sitter::Tree) -> bool {
    path_contains_tests(file)
        || brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(tree.root_node(), source)
}

pub(crate) fn synthesize_hydrated_module(file: &ProjectFile, source: &str, state: &mut FileState) {
    if !brokk_bifrost_js_ts::model::module_has_imports(state.imports.len()) {
        return;
    }
    let module = module_code_unit(file);
    state.top_level_declarations.push(module.clone());
    state.declarations.insert(module.clone());
    state
        .ranges
        .entry(module)
        .or_default()
        .push(brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_source_range(source));
}

pub(crate) fn synthesize_summary_module(
    file: &ProjectFile,
    source: &str,
    has_structured_imports: bool,
    projection: &mut SummaryFileProjection,
) {
    if !brokk_bifrost_js_ts::model::module_has_imports(usize::from(has_structured_imports)) {
        return;
    }
    let module = module_code_unit(file);
    projection.top_level_declarations.push(module.clone());
    projection.declarations.push(module.clone());
    projection
        .ranges
        .entry(module)
        .or_default()
        .push(brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_source_range(source));
}

static JS_TS_USAGE_STRATEGY: JsTsExportUsageGraphStrategy = JsTsExportUsageGraphStrategy::new();

fn js_ts_ecosystem() -> UsageEcosystem {
    UsageEcosystem::JavaScriptTypeScript
}

fn js_ts_reference_usage_strategy()
-> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
    &JS_TS_USAGE_STRATEGY
}

fn js_ts_reference_graph_backend()
-> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
    brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Legacy(&JsTsEdgePass)
}

fn js_ts_dead_code_support() -> DeadCodeSupport {
    DeadCodeSupport {
        strategy: Some(&JS_TS_USAGE_STRATEGY),
        bulk: Some(&JsTsDeadCodeBulk),
    }
}

/// The canonical owner a single-segment JS/TS external callee publishes, or
/// `None` when the owner names no external identity at all (#2598).
///
/// One rule for both dialects, because the binding structure it reads is the
/// same one. The callee has already failed to resolve by the time this runs, so
/// the only question left is what the file itself says about the owner name:
///
///   * bound by an import or `require` that names a package or runtime builtin
///     -- the owner is that module's identity. A default, namespace or
///     CommonJS module-object binding *is* the module, so the specifier is the
///     owner and `import p from 'path'` keys identically to
///     `import path from 'path'`. The specifier is read in its canonical
///     spelling, so `node:path` and `path` are one owner (#2609). Such a
///     binding names a shared mutable object, so the identity is published
///     only while this file proves it writes nothing to `member`: after
///     `cp.execSync = f`, `cp[key] = f`, `Object.assign(cp, ...)` or
///     `delete cp.execSync` the value read at the callee is no longer the
///     module's own and no external identity is published for it (#3427). A
///     named import binds a member *of* the module, and that member is itself
///     the owner: `import { Buffer } from 'buffer'` makes `Buffer.from` owner
///     `Buffer`, never `buffer`;
///   * bound by an import whose specifier is relative or absolute -- refused.
///     That specifier addresses a workspace file, so a call through it that did
///     not resolve is a resolution gap to fix, not an external surface to
///     model;
///   * bound by anything else in scope at the call -- a parameter, a local, a
///     class, a function, a catch binder -- refused. `opts.parse(x)` where
///     `opts` is a parameter names the parameter's runtime value, and no
///     authored summary can claim it;
///   * bound by nothing -- admitted as itself. `JSON`, `Buffer` and `crypto`
///     reach a call site with no binding anywhere in the file precisely because
///     they are the runtime's own globals.
///
/// The last arm is a definition check, not a reviewed table of global names. A
/// table would have to be kept current with several runtimes and would still
/// answer wrongly for a file that shadows one of its entries; the binding
/// question answers both cases from the file in hand.
fn js_ts_single_segment_external_owner(
    owner: &str,
    member: &str,
    site: &ExternalCalleeSite<'_>,
) -> Option<String> {
    let binder = compute_js_ts_import_binder(site.source, site.tree);
    if binder.has_competing_static_imports(owner) || binder.was_truncated(owner) {
        return None;
    }
    let Some(binding) = binder.binding(owner) else {
        // Nothing in the file binds the name at this point, so it is the
        // runtime's own global and is its own owner.
        let lexical = JsTsLexicalBindingIndex::build(site.tree.root_node(), site.source);
        return (!lexical.is_bound_at(owner, site.callee_start_byte)).then(|| owner.to_owned());
    };
    // A relative or absolute specifier addresses a workspace file rather than a
    // package, which is what `js_ts_module_identity` answers `None` for. The
    // same call folds Node's `node:` scheme away, so `node:fs` and `fs` mint one
    // owner (#2609).
    let root = site.tree.root_node();
    let lexical = binder.lexical_bindings()?;
    if lexical.implicit_require_may_rebind()
        && binder
            .binding_records_for(owner)
            .any(|event| brokk_bifrost_js_ts::syntax::is_import_require_event(root, event))
    {
        return None;
    }
    if binder
        .binding_records_for(owner)
        .any(|event| !event.is_static)
    {
        let ranges = lexical.binding_identifier_ranges_at(owner, site.callee_start_byte);
        let [range] = ranges.as_slice() else {
            return None;
        };
        let declaration = root.descendant_for_byte_range(range.start_byte, range.end_byte)?;
        let mut ancestor = declaration;
        let is_commonjs = loop {
            if ancestor.kind() == "variable_declarator" {
                break true;
            }
            if ancestor.kind() == "import_statement" {
                break false;
            }
            ancestor = ancestor.parent()?;
        };
        if is_commonjs {
            let use_site =
                root.descendant_for_byte_range(site.callee_start_byte, site.callee_start_byte + 1)?;
            if !brokk_bifrost_js_ts::syntax::exact_commonjs_binding(
                root,
                site.source,
                lexical,
                declaration,
                use_site,
            ) {
                return None;
            }
        }
    }
    let module = js_ts_module_identity(&binding.module_specifier)?;
    match binding.kind {
        ImportKind::Default | ImportKind::Namespace | ImportKind::CommonJsRequire => {
            // #3427: the binding is the shared module object, so the member
            // this callee reads is the module's own only while the file writes
            // nothing to it. The same #3406 proof the summary closure uses
            // answers that, and refusing here keeps every consumer of the exact
            // external member -- call bindings, the resolution surface, the
            // usage scans -- from asserting an exactness the module replaced.
            let lexical = binder
                .lexical_bindings()
                .expect("a computed import binder carries its lexical binding index");
            site.file_evidence
                .js_ts_module_member_writes
                .writes(
                    site.tree.root_node(),
                    site.source,
                    module.specifier,
                    lexical,
                    &binder,
                )
                .mutation_at(member, site.tree.root_node(), site.callee_start_byte)
                .is_none()
                .then(|| module.specifier.to_owned())
        }
        ImportKind::Named => Some(owner.to_owned()),
        // A glob binds no single name, so it cannot be what bound this owner.
        ImportKind::Glob => None,
    }
}

#[doc(hidden)]
pub struct JavascriptSupport;

pub(crate) fn is_js_ts_config_file(file: &ProjectFile) -> bool {
    brokk_bifrost_js_ts::tsconfig::is_workspace_config(file.rel_path())
        || matches!(
            file.rel_path().file_name().and_then(|name| name.to_str()),
            Some(
                "tsconfig.json"
                    | "jsconfig.json"
                    | "package.json"
                    | "package-lock.json"
                    | "npm-shrinkwrap.json"
                    | "pnpm-lock.yaml"
                    | "yarn.lock"
            )
        )
}

fn source_callable_application(
    owner: tree_sitter::Node<'_>,
    scope_step: &mut dyn FnMut() -> bool,
) -> Option<brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication> {
    use brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication;
    if !scope_step() {
        return None;
    }
    if (0..owner.child_count()).any(|index| {
        !scope_step()
            || owner
                .child(index)
                .is_some_and(|child| child.kind() == "async" || child.kind() == "*")
    }) {
        return None;
    }
    match owner.kind() {
        "arrow_function" => Some(SourceCallableApplication::JsArrow),
        "function_expression" => Some(SourceCallableApplication::JsOrdinaryFunction),
        _ => None,
    }
}

fn source_callable_initializer_matches(
    declaration: tree_sitter::Node<'_>,
    name: &Range,
    callable: &Range,
    scope_step: &mut dyn FnMut() -> bool,
) -> bool {
    scope_step()
        && declaration.kind() == "variable_declarator"
        && declaration.child_by_field_name("name").is_some_and(|node| {
            scope_step() && node.start_byte() == name.start_byte && node.end_byte() == name.end_byte
        })
        && declaration
            .child_by_field_name("value")
            .is_some_and(|node| {
                scope_step()
                    && node.start_byte() == callable.start_byte
                    && node.end_byte() == callable.end_byte
            })
        && declaration.parent().is_some_and(|parent| {
            scope_step()
                && parent.kind() == "lexical_declaration"
                && scope_step()
                && parent
                    .child(0)
                    .is_some_and(|keyword| keyword.kind() == "const")
        })
}

struct PreparedResultUse(JsTsCallResultUseIndex);

impl brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse
    for PreparedResultUse
{
    fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<
        &brokk_bifrost_analysis::analyzer::CallResultUseSite,
        brokk_bifrost_analysis::analyzer::CallResultUseOpenReason,
    > {
        self.0.at_span(start_byte, end_byte)
    }
}

/// Nodes that continue an optional chain through their callee or object.
const OPTIONAL_CHAIN_CONTINUATIONS: &[&str] = &[
    "call_expression",
    "member_expression",
    "subscript_expression",
    "instantiation_expression",
];

/// TypeScript type-only wrappers: the chain continues through them, but they
/// do not themselves continue it.
const TS_TYPE_WRAPPERS: &[&str] = &[
    "non_null_expression",
    "as_expression",
    "satisfies_expression",
    "type_assertion",
];

fn keeps_optional_chain_wrapper(node: tree_sitter::Node<'_>, kinds: &[&str]) -> Option<bool> {
    use brokk_bifrost_analysis::analyzer::structural::identity::MAX_COMPARISON_TREE_NODES;
    use semantic::syntax::{has_optional_chain_token, optional_chain_step};
    if !OPTIONAL_CHAIN_CONTINUATIONS.contains(&node.kind()) || has_optional_chain_token(node) {
        return Some(false);
    }
    // Descend through any mix of parentheses and type-only wrappers to the
    // expression this node continues. Parentheses anywhere on that path end
    // an optional chain inside them; type-only wrappers do not.
    let Some(mut operand) = optional_chain_step(node) else {
        return Some(false);
    };
    let mut grouped = false;
    let mut steps = 0;
    loop {
        steps += 1;
        if steps > MAX_COMPARISON_TREE_NODES {
            return None;
        }
        if TS_TYPE_WRAPPERS.contains(&operand.kind()) {
            let Some(next) = optional_chain_step(operand) else {
                return Some(false);
            };
            operand = next;
        } else if let Some(inner) = wrapper_content(Some(operand), kinds)? {
            grouped = true;
            operand = inner;
        } else {
            break;
        }
    }
    if !grouped {
        return Some(false);
    }
    let mut spine = operand;
    for _ in 0..MAX_COMPARISON_TREE_NODES {
        if OPTIONAL_CHAIN_CONTINUATIONS.contains(&spine.kind()) {
            if has_optional_chain_token(spine) {
                return Some(true);
            }
        } else if !TS_TYPE_WRAPPERS.contains(&spine.kind()) {
            return Some(false);
        }
        let Some(next) = optional_chain_step(spine) else {
            return Some(false);
        };
        spine = next;
    }
    None
}

struct JsTsDirectoryLinkConfigTargetsResource {
    state: std::sync::Mutex<Option<ChargedDirectoryLinkTargets>>,
}
struct ChargedDirectoryLinkTargets {
    targets:
        std::sync::Arc<brokk_bifrost_analysis::analyzer::languages::DirectoryLinkConfigTargets>,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}
impl brokk_bifrost_core::analyzer::outer_request::RequestResource
    for JsTsDirectoryLinkConfigTargetsResource
{
    fn close(&self) {
        *self.state.lock().expect("directory link targets poisoned") = None;
    }
}
enum TargetsOpenError {
    Cancelled,
    BudgetExceeded,
}

fn directory_link_config_targets(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<
    std::sync::Arc<brokk_bifrost_analysis::analyzer::languages::DirectoryLinkConfigTargets>,
    brokk_bifrost_analysis::analyzer::languages::DirectoryLinkConfigScanCancelled,
> {
    use brokk_bifrost_analysis::analyzer::languages::{
        DirectoryLinkConfigScanCancelled, DirectoryLinkConfigTargets,
        directory_link_retention_budget,
    };
    use brokk_bifrost_core::analyzer::outer_request::{RequestEntryKey, RequestResourceError};
    use brokk_bifrost_core::retention_budget::{AllocationCharge, RetainedBytes};
    use brokk_bifrost_js_ts::tsconfig::WorkspaceConfigExtendsTargets;
    let active = analyzer.active_query_cancellation();
    let is_cancelled = || {
        cancellation.is_some_and(|c| c.is_cancelled())
            || active.as_ref().is_some_and(|c| c.is_cancelled())
    };
    let run_scan = || -> Result<DirectoryLinkConfigTargets, TargetsOpenError> {
        let targets = brokk_bifrost_js_ts::tsconfig::workspace_config_extends_targets(
            analyzer.project(),
            &is_cancelled,
        )
        .map_err(|_| TargetsOpenError::Cancelled)?;
        Ok(match targets {
            WorkspaceConfigExtendsTargets::Paths(paths) => {
                DirectoryLinkConfigTargets::Paths(std::sync::Arc::new(paths))
            }
            WorkspaceConfigExtendsTargets::All => DirectoryLinkConfigTargets::All,
        })
    };
    if is_cancelled() {
        return Err(DirectoryLinkConfigScanCancelled);
    }
    if let (Some(request), owner, Some(caches)) = (
        brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request(),
        analyzer.request_memo_owner_id(),
        analyzer.snapshot_caches(),
    ) && owner != 0
    {
        let key = RequestEntryKey::JsTsDirectoryLinkConfigTargets {
            owner,
            project_generation: analyzer.project().analysis_generation(),
            input_epoch: brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
        };
        let resource = request.resource(key, || {
            let targets = run_scan()?;
            if is_cancelled() {
                return Err(TargetsOpenError::Cancelled);
            }
            let bytes = match &targets {
                DirectoryLinkConfigTargets::Paths(paths) => paths
                    .iter()
                    .map(|p| {
                        p.retained_bytes()
                            .saturating_add(std::mem::size_of::<usize>())
                    })
                    .fold(
                        std::mem::size_of::<std::collections::BTreeSet<String>>()
                            + std::mem::size_of::<JsTsDirectoryLinkConfigTargetsResource>()
                            + std::mem::size_of::<DirectoryLinkConfigTargets>(),
                        usize::saturating_add,
                    ),
                DirectoryLinkConfigTargets::All => 0,
            };
            let charge = AllocationCharge::acquire(directory_link_retention_budget(caches), bytes);
            if charge.resident_refused() {
                return Err(TargetsOpenError::BudgetExceeded);
            }
            Ok(std::sync::Arc::new(
                JsTsDirectoryLinkConfigTargetsResource {
                    state: std::sync::Mutex::new(Some(ChargedDirectoryLinkTargets {
                        targets: std::sync::Arc::new(targets),
                        _charge: charge,
                    })),
                },
            ))
        });
        return match resource {
            Ok(resource) => {
                let result = resource
                    .state
                    .lock()
                    .expect("directory link targets poisoned")
                    .as_ref()
                    .map(|state| std::sync::Arc::clone(&state.targets));
                if is_cancelled() {
                    Err(DirectoryLinkConfigScanCancelled)
                } else {
                    Ok(result
                        .unwrap_or_else(|| std::sync::Arc::new(DirectoryLinkConfigTargets::All)))
                }
            }
            Err(RequestResourceError::Open(TargetsOpenError::Cancelled)) => {
                Err(DirectoryLinkConfigScanCancelled)
            }
            Err(RequestResourceError::Open(TargetsOpenError::BudgetExceeded))
            | Err(RequestResourceError::Closed) => {
                if is_cancelled() {
                    Err(DirectoryLinkConfigScanCancelled)
                } else {
                    Ok(std::sync::Arc::new(DirectoryLinkConfigTargets::All))
                }
            }
        };
    }
    run_scan()
        .map(std::sync::Arc::new)
        .map_err(|_| DirectoryLinkConfigScanCancelled)
}

impl LanguageSupport for JavascriptSupport {
    fn has_infeasible_control_edge_candidate(
        &self,
        semantics: &brokk_bifrost_analysis::analyzer::semantic::ProcedureSemantics,
    ) -> bool {
        semantic::constant_string_selector::has_switch_case_candidate(semantics)
    }

    fn infeasible_control_edges(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        semantics: &brokk_bifrost_analysis::analyzer::semantic::ProcedureSemantics,
    ) -> Vec<brokk_bifrost_analysis::analyzer::semantic::ControlEdgeId> {
        semantic::constant_string_selector::infeasible_switch_edges(syntax, semantics)
    }

    fn directory_link_config_targets(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Result<
        std::sync::Arc<brokk_bifrost_analysis::analyzer::languages::DirectoryLinkConfigTargets>,
        brokk_bifrost_analysis::analyzer::languages::DirectoryLinkConfigScanCancelled,
    > {
        directory_link_config_targets(analyzer, cancellation)
    }

    fn directory_link_entry_requires_coverage(&self, file: &ProjectFile) -> bool {
        self.default_reads_directory_link_entry(file)
            || brokk_bifrost_js_ts::tsconfig::is_workspace_config(file.rel_path())
    }

    fn identity_optional_child(
        &self,
        parent: tree_sitter::Node<'_>,
        children: &[(Option<&'static str>, tree_sitter::Node<'_>)],
        index: usize,
    ) -> bool {
        parent.kind() == "expression_statement"
            && !children[index].1.is_named()
            && children[index].1.kind() == ";"
    }

    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["arguments", "array", "object"]
    }

    fn identity_keeps_child_wrapper(&self, node: tree_sitter::Node<'_>) -> Option<bool> {
        keeps_optional_chain_wrapper(node, self.identity_transparent_wrapper_kinds())
    }

    fn supports_light_adapter(&self) -> bool {
        true
    }

    /// Node.js hands callbacks to library calls (`fs.stat(path, cb)`,
    /// `http.createServer(handler)`) whose bodies are outside the workspace.
    /// The lowering binds each closure's value captures at its creation.
    fn unmodeled_callback_entry(&self) -> bool {
        true
    }

    fn light_adapter(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter>>
    {
        Some(Box::new(crate::analyzer::javascript::JavascriptAdapter))
    }

    fn prepare_call_result_use(
        &self,
        root: tree_sitter::Node<'_>,
        source: &str,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse>>
    {
        Some(Box::new(PreparedResultUse(JsTsCallResultUseIndex::new(
            root, source,
        ))))
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::ReceiverOnly
    }

    fn policy_lowering_identity(
        &self,
        _models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(
            brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer::identity(
                &semantic::JsTsSemanticLowerer::javascript(),
            ),
        )
    }

    fn source_callable_application(
        &self,
        owner: tree_sitter::Node<'_>,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication> {
        source_callable_application(owner, scope_step)
    }

    fn source_callable_initializer_matches(
        &self,
        declaration: tree_sitter::Node<'_>,
        name: &Range,
        callable: &Range,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> bool {
        source_callable_initializer_matches(declaration, name, callable, scope_step)
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily,
        language: Language,
        subject: &brokk_bifrost_analysis::analyzer::FactSubject,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        workspace_facts::answer(analyzer, family, language, subject)
    }
    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        // JS/TS diagnostics judge external imports against the activated npm
        // declaration surface and the retained npm discovery evidence (#1620).
        // Both hang off the analyzer that owns the workspace snapshot, which is
        // this one: a delegate passed on its own carries no snapshot caches and
        // would report every npm import as an unknown boundary.
        Some(diagnostics::collect_javascript_semantic_diagnostics(
            workspace, file, source,
        ))
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_js_ts::JavascriptKnowledge
    }

    fn build_analyzer(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
        config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        store_context: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        Ok(
            brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(
                JavascriptAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        is_js_ts_config_file(file)
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn type_flow_adapter(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic::type_flow::TypeFlowAdapter>
    {
        Some(&JavascriptSupport)
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        resolve_analyzer::<JavascriptAnalyzer>(analyzer)
            .map(|javascript| javascript.ranges_limited(unit, limit))
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        resolve_analyzer::<JavascriptAnalyzer>(analyzer)
            .map(|javascript| javascript.signatures_limited(unit, limit))
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        brokk_bifrost_analysis::analyzer::multi_analyzer::forward_query_provider::<JavascriptAnalyzer>(
            analyzer,
        )
    }

    fn ecosystem(&self) -> UsageEcosystem {
        js_ts_ecosystem()
    }

    fn dependency_pack_resolver(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver>{
        Some(&dependency_packs::NpmDependencyResolver)
    }

    fn is_file_dependency_input(&self, path: &std::path::Path) -> bool {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        self.dependency_pack_resolver()
            .expect("npm resolver")
            .dependency_inputs()
            .contains(&name)
            || matches!(name, "tsconfig.json" | "jsconfig.json")
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        js_ts_reference_usage_strategy()
    }

    fn bounded_type_resolution(
        &self,
        definitions: &brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup<'_>,
        language: Language,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    ) -> Option<
        brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
            brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome,
        >,
    > {
        definitions.set_language(language);
        Some(
            crate::analyzer::usages::get_type::resolve_js_ts_type_bounded(
                query.analyzer,
                definitions,
                query.file,
                language,
                query.source,
                query.tree,
                query.site,
                query.budget,
                None,
            ),
        )
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        js_ts_reference_graph_backend()
    }

    fn definition_declared_import_route(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        leading: &str,
        evidence: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyBoundaryEvidence,
    ) -> bool {
        let language = self.knowledge().language();

        let Some(index) =
            crate::analyzer::usages::js_ts_graph::cached_jsts_index(analyzer, language, None)
        else {
            return false;
        };
        index
            .import_bindings(file, leading)
            .any(|binding| evidence.declares_module_path(&binding.module_specifier))
    }

    fn definition_site_for_focus(
        &self,
        site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        tree: &tree_sitter::Tree,
        source: &str,
        _start: Option<usize>,
        _end: Option<usize>,
    ) -> brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
        crate::analyzer::usages::get_definition::js_ts::jsts_site_for_focus(
            site,
            tree.root_node(),
            source,
            self.knowledge().language(),
        )
    }

    fn definition_lexical_site<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &str,
        tree: Option<&tree_sitter::Tree>,
        site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    > {
        crate::analyzer::usages::get_definition::js_ts::destructured_require_lexical_site(
            analyzer,
            context,
            &request.file,
            self.knowledge().language(),
            source,
            tree,
            site,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &std::sync::Arc<str>,
        tree: &Option<tree_sitter::Tree>,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        go_session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    > {
        crate::analyzer::usages::get_definition::js_ts::resolve_definition_dispatch(
            analyzer,
            token,
            context,
            request,
            source,
            tree,
            site,
            operation,
            cancellation,
            go_session,
        )
    }

    fn allows_file_scope_caller_enclosing(&self, file: &ProjectFile, enclosing: &CodeUnit) -> bool {
        file_initializer::allows_enclosing(file, enclosing)
    }

    fn call_node_is_file_initializer_owned(
        &self,
        tree: &tree_sitter::Tree,
        call_range: Range,
        callee_range: Range,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> bool {
        file_initializer::call_is_owned(
            Language::JavaScript,
            tree,
            call_range,
            callee_range,
            cancellation,
        )
    }

    fn definition_call_reference_candidate(&self, node: tree_sitter::Node<'_>) -> bool {
        crate::analyzer::usages::get_definition::js_ts::jsts_call_reference_candidate(node)
    }

    fn dead_code(&self) -> DeadCodeSupport {
        js_ts_dead_code_support()
    }

    fn receiver_facts(&self) -> Option<&'static dyn ReceiverFactsFactory> {
        Some(&JsTsReceiverFacts)
    }

    fn local_declaration_binding_scope<'tree>(
        &self,
        node: tree_sitter::Node<'tree>,
    ) -> Option<LocalDeclarationBindingScope<'tree>> {
        js_ts_local_declaration_binding_scope(node)
    }

    fn scope_header<'tree>(
        &self,
        statement: tree_sitter::Node<'tree>,
    ) -> Option<ScopeHeader<'tree>> {
        js_ts_scope_header(statement)
    }

    fn single_segment_external_owner(
        &self,
        owner: &str,
        member: &str,
        site: &ExternalCalleeSite<'_>,
    ) -> Option<String> {
        js_ts_single_segment_external_owner(owner, member, site)
    }
}

#[doc(hidden)]
pub struct TypescriptSupport;

impl LanguageSupport for TypescriptSupport {
    fn has_infeasible_control_edge_candidate(
        &self,
        semantics: &brokk_bifrost_analysis::analyzer::semantic::ProcedureSemantics,
    ) -> bool {
        semantic::constant_string_selector::has_switch_case_candidate(semantics)
    }

    fn infeasible_control_edges(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        semantics: &brokk_bifrost_analysis::analyzer::semantic::ProcedureSemantics,
    ) -> Vec<brokk_bifrost_analysis::analyzer::semantic::ControlEdgeId> {
        semantic::constant_string_selector::infeasible_switch_edges(syntax, semantics)
    }

    fn directory_link_config_targets(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Result<
        std::sync::Arc<brokk_bifrost_analysis::analyzer::languages::DirectoryLinkConfigTargets>,
        brokk_bifrost_analysis::analyzer::languages::DirectoryLinkConfigScanCancelled,
    > {
        directory_link_config_targets(analyzer, cancellation)
    }

    fn directory_link_entry_requires_coverage(&self, file: &ProjectFile) -> bool {
        self.default_reads_directory_link_entry(file)
            || brokk_bifrost_js_ts::tsconfig::is_workspace_config(file.rel_path())
    }

    fn identity_optional_child(
        &self,
        parent: tree_sitter::Node<'_>,
        children: &[(Option<&'static str>, tree_sitter::Node<'_>)],
        index: usize,
    ) -> bool {
        parent.kind() == "expression_statement"
            && !children[index].1.is_named()
            && children[index].1.kind() == ";"
    }

    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["arguments", "array", "object"]
    }

    fn identity_keeps_child_wrapper(&self, node: tree_sitter::Node<'_>) -> Option<bool> {
        keeps_optional_chain_wrapper(node, self.identity_transparent_wrapper_kinds())
    }

    fn supports_light_adapter(&self) -> bool {
        true
    }

    /// Node.js hands callbacks to library calls (`fs.stat(path, cb)`,
    /// `http.createServer(handler)`) whose bodies are outside the workspace.
    /// The lowering binds each closure's value captures at its creation.
    fn unmodeled_callback_entry(&self) -> bool {
        true
    }

    fn light_adapter(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter>>
    {
        Some(Box::new(crate::analyzer::typescript::TypescriptAdapter))
    }

    fn prepare_call_result_use(
        &self,
        root: tree_sitter::Node<'_>,
        source: &str,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse>>
    {
        Some(Box::new(PreparedResultUse(JsTsCallResultUseIndex::new(
            root, source,
        ))))
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::ReceiverOnly
    }

    fn policy_lowering_identity(
        &self,
        _models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(
            brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer::identity(
                &semantic::JsTsSemanticLowerer::typescript(),
            ),
        )
    }

    fn source_callable_application(
        &self,
        owner: tree_sitter::Node<'_>,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication> {
        source_callable_application(owner, scope_step)
    }

    fn source_callable_initializer_matches(
        &self,
        declaration: tree_sitter::Node<'_>,
        name: &Range,
        callable: &Range,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> bool {
        source_callable_initializer_matches(declaration, name, callable, scope_step)
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily,
        language: Language,
        subject: &brokk_bifrost_analysis::analyzer::FactSubject,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        workspace_facts::answer(analyzer, family, language, subject)
    }
    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        // JS/TS diagnostics judge external imports against the activated npm
        // declaration surface and the retained npm discovery evidence (#1620).
        // Both hang off the analyzer that owns the workspace snapshot, which is
        // this one: a delegate passed on its own carries no snapshot caches and
        // would report every npm import as an unknown boundary.
        Some(diagnostics::collect_typescript_semantic_diagnostics(
            workspace, file, source,
        ))
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_js_ts::TypescriptKnowledge
    }

    fn build_analyzer(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
        config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        store_context: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        Ok(
            brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(
                TypescriptAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        is_js_ts_config_file(file)
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn call_argument_conversion_prover(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::usages::call_conversion::CallArgumentConversionProver>
{
        Some(&call_conversion::CALL_ARGUMENT_CONVERSION_PROVER)
    }

    fn type_flow_adapter(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic::type_flow::TypeFlowAdapter>
    {
        Some(&TypescriptSupport)
    }

    fn local_declaration_binding_scope<'tree>(
        &self,
        node: tree_sitter::Node<'tree>,
    ) -> Option<LocalDeclarationBindingScope<'tree>> {
        js_ts_local_declaration_binding_scope(node)
    }

    fn scope_header<'tree>(
        &self,
        statement: tree_sitter::Node<'tree>,
    ) -> Option<ScopeHeader<'tree>> {
        js_ts_scope_header(statement)
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        resolve_analyzer::<TypescriptAnalyzer>(analyzer)
            .map(|typescript| typescript.ranges_limited(unit, limit))
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        resolve_analyzer::<TypescriptAnalyzer>(analyzer)
            .map(|typescript| typescript.signatures_limited(unit, limit))
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        brokk_bifrost_analysis::analyzer::multi_analyzer::forward_query_provider::<TypescriptAnalyzer>(
            analyzer,
        )
    }

    fn ecosystem(&self) -> UsageEcosystem {
        js_ts_ecosystem()
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        js_ts_reference_usage_strategy()
    }

    fn bounded_type_resolution(
        &self,
        definitions: &brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup<'_>,
        language: Language,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    ) -> Option<
        brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
            brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome,
        >,
    > {
        definitions.set_language(language);
        Some(
            crate::analyzer::usages::get_type::resolve_js_ts_type_bounded(
                query.analyzer,
                definitions,
                query.file,
                language,
                query.source,
                query.tree,
                query.site,
                query.budget,
                None,
            ),
        )
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        js_ts_reference_graph_backend()
    }

    fn definition_declared_import_route(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        leading: &str,
        evidence: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyBoundaryEvidence,
    ) -> bool {
        let language = self.knowledge().language();

        let Some(index) =
            crate::analyzer::usages::js_ts_graph::cached_jsts_index(analyzer, language, None)
        else {
            return false;
        };
        index
            .import_bindings(file, leading)
            .any(|binding| evidence.declares_module_path(&binding.module_specifier))
    }

    fn allows_file_scope_caller_enclosing(&self, file: &ProjectFile, enclosing: &CodeUnit) -> bool {
        file_initializer::allows_enclosing(file, enclosing)
    }

    fn call_node_is_file_initializer_owned(
        &self,
        tree: &tree_sitter::Tree,
        call_range: Range,
        callee_range: Range,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> bool {
        file_initializer::call_is_owned(
            Language::TypeScript,
            tree,
            call_range,
            callee_range,
            cancellation,
        )
    }

    fn definition_call_reference_candidate(&self, node: tree_sitter::Node<'_>) -> bool {
        crate::analyzer::usages::get_definition::js_ts::jsts_call_reference_candidate(node)
    }

    fn definition_site_for_focus(
        &self,
        site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        tree: &tree_sitter::Tree,
        source: &str,
        _start: Option<usize>,
        _end: Option<usize>,
    ) -> brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
        crate::analyzer::usages::get_definition::js_ts::jsts_site_for_focus(
            site,
            tree.root_node(),
            source,
            self.knowledge().language(),
        )
    }

    fn definition_lexical_site<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &str,
        tree: Option<&tree_sitter::Tree>,
        site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    > {
        crate::analyzer::usages::get_definition::js_ts::destructured_require_lexical_site(
            analyzer,
            context,
            &request.file,
            self.knowledge().language(),
            source,
            tree,
            site,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &std::sync::Arc<str>,
        tree: &Option<tree_sitter::Tree>,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        go_session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    > {
        crate::analyzer::usages::get_definition::js_ts::resolve_definition_dispatch(
            analyzer,
            token,
            context,
            request,
            source,
            tree,
            site,
            operation,
            cancellation,
            go_session,
        )
    }

    fn dead_code(&self) -> DeadCodeSupport {
        js_ts_dead_code_support()
    }

    fn receiver_facts(&self) -> Option<&'static dyn ReceiverFactsFactory> {
        Some(&JsTsReceiverFacts)
    }

    fn single_segment_external_owner(
        &self,
        owner: &str,
        member: &str,
        site: &ExternalCalleeSite<'_>,
    ) -> Option<String> {
        js_ts_single_segment_external_owner(owner, member, site)
    }
}

/// One pass for both dialects: JavaScript and TypeScript are resolved together, so
/// `JavascriptSupport` and `TypescriptSupport` return this same object and the collector
/// runs it once. The two finalizations differ in node identity as well as product -- the
/// sites path is fqn-keyed like every other language, while the weights path is keyed by
/// `{file, fqn}` so same-named exports in different modules stay distinct.
struct JsTsEdgePass;

impl LanguageEdgePass for JsTsEdgePass {
    fn id(&self) -> EdgePassId {
        EdgePassId::JsTs
    }

    fn excluded_sources(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
    > {
        // One pass serves both dialects, so it names the refusals of each.
        let mut excluded = Vec::new();
        if let Some(javascript) = resolve_analyzer::<JavascriptAnalyzer>(analyzer) {
            excluded.extend(javascript.inner().selected_graph_source_exclusions()?);
        }
        if let Some(typescript) = resolve_analyzer::<TypescriptAnalyzer>(analyzer) {
            excluded.extend(typescript.inner().selected_graph_source_exclusions()?);
        }
        Ok(excluded)
    }

    fn edge_sites(&self, ctx: &EdgeSiteScanCtx<'_>) -> Option<LanguageEdgeSites> {
        let scope = AnalyzerQueryScope::new(ctx.analyzer);
        build_rooted_jsts_scoped_usage_edges(
            ctx.analyzer,
            scope.token(),
            ctx.scoped_callers,
            ctx.keep_file,
        )
        .map(|rooted| LanguageEdgeSites::Scoped(rooted.resolve(ctx.analyzer, ctx.cancellation)))
    }

    fn edge_weights(&self, ctx: &EdgeWeightScanCtx<'_>) -> Option<LanguageEdgeWeights> {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(ctx.analyzer);
        let edges = build_jsts_scoped_usage_edges(
            ctx.analyzer,
            scope.token(),
            EdgeNodeDomain::Graph(ctx.scoped_nodes),
            ctx.keep_file,
        );
        if scope.captured_read_incompleteness_count() != 0 {
            return Some(LanguageEdgeWeights::Unavailable(
                brokk_bifrost_analysis::analyzer::languages::LanguageEdgeFailure {
                    reason: "JS/TS graph evidence unavailable",
                    files: Vec::new(),
                },
            ));
        }
        edges.map(LanguageEdgeWeights::Scoped)
    }
}

/// One proof for both dialects, as with [`JsTsEdgePass`]: JavaScript and TypeScript
/// candidates share a bucket and one scoped build.
struct JsTsDeadCodeBulk;

impl DeadCodeBulkProof for JsTsDeadCodeBulk {
    fn id(&self) -> EdgePassId {
        EdgePassId::JsTs
    }

    fn needs_precise_scan(&self, _routing: DeadCodeRouting<'_>) -> bool {
        false
    }

    /// The cap is measured against JavaScript *and* TypeScript file counts summed,
    /// because one scoped build covers both, and its diagnostics say "JS/TS" rather than
    /// naming either dialect.
    fn preflight(&self, analyzer: &dyn IAnalyzer) -> DeadCodeBulkPreflight {
        DeadCodeBulkPreflight::Ready {
            label: "JS/TS",
            files: [Language::JavaScript, Language::TypeScript]
                .into_iter()
                .map(|language| analyzable_file_count(analyzer, language))
                .sum(),
        }
    }

    /// Keyed by `{file, fqn}`, and its product carries the per-node seed statuses the
    /// caller needs to tell a resolved export from an ambiguous or unseedable one.
    fn build(
        &self,
        analyzer: &dyn IAnalyzer,
        candidates: &[CodeUnit],
    ) -> Option<DeadCodeBulkEdges> {
        let mut nodes: HashSet<UsageNodeKey> = analyzer
            .all_declarations()
            .filter(|unit| {
                matches!(
                    language_for_target(unit),
                    Language::JavaScript | Language::TypeScript
                ) && !unit.is_synthetic()
                    && (unit.is_function() || unit.is_class() || unit.is_field())
            })
            .map(|unit| UsageNodeKey::from_unit(&unit))
            .collect();
        nodes.extend(candidates.iter().map(UsageNodeKey::from_unit));
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let edges = build_jsts_scoped_usage_edges(
            analyzer,
            scope.token(),
            EdgeNodeDomain::Closed(&nodes),
            |_| true,
        );
        if scope.captured_read_incompleteness_count() != 0 {
            return None;
        }
        edges.map(DeadCodeBulkEdges::Scoped)
    }
}

pub(super) fn is_js_ts_discovery_directory(rel_path: &std::path::Path) -> bool {
    !rel_path
        .components()
        .any(|component| component.as_os_str() == "node_modules")
}

mod dependency_packs {

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolverBounds;

    use brokk_bifrost_analysis::analyzer::workspace::READS_FILES_ONLY;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::Project;

    use crate::analyzer::JsTsDependencyPackAdapter;

    use crate::analyzer::resolve_js_ts_semantic_pack_dependencies;
    pub(crate) struct NpmDependencyResolver;

    impl DependencyResolver for NpmDependencyResolver {
        fn is_discovery_candidate(&self, rel_path: &std::path::Path) -> bool {
            // Acquisition and membership carry must select the same inputs,
            // including workspace manifests at every depth (#14051).
            super::dependency_evidence::is_js_ts_dependency_input(rel_path)
                && super::is_js_ts_discovery_directory(rel_path)
        }

        fn adapter(&self) -> &'static dyn DependencyPackAdapter {
            &JsTsDependencyPackAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            &["package.json", "package-lock.json", "npm-shrinkwrap.json"]
        }

        fn bounds(&self, _config: &AnalyzerConfig) -> DependencyResolverBounds {
            READS_FILES_ONLY
        }

        fn resolve(
            &self,
            config: &AnalyzerConfig,
            project: &dyn Project,
            _digests: &brokk_bifrost_core::content_digest::ContentDigestCache,
            _verifications: &brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications,
            limits: &DependencyPackLimits,
            cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> DependencyDiscoveryOutcome {
            resolve_js_ts_semantic_pack_dependencies(
                &config.js_ts.dependency_discovery,
                project,
                limits,
                cancellation,
            )
        }
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::js_ts::*;
    use tree_sitter::Tree;

    #[test]
    #[hardwon("#17729: a later export removed the earlier external owner")]
    fn top_level_export_preserves_prior_external_owner() {
        use brokk_bifrost_analysis::analyzer::languages::{
            ExternalCalleeFileEvidence, ExternalCalleeSite,
        };
        for (source, expected) in [
            (
                "const cp = require('child_process'); cp.execSync(); module.exports = cp;",
                Some("child_process"),
            ),
            (
                "const cp = require('child_process'); module.exports = cp; cp.execSync();",
                None,
            ),
            (
                "const cp = require('child_process'); (cp.execSync(), module.exports = cp);",
                None,
            ),
            (
                "const cp = require('child_process'); while(x) cp.execSync(); module.exports = cp;",
                None,
            ),
            (
                "const cp = require('child_process'); function f(){cp.execSync()} module.exports = cp;",
                None,
            ),
            (
                "const cp = require('child_process'); cp.execSync(); function f(){patch(cp)}",
                None,
            ),
            (
                "const cp = require('child_process'); cp.execSync(); export {cp};",
                None,
            ),
        ] {
            let tree = parse_javascript(source);
            let evidence = ExternalCalleeFileEvidence::default();
            let site = ExternalCalleeSite {
                source,
                tree: &tree,
                callee_start_byte: source.find("cp.execSync").unwrap(),
                file_evidence: &evidence,
            };
            assert_eq!(
                js_ts_single_segment_external_owner("cp", "execSync", &site).as_deref(),
                expected,
                "{source}"
            );
        }
    }

    fn parse_javascript(source: &str) -> Tree {
        brokk_bifrost_js_ts::test_support::parse_javascript(source)
    }

    fn parse_typescript(source: &str) -> Tree {
        brokk_bifrost_js_ts::test_support::parse_typescript(source)
    }

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon("162329a7af0f: RuleTester suites must remain in changed-test scope")]
    fn rule_tester_commonjs_suite_is_structurally_a_test() {
        let source = r#"
const RuleTester = require("../../../lib/rule-tester/rule-tester");
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, { valid: [], invalid: [] });
"#;
        let tree = parse_javascript(source);
        assert!(contains_tests(
            &ProjectFile::new(
                std::env::current_dir().expect("test working directory must be available"),
                "tests/lib/rules/rule.js",
            ),
            source,
            &tree
        ));
    }
    #[test]
    #[hardwon(
        "162329a7af0f: JavaScript and TypeScript RuleTester bindings must both be recognized"
    )]
    fn rule_tester_suite_detection_is_shared_with_typescript() {
        let source = r#"
const RuleTester = require("eslint");
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, { valid: [], invalid: [] });
"#;
        let tree = parse_typescript(source);
        assert!(contains_tests(
            &ProjectFile::new(
                std::env::current_dir().expect("test working directory must be available"),
                "tests/lib/rules/rule.ts",
            ),
            source,
            &tree
        ));

        let import_source = r#"import { RuleTester } from "eslint";
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, {});
"#;
        let import_tree = parse_typescript(import_source);
        assert!(
            brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                import_tree.root_node(),
                import_source
            )
        );
        let destructured_source = r#"const { RuleTester } = require("eslint");
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, {});
"#;
        let destructured_tree = parse_javascript(destructured_source);
        assert!(
            brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                destructured_tree.root_node(),
                destructured_source
            )
        );

        let member_source = r#"const RuleTester = require("eslint").RuleTester;
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, {});
"#;
        let member_tree = parse_javascript(member_source);
        assert!(
            brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                member_tree.root_node(),
                member_source
            )
        );

        let aliased_source = r#"const { RuleTester: RT } = require("eslint");
const tester = new RT({});
tester.run("rule", rule, {});
"#;
        let aliased_tree = parse_javascript(aliased_source);
        assert!(
            brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                aliased_tree.root_node(),
                aliased_source
            )
        );

        let default_source = r#"import RuleTester from "eslint";
const tester = new RuleTester({});
tester.run("rule", rule, {});
"#;
        let default_tree = parse_typescript(default_source);
        assert!(
            brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                default_tree.root_node(),
                default_source
            )
        );
    }
    #[test]
    #[hardwon("162329a7af0f: unrelated bindings and source text must not create a test scope")]
    fn rule_tester_detection_rejects_unrelated_bindings_and_text() {
        let cases = [
            r#"
const RuleTester = require("rule-tester");
const worker = new OtherTester({});
worker.run("rule", rule, {});
"#,
            r#"
const RuleTester = require("unrelated");
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, {});
"#,
            r#"
const RuleTester = require("rule-tester");
const ruleTester = new RuleTester({});
worker.run("rule", rule, {});
"#,
            r#"
// const RuleTester = require("rule-tester"); ruleTester.run("not a suite");
const text = "new RuleTester({}); ruleTester.run()";
"#,
            r#"
const RuleTester = require("rule-tester");
const ruleTester = new RuleTester({});
ruleTester["run"]("rule", rule, {});
"#,
            r#"
const RuleTester = require("not-eslint").RuleTester;
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, {});
"#,
            r#"
const { OtherTester: RuleTester } = require("eslint");
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, {});
"#,
            r#"
import RuleTester from "not-eslint";
const ruleTester = new RuleTester({});
ruleTester.run("rule", rule, {});
"#,
        ];

        for source in cases {
            let tree = parse_javascript(source);
            assert!(
                !brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                    tree.root_node(),
                    source
                ),
                "{source}"
            );
        }
    }
    #[test]
    #[hardwon(
        "c57bd22bfb18: Source-text matches such as emit/init/split were misclassified as test declarations"
    )]
    fn test_dsl_detection_uses_call_structure_and_callback_shape() {
        let positive_sources = [
            r#"describe("suite", () => {});"#,
            r#"test("case", function () {});"#,
            r#"it.only("case", async () => {});"#,
            r#"test.each(cases)("case", () => {});"#,
            r#"suite("suite", () => {});"#,
            r#"test("case", () => {}, 1000);"#,
            r#"test(caseName, () => {}, TIMEOUT_MS);"#,
            // AVA passes macro arguments after the implementation.
            r#"test("case", (t, input, expected) => {}, input, expected);"#,
            r#"test.concurrent.only("case", function* () {});"#,
        ];
        for source in positive_sources {
            let tree = parse_javascript(source);
            assert!(
                brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                    tree.root_node(),
                    source
                ),
                "{source}"
            );
        }

        let near_miss_sources = [
            // These ordinary production callees themselves contain the old
            // `it(` source-search needle at the end of their identifiers.
            r#"emit("event", () => {});"#,
            r#"init("runtime", () => {});"#,
            r#"split("value", () => {});"#,
            r#"const text = "describe(";"#,
            // A same-named helper without a test callback is not a DSL
            // declaration.
            r#"test("ordinary helper");"#,
            // A member subtest is analyzed inside test files but is not file
            // evidence: production APIs such as Yup's `schema.test` share it.
            r#"object.test("case", () => {});"#,
            r#"pattern.test(text);"#,
            // A function in a non-final slot is a helper argument, not a test body.
            r#"test(predicate => predicate.ready, record);"#,
            r#"test.custom.only("case", () => {});"#,
        ];
        for source in near_miss_sources {
            let tree = parse_javascript(source);
            assert!(
                !brokk_bifrost_js_ts::test_detection::js_ts_tree_contains_tests(
                    tree.root_node(),
                    source
                ),
                "{source}"
            );
        }
    }

    #[test]
    fn node_test_filename_requires_a_strong_test_root() {
        let production = "module.exports = function init(value) { return value; };";
        let cases = [
            ("test/parallel/test-http.js", true),
            ("test/parallel/test_http.js", true),
            ("test/embedding/test-api.mjs", true),
            ("testData/parallel/test-http.js", false),
            ("fixtures/test-http.js", false),
            ("lib/test-http.js", false),
            ("src/test-http.js", false),
            ("test/parallel/helper.js", false),
            ("test/parallel/test-http.ts", false),
        ];
        for (path, expected) in cases {
            let file = ProjectFile::new(
                std::env::current_dir().expect("test working directory must be available"),
                path,
            );
            let tree = parse_javascript(production);
            assert_eq!(contains_tests(&file, production, &tree), expected, "{path}");
        }
    }
    #[test]
    #[hardwon("c57bd22bfb18: conventional test suffixes must survive structural detection")]
    fn conventional_test_suffixes_remain_supported_without_source_text() {
        for path in ["src/parser.test.js", "src/parser.spec.ts"] {
            let file = ProjectFile::new(
                std::env::current_dir().expect("test working directory must be available"),
                path,
            );
            let tree = parse_javascript("");
            assert!(contains_tests(&file, "", &tree), "{path}");
        }
    }

    /// The byte where `name` starts at the end of the unique `anchor`.
    fn at(source: &str, anchor: &str, name: &str) -> usize {
        assert!(anchor.ends_with(name), "{anchor} must end with {name}");
        let start = source
            .find(anchor)
            .unwrap_or_else(|| panic!("{anchor} in {source}"));
        assert_eq!(
            source.rfind(anchor),
            Some(start),
            "{anchor} repeats in {source}"
        );
        start + anchor.len() - name.len()
    }

    /// The lexical answer for the `name` that ends `anchor`, as the answer
    /// variant with its declaration kind, and the start of the bound name.
    fn lexical_answer(
        language: Language,
        tree: &Tree,
        source: &str,
        anchor: &str,
        name: &str,
    ) -> Option<(String, usize)> {
        use brokk_bifrost_analysis::analyzer::lexical_definitions::{
            LexicalBindingResolution, resolve_lexical_binding,
        };
        let focus = at(source, anchor, name);
        match resolve_lexical_binding(
            language,
            tree.root_node(),
            source,
            focus,
            focus + name.len(),
            name,
        )? {
            LexicalBindingResolution::Parameter(definition) => Some((
                format!("Parameter {:?}", definition.kind),
                definition.name_range.start_byte,
            )),
            LexicalBindingResolution::OtherLocal(definition) => Some((
                format!("OtherLocal {:?}", definition.kind),
                definition.name_range.start_byte,
            )),
        }
    }

    #[test]
    #[hardwon(
        "97a35feae74c: quicksilver round 12 on brokk-bifrost-analysis: catch bindings lost to enclosing formals"
    )]
    fn catch_parameters_shadow_enclosing_formals() {
        const CATCH: &str = "OtherLocal CatchParameter";
        const FORMAL: &str = "Parameter Parameter";
        const LET: &str = "OtherLocal LocalVariable";
        // (source, reference anchor, expected kind, binder anchor). Every
        // reference reads `err`; `None` for the binder means no lexical answer.
        type Case = (
            &'static str,
            &'static str,
            &'static str,
            Option<&'static str>,
        );
        let shared: &[Case] = &[
            // The catch body, plain and destructured, shadows the formal.
            (
                "function f(err) { try { throw 1; } catch (err) { return err; } }",
                "return err",
                CATCH,
                Some("catch (err"),
            ),
            (
                "function f(err) { try { throw 1; } catch ({err}) { return err; } }",
                "return err",
                CATCH,
                Some("catch ({err"),
            ),
            (
                "function f(err) { try { throw 1; } catch ([err]) { return err; } }",
                "return err",
                CATCH,
                Some("catch ([err"),
            ),
            (
                "function f(err) { try { throw 1; } catch ({ cause: err }) { return err; } }",
                "return err",
                CATCH,
                Some("cause: err"),
            ),
            // Nested blocks and closures in the catch body still see it.
            (
                "function f(err) { try { throw 1; } catch (err) { if (err) { return () => err; } } }",
                "=> err",
                CATCH,
                Some("catch (err"),
            ),
            // A closure's own formal still shadows the catch parameter.
            (
                "function f() { try { throw 1; } catch (err) { return (err) => err; } }",
                "=> err",
                "Parameter LambdaParameter",
                Some("return (err"),
            ),
            // It shadows an outer lexical binding, not only formals.
            (
                "function f() { let err = 0; try { throw 1; } catch (err) { return err; } }",
                "return err",
                CATCH,
                Some("catch (err"),
            ),
            // The parameter name is its own declaration site.
            (
                "function f(err) { try { throw 1; } catch (err) { } }",
                "catch (err",
                CATCH,
                Some("catch (err"),
            ),
            // Negative controls: the try block, the finally block and the
            // code after the statement read the enclosing binding.
            (
                "function f(err) { try { use(err); } catch (err) { } finally { last(err); } return err; }",
                "use(err",
                FORMAL,
                Some("f(err"),
            ),
            (
                "function f(err) { try { use(err); } catch (err) { } finally { last(err); } return err; }",
                "last(err",
                FORMAL,
                Some("f(err"),
            ),
            (
                "function f(err) { try { use(err); } catch (err) { } finally { last(err); } return err; }",
                "return err",
                FORMAL,
                Some("f(err"),
            ),
            (
                "function f() { let err = 0; try { use(err); } catch (err) { } return err; }",
                "return err",
                LET,
                Some("let err"),
            ),
            // `catch { }` binds nothing.
            (
                "function f(err) { try { throw 1; } catch { return err; } }",
                "return err",
                FORMAL,
                Some("f(err"),
            ),
            (
                "function f() { try { throw 1; } catch { return err; } }",
                "return err",
                "",
                None,
            ),
        ];
        let typescript_only: &[Case] = &[(
            "function f(err: string) { try { throw 1; } catch (err: unknown) { return err; } }",
            "return err",
            CATCH,
            Some("catch (err"),
        )];
        let mut failures = Vec::new();
        for (language, cases) in [
            (Language::JavaScript, shared),
            (Language::TypeScript, shared),
            (Language::TypeScript, typescript_only),
        ] {
            for &(source, reference, kind, binder) in cases {
                let tree = match language {
                    Language::JavaScript => parse_javascript(source),
                    _ => parse_typescript(source),
                };
                assert!(!tree.root_node().has_error(), "{source}");
                let expected = binder.map(|binder| (kind.to_owned(), at(source, binder, "err")));
                let actual = lexical_answer(language, &tree, source, reference, "err");
                if actual != expected {
                    failures.push((language, source, reference, expected, actual));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A JavaScript `var` binds the whole callable, so a read names the
    /// nearest `var` declaration before it, or the first one after it when
    /// none precedes. Two mutation survivors of round 12 (#7632) needed the
    /// real JS hook: `scope_matching_local` comparing a `for (var ...)` binder
    /// with the focus the wrong way round, and `js_ts_hoisted_var_binder`
    /// choosing the earliest preceding `var` declarator.
    #[test]
    fn hoisted_var_reads_resolve_to_the_nearest_preceding_declaration() {
        let source = concat!(
            "function f(x) {\n",
            "  early(y);\n",
            "  var y = 1;\n",
            "  { var y = 2; }\n",
            "  near(y);\n",
            "  var y = 3;\n",
            "  for (var w of x) {}\n",
            "  for (var w of x) {}\n",
            "  after(w);\n",
            "}\n",
        );
        for (language, tree) in [
            (Language::JavaScript, parse_javascript(source)),
            (Language::TypeScript, parse_typescript(source)),
        ] {
            assert!(!tree.root_node().has_error(), "{source}");
            for (reference, name, kind, binder) in [
                // No `var y` precedes: the first one after the read names it.
                ("early(y", "y", "LocalVariable", "early(y);\n  var y"),
                // The nearest preceding `var`, even one inside a block.
                ("near(y", "y", "LocalVariable", "{ var y"),
                // The same holds for a `for (var ...)` binder.
                ("after(w", "w", "EnhancedForVariable", "{}\n  for (var w"),
            ] {
                assert_eq!(
                    lexical_answer(language, &tree, source, reference, name),
                    Some((format!("OtherLocal {kind}"), at(source, binder, name))),
                    "{language:?} {reference}"
                );
            }
        }
    }
}
