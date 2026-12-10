use crate::access_chain::{JsTsImportedMemberChainResolution, resolve_import_member_chain};
use crate::compatible_source::read_scan_candidate_source;
use crate::graph::common::enclosing_function_scope;
use crate::graph::hits::{
    record_declared_reference_hit, record_hit, record_import_hit, record_reexport_hit,
    record_self_receiver_hit, record_unproven_hit,
};
use crate::graph::receiver_analysis::JsTsReceiverFactProvider;
use crate::graph::resolver::{
    JsTsUsageIndex, browser_global_property_shape, is_static_member, member_name,
};
use crate::graph::source::declaration_ids_for_unit;
use crate::imports::{require_call_module_specifier, resolve_js_ts_imported_member_chain};
use crate::parse::{flow_dialect_blocks_extraction, js_ts_tree_sitter_language_for_file};
use crate::providers::{JsTsSource, with_usage_definitions};
use crate::syntax::{
    JsTsImportBinder, JsTsImportBindingResolution, JsTsLexicalBindingIndex,
    JsTsLexicalBindingScope, declarator_module_value_specifier, direct_pattern_binding,
    direct_property_definitions, for_each_parameter, is_declaration_identifier, is_function_like,
    is_named_function_expression_declaration, is_object_in_member_expression,
    is_property_key_in_member, js_ts_is_class_scope_kind, js_ts_string_literal_value,
    lexically_nested_type_declaration_name, nested_type_identifier_parts,
    object_literal_property_key_node, object_pattern_entries, pattern_binder_identifiers, slice,
    static_member_property, static_member_receiver, typescript_enclosing_enum_initializer,
};
use crate::ts_owners::ts_resolve_type_text_to_property_owners;
use crate::type_text::ts_type_annotation_text;
use brokk_bifrost_core::analyzer::js_ts_facts::{
    JsTsPropertyReceiverFact, JsTsReceiverBinding, JsTsSourceFacts,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
use brokk_bifrost_core::analyzer::tree_walk::{
    first_named_child_of_kind as first_named_child_in_children, unwrap_parenthesized_expression,
};
use brokk_bifrost_core::analyzer::usages::graph_core::{ImportEdge, ImportEdgeKind};
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::model::{ExportEntry, ExportIndex, ImportKind, UsageHit};
use brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure;
use brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec;
use brokk_bifrost_core::analyzer::usages::parsed_tree::{
    UsageCandidateParse, parse_usage_candidate,
};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverAnalysisOutcome, ReceiverValue,
};
use brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering;
use brokk_bifrost_core::analyzer::{
    BoundedDefinitionLookup, CodeUnit, CodeUnitIndex, Language, ProjectFile, Range,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::sync::Mutex;
use tree_sitter::Node;

const TARGET_BINDING: &str = "__target__";
const TARGET_VALUE_BINDING: &str = "__target_value__";
const TARGET_IMPORTED_VALUE_BINDING: &str = "__target_imported_value__";
const TARGET_OBJECT_BINDING: &str = "__target_object__";

/// What one seed scan found: the hits, and every file of the scan set whose
/// selected source the scan needed and could not acquire.
///
/// A source failure is a coverage contribution even when the scan has no hit,
/// so it travels beside the hits instead of being a variant of an error.
#[derive(Debug, Default)]
pub struct SeedScan {
    pub hits: BTreeSet<UsageHit>,
    /// Sorted and deduplicated.
    pub source_failures: Vec<SourceAcquisitionFailure>,
}

/// Scan `files` for uses of `target`.
///
/// Each scanned file is read from the selected project view and must be the
/// source `analyzer` indexed. A file the analyzer does not own is outside the
/// scan's domain and is skipped before any read; an owned file whose source is
/// unavailable or is not the indexed source is a `source_failures` entry.
#[allow(clippy::too_many_arguments)]
pub fn scan_files_for_seeds(
    host: &dyn JsTsSource,
    token: QueryToken<'_>,
    analyzer: &dyn CodeUnitIndex,
    index: &JsTsUsageIndex,
    files: &HashSet<ProjectFile>,
    target: &CodeUnit,
    seeds: &BTreeSet<(ProjectFile, String)>,
    language: Language,
    exported_local_property: Option<(&str, &BTreeSet<String>)>,
    cancellation: Option<&CancellationToken>,
) -> SeedScan {
    let exported_local_property_root = exported_local_property.map(|(root, _)| root);
    // `host` is the JS/TS analyzer for `language`, resolved by the caller's one
    // downcast; `analyzer` is the dispatching analyzer, which in a mixed workspace
    // spans every language and is what the declaration and range reads must go to.
    let collected: Mutex<BTreeSet<UsageHit>> = Mutex::new(BTreeSet::new());
    let unproven_collected: Mutex<BTreeSet<UsageHit>> = Mutex::new(BTreeSet::new());
    let failures_collected: Mutex<Vec<SourceAcquisitionFailure>> = Mutex::new(Vec::new());
    let browser_global_shape = (language == Language::JavaScript)
        .then(|| browser_global_property_shape(target))
        .flatten();
    let target_owner = analyzer.parent_of(target);
    let target_is_type_alias = host.is_type_alias(target);
    let target_member = (!target.is_file_scope()
        && !(target_is_type_alias && target_owner.is_none())
        && target_owner
            .as_ref()
            .is_none_or(|owner| !owner.is_module() && !owner.is_file_scope()))
    .then(|| member_name(target))
    .flatten();
    let browser_global_object = target_owner
        .is_none()
        .then(|| browser_global_shape.map(|(object, _)| object))
        .flatten()
        .filter(|_| target_is_unbound_browser_global_property(host, target));
    let lookup_only_local_property = language == Language::JavaScript
        && target_owner.is_none()
        && target_member.is_some()
        && exported_local_property_root.is_none()
        && (!analyzer.declarations(target.source()).contains(target)
            || (target.is_function()
                && function_target_has_non_program_local_receiver(host, target)));
    // Any ownerless JavaScript member with an exact same-file property
    // definition can use the lexical local-property route. Some generated
    // namespace assignments are also exposed on the declaration surface, so
    // limiting this to lookup-only units drops intermediate receiver reads such
    // as `proto.ml_metadata.Type` (#944).
    let direct_local_property =
        (language == Language::JavaScript && target_owner.is_none() && target_member.is_some())
            || exported_local_property_root.is_some();
    let direct_local_property_ranges = direct_local_property.then(|| analyzer.ranges(target));
    // A definition-lookup-only property has no declaration surface and no export,
    // so the only structured route to it from another file is the browser-script
    // global model the forward lookup already owns. Read the admissible receiver
    // chains once, out of the declaring file's own parse (#1777).
    let global_property_receivers = if lookup_only_local_property {
        collect_global_property_receivers(host, target)
    } else {
        Vec::new()
    };
    let target_property_receivers = target_member
        .as_deref()
        .map(|_| collect_target_property_receivers(host, target))
        .unwrap_or_default();
    let target_short = super::target_seed_identifier_from_owner(target, target_owner.as_ref());
    let reference_needle = target_member.as_deref().unwrap_or(&target_short);
    let target_owner_source = target_owner.as_ref().map(|owner| owner.source().clone());
    let script_global_bare_target = target_member.is_none()
        && unique_script_global_binding(host, analyzer, target, &target_short);

    let files_vec: Vec<&ProjectFile> = files.iter().collect();

    let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    files_vec.par_iter().for_each(|file| {
        context.run(|| {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return;
            }
            // Files no analyzer owns, or that no JS/TS grammar reads, are outside
            // the scan's domain: excluded before any read, they are not gaps.
            let Some(parser_language) = js_ts_tree_sitter_language_for_file(file, language) else {
                return;
            };
            if !analyzer.owns_source_file(file) {
                return;
            }
            // The text must be the source the analyzer indexed: byte ranges and facts
            // below are positions in it. A file that cannot be acquired is reported,
            // never dropped as if it held no usage.
            let source = match read_scan_candidate_source(analyzer, file) {
                Ok(source) => source,
                Err(failure) => {
                    let failure = SourceAcquisitionFailure::operational(failure.file, failure.detail);
                    failures_collected
                        .lock()
                        .expect("usage source failure collector mutex poisoned")
                        .push(failure);
                    return;
                }
            };
            if source.is_empty() {
                return;
            }
            let edges = index.matching_edges_for_importer(file, seeds);
            // A same-file reference must spell the declaration name. Importers may
            // instead spell an exported alias, whose identity is carried by `edges`
            // and `seeds` and is resolved structurally below.
            //
            // This raw-text rejection is exact for the matcher below, which
            // compares raw identifier node text: a file that does not contain the
            // needle cannot produce a same-file match, so skipping its parse loses
            // nothing. An identifier spelled with a Unicode escape (`\u0061`) is
            // missed by the matcher itself, not by this check; supporting it means
            // decoding identifier text in the matcher and in this rejection
            // together.
            if edges.is_empty() && !source.contains(reference_needle) {
                return;
            }
            let spec_id = if parser_language == tree_sitter_javascript::LANGUAGE.into() {
                "javascript:whole"
            } else if parser_language == tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into() {
                "typescript:whole"
            } else {
                "tsx:whole"
            };
            let default_cancellation = CancellationToken::default();
            let parsed = match parse_usage_candidate(
                analyzer,
                file,
                Ok(std::borrow::Cow::Borrowed(source.as_ref())),
                spec_id,
                ParseSpec::whole(&parser_language),
                cancellation.unwrap_or(&default_cancellation),
            ) {
                UsageCandidateParse::Parsed(parsed) => parsed,
                UsageCandidateParse::Omitted(failure) => {
                    failures_collected.lock().expect("usage source failure collector mutex poisoned").push(failure);
                    return;
                }
                UsageCandidateParse::Cancelled => return,
            };
            let tree = parsed.tree();
            let source = parsed.source();
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return;
            }
            let source_str: &str = source;
            if flow_dialect_blocks_extraction(file, tree.root_node(), source_str) {
                // Recovery over Flow syntax demotes real call tokens into `ERROR`
                // soup, where a reference is graded against a program the author
                // never wrote. A named-but-unproven hit is worse than none (#1786).
                return;
            }
            let tree_ref = tree;

            let cached_imports = index.binders_by_file.get(file).cloned().unwrap_or_default();

            let mut local_hits: BTreeSet<UsageHit> = BTreeSet::new();
            let mut local_unproven_hits: BTreeSet<UsageHit> = BTreeSet::new();
            let line_starts = parsed.line_starts();

            let target_self_file = *file == target.source();
            let mut binding_engine = LocalInferenceEngine::new(LocalInferenceConfig::default());
            for edge in &edges {
                if !edge_binds_bare_identifier(edge) {
                    continue;
                }
                let binding = if let Some((_, exported_names)) = exported_local_property {
                    let imports_exported_object = match &edge.kind {
                        ImportEdgeKind::Named(imported_name) => {
                            exported_names.contains(imported_name)
                        }
                        ImportEdgeKind::Default => exported_names.contains("default"),
                        ImportEdgeKind::Namespace | ImportEdgeKind::CommonJsRequire(_) => false,
                    };
                    if imports_exported_object {
                        TARGET_OBJECT_BINDING
                    } else {
                        TARGET_IMPORTED_VALUE_BINDING
                    }
                } else {
                    TARGET_BINDING
                };
                binding_engine.seed_symbol(edge.local_name.clone(), binding);
            }
            if target_self_file {
                binding_engine.seed_symbol(target_short.clone(), TARGET_BINDING);
            }

            let root = tree_ref.root_node();
            // The cached binder is built from canonical source facts so it can be
            // reused by graph construction, but exact position-sensitive proof
            // also needs the lexical scopes from this parsed candidate tree.
            let lexical_index = JsTsLexicalBindingIndex::build(root, source_str);
            let commonjs = crate::commonjs::CommonJsObjects::new(root, source_str, &lexical_index);
            let imports = cached_imports.with_lexical_bindings(root, lexical_index.clone());
            let file_is_script = host
                .source_facts(file)
                .is_some_and(|facts| !facts.facts.file_is_external_module);
            // The global-property model needs this file's bindings too: a reading file
            // that binds the receiver root reads its own object, exactly as it does in
            // the declaring file.
            let lexical_bindings = ((browser_global_object.is_some()
                || (direct_local_property && target_self_file))
                || !global_property_receivers.is_empty()
                || !target_property_receivers.is_empty()
                || script_global_bare_target)
                .then_some(lexical_index);
            // Local-property definitions read the declaring file's byte ranges, so
            // they stay confined to it. The validated browser-global identity is
            // workspace-wide and retains each reading file's lexical shadow index.
            let local_property_definitions = lexical_bindings
                .as_ref()
                .filter(|_| target_self_file)
                .and_then(|lexical_bindings| {
                    let target_member = target_member.as_deref()?;
                    let target_ranges = direct_local_property_ranges.as_deref()?;
                    let definitions = collect_local_property_definitions(
                        root,
                        source_str,
                        target_ranges,
                        target_member,
                        lexical_bindings,
                        exported_local_property_root,
                    );
                    (!definitions.is_empty()).then_some(definitions)
                });
            let initial_binding_engine = binding_engine.clone();
            let initial_type_binding_engine =
                LocalInferenceEngine::new(LocalInferenceConfig::default());
            let receiver_source_gaps = with_usage_definitions(host, token, |definitions| {
                let receiver_facts = JsTsReceiverFactProvider::new(
                    host,
                    definitions,
                    language,
                    file,
                    source_str,
                    root,
                    imports.clone(),
                );
                let mut scan_ctx = ScanCtx {
                    file,
                    source: source_str,
                    line_starts,
                    analyzer,
                    host,
                    definitions,
                    target,
                    target_is_type_alias,
                    target_short: &target_short,
                    target_member: target_member.as_deref(),
                    browser_global_object,
                    exported_local_property_root,
                    lookup_only_local_property,
                    local_property_definitions,
                    global_property_receivers: &global_property_receivers,
                    target_property_receivers: &target_property_receivers,
                    script_global_bare_target,
                    file_is_script,
                    edges: &edges,
                    seeds,
                    target_self_file,
                    target_is_static_member: is_static_member(target),
                    target_owner: target_owner.as_ref(),
                    target_owner_source: target_owner_source.as_ref(),
                    imports,
                    receiver_facts,
                    language,
                    lexical_bindings,
                    commonjs,
                    scope_stack: vec![HashMap::default()],
                    lexical_shadow_scopes: Vec::new(),
                    binding_engine,
                    type_binding_engine: initial_type_binding_engine.clone(),
                    target_object_parameters: HashMap::default(),
                    hits: &mut local_hits,
                    unproven_hits: &mut local_unproven_hits,
                };

                loop {
                    let parameter_count = scan_ctx.target_object_parameter_count();
                    scan_node(tree_ref.root_node(), &mut scan_ctx);
                    if scan_ctx.target_object_parameter_count() == parameter_count {
                        break;
                    }
                    scan_ctx.reset_for_additional_pass(
                        initial_binding_engine.clone(),
                        initial_type_binding_engine.clone(),
                    );
                }
                // External summaries read other files' sources; the ones this
                // file's scan could not acquire are this target's gaps too.
                scan_ctx.receiver_facts.take_source_gaps()
            });
            if !receiver_source_gaps.is_empty() {
                failures_collected
                    .lock()
                    .expect("usage source failure collector mutex poisoned")
                    .extend(receiver_source_gaps);
            }

            // Classify after every recording-path kind setter (#1638), while the
            // syntax tree can still distinguish field initializer reads (#7289).
            let knowledge: &dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge =
                match language {
                    Language::JavaScript => &crate::JavascriptKnowledge,
                    Language::TypeScript => &crate::TypescriptKnowledge,
                    _ => unreachable!("a JS/TS scan has a JS/TS language"),
                };
            let local_hits: BTreeSet<UsageHit> = local_hits
                .into_iter()
                .filter_map(|hit| {
                    let site = root.descendant_for_byte_range(hit.start_offset, hit.end_offset);
                    brokk_bifrost_core::analyzer::usages::common::classify_recursive_hit(
                        hit, target, site, knowledge,
                    )
                })
                .collect();

            if !local_hits.is_empty() {
                let mut sink = collected
                    .lock()
                    .expect("usage hit collector mutex poisoned");
                sink.extend(local_hits);
            }
            if !local_unproven_hits.is_empty() {
                let mut sink = unproven_collected
                    .lock()
                    .expect("usage unproven hit collector mutex poisoned");
                sink.extend(local_unproven_hits);
            }
        })
    });

    let mut hits = collected
        .into_inner()
        .expect("usage hit collector mutex poisoned");
    let mut unproven_hits = unproven_collected
        .into_inner()
        .expect("usage unproven hit collector mutex poisoned");
    // A site can carry an editor-only proven edge and an independent runtime
    // uncertainty edge. UsageHit identity intentionally ignores proof and kind,
    // so remove the duplicate explicitly before merging; BTreeSet collection
    // order is not a proof-precedence contract.
    unproven_hits.retain(|hit| !hits.contains(hit));
    hits.extend(unproven_hits);
    let mut source_failures = failures_collected
        .into_inner()
        .expect("usage source failure collector mutex poisoned");
    source_failures.sort();
    source_failures.dedup();
    SeedScan {
        hits,
        source_failures,
    }
}

fn function_target_has_non_program_local_receiver(
    host: &dyn JsTsSource,
    target: &CodeUnit,
) -> bool {
    let Some(facts) = host.source_facts(target.source()) else {
        return false;
    };
    let declarations = declaration_ids_for_unit(&facts, target);
    facts.facts.property_receivers.iter().any(|property| {
        declarations.contains(&property.declaration)
            && matches!(property.binding, JsTsReceiverBinding::Local)
    })
}

fn unique_script_global_binding(
    host: &dyn JsTsSource,
    analyzer: &dyn CodeUnitIndex,
    target: &CodeUnit,
    name: &str,
) -> bool {
    let target_fqn = target.fq_name();
    let mut candidates = analyzer.definitions(&target_fqn).filter(|candidate| {
        crate::graph::source::code_unit_is_script_global_binding(host, candidate, name)
    });
    candidates.next().as_ref() == Some(target) && candidates.next().is_none()
}

pub struct ScanCtx<'a> {
    pub file: &'a ProjectFile,
    pub source: &'a str,
    pub line_starts: &'a [usize],
    pub analyzer: &'a dyn CodeUnitIndex,
    /// The JS/TS host for `language`, resolved once by `scan_files_for_seeds`, for the
    /// parts of the scan that call the host-parameterized owner resolution.
    host: &'a dyn JsTsSource,
    definitions: &'a dyn BoundedDefinitionLookup,
    pub(super) target: &'a CodeUnit,
    /// Whether the queried TypeScript declaration is a type alias. A top-level
    /// alias carries a synthetic file-name path segment in its rendered short
    /// name, but that segment is not a member owner and the alias has no value
    /// binding in the term namespace.
    target_is_type_alias: bool,
    /// Top-level identifier (the class/function/field's own name component).
    target_short: &'a str,
    /// For members, the member name (e.g. `foo` in `BaseClass.foo`); otherwise None.
    target_member: Option<&'a str>,
    /// Exact host object for a parentless browser-global property such as `window.Promise`.
    browser_global_object: Option<&'a str>,
    /// Parentless JS direct-property targets that are definition-only in practice remain
    /// available for exact, same-file definition lookup and targeted usage scans.
    lookup_only_local_property: bool,
    /// An exported local property can cross a module boundary only through
    /// a target-specific import edge.
    exported_local_property_root: Option<&'a str>,
    local_property_definitions: Option<Vec<LocalPropertyDefinition>>,
    /// Receiver chains the declaring file binds at program scope in a browser
    /// script, so any other script reading the same chain reads this target.
    global_property_receivers: &'a [GlobalPropertyReceiver],
    /// Structured receiver chains from the target declaration. These chains let
    /// destructuring preserve a nested property owner such as
    /// `const { response } = request; response.headers`.
    target_property_receivers: &'a [GlobalPropertyReceiver],
    /// A unique program-scope declaration in a classic script. Other classic
    /// scripts share this bare binding; modules and lexical shadows do not.
    script_global_bare_target: bool,
    file_is_script: bool,
    /// Import edges from this file that resolve to the target's seed set.
    edges: &'a [ImportEdge],
    /// Exported names that resolve to the target, including local and re-export aliases.
    seeds: &'a BTreeSet<(ProjectFile, String)>,
    /// True when this scan is over the target's own defining file (used to also catch
    /// in-file references that don't go through an import binding).
    target_self_file: bool,
    target_is_static_member: bool,
    target_owner: Option<&'a CodeUnit>,
    target_owner_source: Option<&'a ProjectFile>,
    imports: JsTsImportBinder,
    receiver_facts: JsTsReceiverFactProvider<'a, 'a>,
    pub(super) language: Language,
    lexical_bindings: Option<JsTsLexicalBindingIndex>,
    commonjs: crate::commonjs::CommonJsObjects,
    scope_stack: Vec<HashMap<String, LocalBinding>>,
    lexical_shadow_scopes: Vec<HashSet<String>>,
    binding_engine: LocalInferenceEngine<&'static str>,
    type_binding_engine: LocalInferenceEngine<()>,
    target_object_parameters: HashMap<CodeUnit, HashSet<usize>>,
    pub hits: &'a mut BTreeSet<UsageHit>,
    pub unproven_hits: &'a mut BTreeSet<UsageHit>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LocalBinding {
    Other,
    KnownUnrelated,
    TargetReceiver,
    /// The declared TypeScript contract names the target, while precise runtime
    /// evidence names a different structurally compatible owner. This is an
    /// editor navigation edge, not an exact runtime usage.
    DeclaredTargetReceiver,
    /// Runtime evidence is unresolved, so the exact usage remains unproven,
    /// while the untouched declared contract still supplies an editor edge.
    ConflictedDeclaredTargetReceiver,
    /// The symbol's visible constructor assignments name two different
    /// classes. This inference is flow-insensitive, so it cannot say which
    /// assignment reaches a later use; the symbol stays declared and
    /// unresolved rather than taking whichever class was seen first (#2717,
    /// the TypeScript edition of the #2495 rule).
    Conflicted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LocalPropertyDefinition {
    receiver_root: String,
    receiver_members: Vec<String>,
    scope: JsTsLexicalBindingScope,
    property_range: Range,
    aliases: Vec<LocalPropertyReceiverAlias>,
    receiver_owner_binding: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LocalPropertyReceiverAlias {
    receiver_root: String,
    receiver_members: Vec<String>,
    binding_scope: Option<JsTsLexicalBindingScope>,
    enclosing_class_range: Option<(usize, usize)>,
    enclosing_function_range: Option<(usize, usize)>,
}

/// A receiver chain (`WLT`, or `WLT.Inner`) whose root the declaring file binds
/// at program scope in a browser script. Only the spelling crosses the file
/// boundary: the declaring file's byte ranges mean nothing in a reading file.
#[derive(Clone, Debug, Eq, PartialEq)]
struct GlobalPropertyReceiver {
    root: String,
    members: Vec<String>,
}

fn collect_target_property_receivers(
    host: &dyn JsTsSource,
    target: &CodeUnit,
) -> Vec<GlobalPropertyReceiver> {
    let mut receivers = collect_target_property_receivers_matching(host, target, |_, _| true);
    receivers
        .sort_by(|left, right| (&left.root, &left.members).cmp(&(&right.root, &right.members)));
    receivers.dedup();
    receivers
}

fn collect_target_property_receivers_matching(
    host: &dyn JsTsSource,
    target: &CodeUnit,
    mut accepts: impl FnMut(&JsTsSourceFacts, &JsTsPropertyReceiverFact) -> bool,
) -> Vec<GlobalPropertyReceiver> {
    let Some(facts) = host.source_facts(target.source()) else {
        return Vec::new();
    };
    let declarations = declaration_ids_for_unit(&facts, target);
    facts
        .facts
        .property_receivers
        .iter()
        .filter(|property| {
            declarations.contains(&property.declaration) && accepts(&facts.facts, property)
        })
        .map(|property| GlobalPropertyReceiver {
            root: property.receiver_root.clone(),
            members: property.members.clone(),
        })
        .collect()
}

/// The receiver chains through which another script can read `target_member`
/// off the target's declaring file.
///
/// This is the inverse's half of forward's
/// `jsts_cross_file_dotted_receiver_has_global_identity`: the declaring file
/// must be a browser script rather than an external module, and each chain's
/// root must be one of that script's program-scope bindings -- that is, a
/// property of the one shared global object.
fn collect_global_property_receivers(
    host: &dyn JsTsSource,
    target: &CodeUnit,
) -> Vec<GlobalPropertyReceiver> {
    collect_target_property_receivers_matching(host, target, |facts, property| {
        !facts.file_is_external_module && matches!(property.binding, JsTsReceiverBinding::Program)
    })
}

fn target_is_unbound_browser_global_property(host: &dyn JsTsSource, target: &CodeUnit) -> bool {
    let Some(facts) = host.source_facts(target.source()) else {
        return false;
    };
    let declarations = declaration_ids_for_unit(&facts, target);
    facts.facts.property_receivers.iter().any(|property| {
        declarations.contains(&property.declaration)
            && matches!(property.binding, JsTsReceiverBinding::Unbound)
    })
}

fn collect_local_property_definitions(
    root: Node<'_>,
    source: &str,
    target_ranges: &[Range],
    target_member: &str,
    lexical_bindings: &JsTsLexicalBindingIndex,
    required_receiver: Option<&str>,
) -> Vec<LocalPropertyDefinition> {
    direct_property_definitions(root, source, target_ranges, target_member)
        .into_iter()
        .filter_map(|fact| {
            let receiver_root = slice(fact.receiver.root, source);
            if required_receiver.is_some_and(|required| {
                receiver_root != required || !fact.receiver.members.is_empty()
            }) {
                return None;
            }
            let scope = lexical_bindings
                .binding_scope_at(receiver_root, fact.receiver.root.start_byte())?;
            let mut definition = LocalPropertyDefinition {
                receiver_root: receiver_root.to_string(),
                receiver_members: fact
                    .receiver
                    .members
                    .into_iter()
                    .map(|member| slice(member, source).to_string())
                    .collect(),
                scope,
                property_range: fact.property_range,
                aliases: Vec::new(),
                receiver_owner_binding: this_alias_owner_binding(
                    fact.receiver.root,
                    source,
                    lexical_bindings,
                ),
            };
            definition.aliases = chained_assignment_aliases_for_local_property(
                root,
                source,
                lexical_bindings,
                &definition,
            );
            Some(definition)
        })
        .collect()
}

fn chained_assignment_aliases_for_local_property(
    root: Node<'_>,
    source: &str,
    lexical_bindings: &JsTsLexicalBindingIndex,
    definition: &LocalPropertyDefinition,
) -> Vec<LocalPropertyReceiverAlias> {
    let mut latest_declarator = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= definition.property_range.start_byte {
            continue;
        }
        if node.kind() == "variable_declarator"
            && let Some(name) = node.child_by_field_name("name")
            && name.kind() == "identifier"
            && slice(name, source) == definition.receiver_root
            && lexical_bindings.binding_scope_for_binder(name) == Some(definition.scope)
            && latest_declarator
                .is_none_or(|latest: Node<'_>| latest.start_byte() < node.start_byte())
        {
            latest_declarator = Some(node);
        }

        push_named_children_reversed(node, &mut stack);
    }

    let Some(mut expression) = latest_declarator.and_then(|node| node.child_by_field_name("value"))
    else {
        return Vec::new();
    };
    let mut aliases = Vec::new();
    loop {
        expression = unwrap_parenthesized_expression(expression);
        if expression.kind() != "assignment_expression" {
            break;
        }
        let (Some(left), Some(right)) = (
            expression.child_by_field_name("left"),
            expression.child_by_field_name("right"),
        ) else {
            break;
        };
        if let Some(alias) = local_property_receiver_alias(left, source, lexical_bindings) {
            aliases.push(alias);
        }
        expression = right;
    }
    aliases
}

fn local_property_receiver_alias(
    node: Node<'_>,
    source: &str,
    lexical_bindings: &JsTsLexicalBindingIndex,
) -> Option<LocalPropertyReceiverAlias> {
    let mut current = node;
    let mut members = Vec::new();
    while current.kind() == "member_expression" {
        let property = current.child_by_field_name("property")?;
        if !matches!(
            property.kind(),
            "property_identifier" | "private_property_identifier"
        ) {
            return None;
        }
        let member = slice(property, source);
        if member.is_empty() {
            return None;
        }
        members.push(member.to_string());
        current = current.child_by_field_name("object")?;
    }
    members.reverse();

    let receiver_root = slice(current, source);
    if receiver_root.is_empty() {
        return None;
    }
    match current.kind() {
        "identifier" => Some(LocalPropertyReceiverAlias {
            receiver_root: receiver_root.to_string(),
            receiver_members: members,
            binding_scope: lexical_bindings.binding_scope_at(receiver_root, current.start_byte()),
            enclosing_class_range: None,
            enclosing_function_range: enclosing_function_range(current),
        })
        .filter(|alias| alias.binding_scope.is_some()),
        "this" => {
            enclosing_class_range(current).map(|enclosing_class_range| LocalPropertyReceiverAlias {
                receiver_root: receiver_root.to_string(),
                receiver_members: members,
                binding_scope: None,
                enclosing_class_range: Some(enclosing_class_range),
                enclosing_function_range: enclosing_function_range(current),
            })
        }
        _ => None,
    }
}

fn enclosing_class_range(mut node: Node<'_>) -> Option<(usize, usize)> {
    loop {
        if js_ts_is_class_scope_kind(node.kind()) {
            return Some((node.start_byte(), node.end_byte()));
        }
        node = node.parent()?;
    }
}

fn enclosing_function_range(mut node: Node<'_>) -> Option<(usize, usize)> {
    loop {
        if matches!(
            node.kind(),
            "arrow_function"
                | "function_declaration"
                | "function_expression"
                | "generator_function"
                | "generator_function_declaration"
                | "method_definition"
        ) {
            return Some((node.start_byte(), node.end_byte()));
        }
        node = node.parent()?;
    }
}

/// The constructor/prototype binding whose `this` value a local alias names.
///
/// Both `Server = function () { const self = this; ... }` and a function in
/// `Object.assign(Server.prototype, { open() { const self = this; ... } })`
/// describe the same receiver family. The binding and prototype are read from
/// tree-sitter fields; no source-text path parsing is involved.
fn this_alias_owner_binding(
    alias: Node<'_>,
    source: &str,
    lexical_bindings: &JsTsLexicalBindingIndex,
) -> Option<String> {
    let alias_name = simple_identifier_text(alias, source)?;
    let alias_scope = lexical_bindings.binding_scope_at(alias_name, alias.start_byte())?;
    let mut root = alias;
    while let Some(parent) = root.parent() {
        root = parent;
    }

    let mut binding = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "variable_declarator"
            && let (Some(name), Some(value)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            )
            && simple_identifier_text(name, source) == Some(alias_name)
            && value.kind() == "this"
            && lexical_bindings.binding_scope_for_binder(name) == Some(alias_scope)
        {
            if binding.replace(node).is_some() {
                return None;
            }
            continue;
        }
        push_named_children_reversed(node, &mut stack);
    }

    enclosing_function_node(binding?).and_then(|function| {
        local_function_binding_name(function, source)
            .map(str::to_string)
            .or_else(|| object_assign_prototype_owner(function, source))
    })
}

fn enclosing_function_node(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        if is_function_like(node.kind()) {
            return Some(node);
        }
        node = node.parent()?;
    }
}

fn object_assign_prototype_owner(function: Node<'_>, source: &str) -> Option<String> {
    let entry = function
        .parent()
        .filter(|parent| matches!(parent.kind(), "pair" | "object"))?;
    let object = if entry.kind() == "object" {
        entry
    } else {
        entry.parent().filter(|parent| parent.kind() == "object")?
    };
    let arguments = object
        .parent()
        .filter(|parent| parent.kind() == "arguments")?;
    let call = arguments
        .parent()
        .filter(|parent| parent.kind() == "call_expression")?;
    let callee = call.child_by_field_name("function")?;
    let callee_receiver = static_member_receiver(callee, source)?;
    if simple_identifier_text(callee_receiver.root, source) != Some("Object")
        || callee_receiver.members.len() != 1
        || slice(callee_receiver.members[0], source) != "assign"
    {
        return None;
    }
    let prototype = arguments.named_child(0)?;
    let prototype_receiver = static_member_receiver(prototype, source)?;
    if prototype_receiver.members.len() != 1
        || slice(prototype_receiver.members[0], source) != "prototype"
    {
        return None;
    }
    simple_identifier_text(prototype_receiver.root, source).map(str::to_string)
}

fn local_property_read_matches(
    object: Node<'_>,
    property: Node<'_>,
    source: &str,
    lexical_bindings: &JsTsLexicalBindingIndex,
    definitions: &[LocalPropertyDefinition],
) -> bool {
    let Some(receiver) = local_property_receiver_alias(object, source, lexical_bindings) else {
        return false;
    };
    definitions.iter().any(|definition| {
        let direct = definition.receiver_root == receiver.receiver_root
            && definition.receiver_members == receiver.receiver_members
            && receiver.binding_scope == Some(definition.scope);
        let definition_is_available = definition.property_range.end_byte <= property.start_byte()
            || later_object_literal_definition_is_captured(object, &definition.property_range);
        let alias = definition.aliases.iter().any(|alias| {
            alias.receiver_root == receiver.receiver_root
                && alias.receiver_members == receiver.receiver_members
                && alias.binding_scope == receiver.binding_scope
                && alias.enclosing_class_range == receiver.enclosing_class_range
                && (alias.enclosing_function_range != receiver.enclosing_function_range
                    || definition.property_range.end_byte <= property.start_byte())
        });
        direct && definition_is_available || alias
    })
}

/// Whether `object` spells one of the target's global receiver chains, in a
/// file that binds none of it.
///
/// Forward diverts a locally bound receiver to same-file resolution
/// (`jsts_exact_local_dotted_candidates`), so a reading file that binds the
/// root at all is reading its own object and disproves the global read. This
/// also keeps the declaring file itself on the local-property model, where the
/// root is bound by construction.
fn global_property_read_matches(object: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    if ctx.global_property_receivers.is_empty() {
        return false;
    }
    let Some(receiver) = static_member_receiver(object, ctx.source) else {
        return false;
    };
    let receiver_root = slice(receiver.root, ctx.source);
    if ctx.lexically_bound_at(receiver_root, receiver.root.start_byte()) {
        return false;
    }
    ctx.global_property_receivers.iter().any(|chain| {
        chain.root == receiver_root
            && chain.members.len() == receiver.members.len()
            && chain
                .members
                .iter()
                .zip(&receiver.members)
                .all(|(expected, actual)| expected == slice(*actual, ctx.source))
    })
}

impl ScanCtx<'_> {
    fn target_object_parameter_count(&self) -> usize {
        self.target_object_parameters
            .values()
            .map(HashSet::len)
            .sum()
    }

    fn reset_for_additional_pass(
        &mut self,
        binding_engine: LocalInferenceEngine<&'static str>,
        type_binding_engine: LocalInferenceEngine<()>,
    ) {
        self.scope_stack.clear();
        self.scope_stack.push(HashMap::default());
        self.lexical_shadow_scopes.clear();
        self.binding_engine = binding_engine;
        self.type_binding_engine = type_binding_engine;
    }

    /// Whether `name` has a lexical binding covering `byte` in this file. A
    /// bound name is the file's own, which disproves every global-identity
    /// read of the same spelling.
    fn lexically_bound_at(&self, name: &str, byte: usize) -> bool {
        self.lexical_bindings
            .as_ref()
            .is_some_and(|bindings| bindings.is_bound_at(name, byte))
    }

    fn is_bare_browser_global_read(&self, name: &str, byte: usize) -> bool {
        self.browser_global_object.is_some()
            && self.target_member == Some(name)
            && !self.lexically_bound_at(name, byte)
    }

    fn binds_target(&self, ident: &str, byte: usize) -> bool {
        if self.is_lexically_shadowed(ident) || !self.import_binding_is_active_at(ident, byte) {
            return false;
        }
        let local_resolution = self.binding_engine.resolve_symbol(ident);
        if local_resolution.as_precise().is_some_and(|targets| {
            targets.contains(TARGET_BINDING)
                || targets.contains(TARGET_VALUE_BINDING)
                || targets.contains(TARGET_IMPORTED_VALUE_BINDING)
        }) {
            return true;
        }
        if self.binding_engine.is_shadowed(ident) {
            return false;
        }
        if self.target.is_file_scope()
            && self.edges.iter().any(|edge| {
                edge.local_name == ident && matches!(edge.kind, ImportEdgeKind::Namespace)
            })
        {
            return true;
        }
        if self
            .edges
            .iter()
            .any(|edge| edge.local_name == ident && edge_binds_bare_identifier(edge))
        {
            return true;
        }
        if self.script_global_bare_target && self.file_is_script && ident == self.target_short {
            return true;
        }
        // In the target's own file, the bare class/function name is itself a reference
        // worth reporting (covers `BaseClass.foo()` and `extends BaseClass` written in
        // the same file).
        self.target_self_file && ident == self.target_short
    }

    fn binds_target_type(&self, ident: &str, byte: usize) -> bool {
        if self.type_binding_engine.is_shadowed(ident)
            || !self.import_binding_is_active_at(ident, byte)
        {
            return false;
        }
        if self
            .edges
            .iter()
            .any(|edge| edge.local_name == ident && edge_binds_bare_identifier(edge))
        {
            return true;
        }
        self.target_self_file && ident == self.target_short
    }

    fn seed_stable_target_value(&mut self, binder: Node<'_>) {
        let name = slice(binder, self.source);
        if self
            .imports
            .lexical_bindings()
            .expect("candidate binder has lexical scopes")
            .is_binding_reassigned_at(name, binder.start_byte())
        {
            return;
        }
        // Preserve provenance for receiver expressions as well as callable
        // aliases. The identifier visitor separately decides whether a bare
        // value read is a reference to the declaration itself.
        self.lexical_shadow_scopes
            .last_mut()
            .expect("candidate walk has a lexical scope")
            .remove(name);
        self.binding_engine
            .seed_symbol(name.to_string(), TARGET_VALUE_BINDING);
    }

    fn binds_target_value(&self, ident: &str, byte: usize) -> bool {
        self.binds_precise_target(ident, TARGET_VALUE_BINDING, byte)
    }

    fn binds_imported_target_value(&self, ident: &str, byte: usize) -> bool {
        self.binds_precise_target(ident, TARGET_IMPORTED_VALUE_BINDING, byte)
    }

    fn binds_target_object(&self, ident: &str, byte: usize) -> bool {
        self.binds_precise_target(ident, TARGET_OBJECT_BINDING, byte)
    }

    fn binds_precise_target(&self, ident: &str, target: &str, byte: usize) -> bool {
        self.import_binding_is_active_at(ident, byte)
            && self
                .binding_engine
                .resolve_symbol(ident)
                .as_precise()
                .is_some_and(|targets| targets.contains(target))
    }

    // The value/type inference environments do not model every hoisted or
    // named-self binding. Published lexical identity is authoritative for
    // imports, including reads before a local var's declaration.
    fn import_binding_is_active_at(&self, ident: &str, byte: usize) -> bool {
        !self.edges.iter().any(|edge| edge.local_name == ident)
            || matches!(
                self.imports.binding_at(ident, byte),
                JsTsImportBindingResolution::Exact(_)
            )
    }

    fn shadows_import_binding(&self, ident: &str) -> bool {
        (self.is_lexically_shadowed(ident)
            && (self.target_self_file && ident == self.target_short
                || self
                    .edges
                    .iter()
                    .any(|edge| edge.local_name == ident && edge_binds_bare_identifier(edge))))
            || (self.binding_engine.is_shadowed_in_non_root_scope(ident)
                && self
                    .edges
                    .iter()
                    .any(|edge| edge.local_name == ident && edge_binds_bare_identifier(edge)))
    }

    fn enter_lexical_shadow_scope(&mut self) {
        self.lexical_shadow_scopes.push(HashSet::default());
    }

    fn exit_lexical_shadow_scope(&mut self) {
        self.lexical_shadow_scopes.pop();
    }

    fn declare_lexical_shadow(&mut self, name: String) {
        if let Some(scope) = self.lexical_shadow_scopes.last_mut() {
            scope.insert(name);
        }
    }

    fn is_lexically_shadowed(&self, name: &str) -> bool {
        super::is_name_shadowed_in_scopes(&self.lexical_shadow_scopes, name)
    }
}

fn edge_binds_bare_identifier(edge: &ImportEdge) -> bool {
    !matches!(
        edge.kind,
        ImportEdgeKind::Namespace | ImportEdgeKind::CommonJsRequire(_)
    )
}

fn scan_node(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    enum Frame<'tree> {
        Enter(Node<'tree>),
        Exit { scope: bool, lexical: bool },
    }
    let mut stack = vec![Frame::Enter(node)];
    while let Some(frame) = stack.pop() {
        let node = match frame {
            Frame::Enter(node) => node,
            Frame::Exit { scope, lexical } => {
                if scope {
                    ctx.scope_stack.pop();
                    ctx.binding_engine.exit_scope();
                    ctx.type_binding_engine.exit_scope();
                }
                if lexical {
                    ctx.exit_lexical_shadow_scope();
                }
                continue;
            }
        };
        let kind = node.kind();
        register_lexical_type_shadow(node, ctx);
        let introduces_lexical_shadow_scope = matches!(kind, "program" | "statement_block")
            || (matches!(kind, "function_expression" | "generator_function")
                && node.child_by_field_name("name").is_some());
        if introduces_lexical_shadow_scope {
            ctx.enter_lexical_shadow_scope();
        }

        let introduces_scope = matches!(
            kind,
            "statement_block"
                | "arrow_function"
                | "function_expression"
                | "generator_function"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
        ) || node.child_by_field_name("type_parameters").is_some();
        if introduces_scope {
            ctx.binding_engine.enter_scope();
            ctx.type_binding_engine.enter_scope();
            register_function_parameters(node, ctx);
            seed_target_object_function_parameters(node, ctx);
            register_named_function_expression_shadow(node, ctx);
            ctx.scope_stack.push(HashMap::default());
            register_scope_parameters(node, ctx);
            super::for_each_type_parameter_name(node, ctx.source, |name| {
                ctx.type_binding_engine.declare_shadow(name.to_string());
            });
        }
        if kind == "statement_block" {
            register_scope_binding_shadows(node, ctx);
        }
        stack.push(Frame::Exit {
            scope: introduces_scope,
            lexical: introduces_lexical_shadow_scope,
        });

        // Skip import statements outright - bindings declared there are not usages.
        if matches!(
            kind,
            "import_statement" | "import_clause" | "import_specifier" | "namespace_import"
        ) {
            if kind == "import_statement" {
                handle_import_statement(node, ctx);
            }
            continue;
        }
        // An export specifier's `name` forwards the referenced symbol, whereas its
        // optional `alias` declares the outward-facing name. Retain the forwarding
        // occurrence for IDE references, but classify it separately so agent/search
        // usage results can omit binding-only noise.
        if kind == "export_specifier" {
            handle_export_specifier(node, ctx);
            continue;
        }
        if kind == "expression_statement"
            && is_commonjs_export_statement(node, ctx.source, &ctx.commonjs)
        {
            if let Some(value) = node
                .named_child(0)
                .and_then(|assignment| assignment.child_by_field_name("right"))
            {
                stack.push(Frame::Enter(value));
            }
            continue;
        }

        if kind == "variable_declarator" {
            handle_module_value_destructuring(node, ctx);
            if !binds_module_value(node, ctx) {
                register_local_binding(node, ctx);
                register_declaration(node, ctx);
            }
        }
        if kind == "for_in_statement" {
            register_for_in_destructuring_bindings(node, ctx);
        }

        match kind {
            "nested_type_identifier" => handle_nested_type_identifier(node, ctx),
            "identifier" | "type_identifier" | "shorthand_property_identifier" => {
                handle_identifier_candidate(node, ctx);
            }
            "member_expression" | "subscript_expression" => handle_member_expression(node, ctx),
            "call_expression" | "new_expression" => {
                register_target_object_call_arguments(node, ctx)
            }
            "object" => handle_contextual_object_literal(node, ctx),
            "jsx_opening_element" | "jsx_self_closing_element" => handle_jsx_attributes(node, ctx),
            _ => {}
        }

        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        stack.extend(children.into_iter().rev().map(Frame::Enter));
    }
}

/// Function and lexical declarations bind throughout their containing scope.
/// Read direct declaration nodes before their scope body, so a same-named local
/// callback cannot resolve to an outer queried target before its declaration.
fn register_scope_binding_shadows(scope: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let retains_owner_member_binding = scope_is_target_owner_body(scope, ctx);
    let mut cursor = scope.walk();
    for child in scope.named_children(&mut cursor) {
        let declaration = child
            .child_by_field_name("declaration")
            .filter(|_| child.kind() == "export_statement")
            .unwrap_or(child);
        match declaration.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if let Some(name) = declaration.child_by_field_name("name") {
                    register_unrelated_lexical_target_shadow(name, ctx);
                }
            }
            "lexical_declaration" => {
                let mut declarations = declaration.walk();
                for declarator in declaration.named_children(&mut declarations) {
                    if declarator.kind() != "variable_declarator" {
                        continue;
                    }
                    // Module-value bindings resolve through the import graph.
                    // They must not hide their imported target.
                    if binds_module_value(declarator, ctx) {
                        continue;
                    }
                    if let Some(pattern) = declarator.child_by_field_name("name") {
                        if retains_owner_member_binding && pattern_binds_target_member(pattern, ctx)
                        {
                            continue;
                        }
                        for binder in pattern_binder_identifiers(pattern) {
                            register_unrelated_lexical_target_shadow(binder, ctx);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn scope_is_target_owner_body(scope: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    if ctx.target_member.is_none() {
        return false;
    }
    let Some(owner) = ctx.target_owner else {
        return false;
    };
    let Some(body_owner) = scope.parent() else {
        return false;
    };
    if !matches!(
        body_owner.kind(),
        "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
    ) {
        return false;
    }
    let owner_range = Range {
        start_byte: body_owner.start_byte(),
        end_byte: body_owner.end_byte(),
        start_line: 0,
        end_line: 0,
    };
    ctx.analyzer
        .ranges(owner)
        .iter()
        .any(|range| range.contains(&owner_range))
}

fn pattern_binds_target_member(pattern: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    let Some(target_member) = ctx.target_member else {
        return false;
    };
    pattern.kind() == "identifier" && slice(pattern, ctx.source) == target_member
}

/// A named function expression binds its name only inside its own body. Its
/// name is still a declaration, not a usage, and an unrelated same-named
/// expression must shadow an imported or enclosing target binding there.
fn register_named_function_expression_shadow(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if !matches!(node.kind(), "function_expression" | "generator_function") {
        return;
    }
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    let text = slice(name, ctx.source);
    if text.is_empty() || is_target_declaration_binding(name, text, ctx, true) {
        return;
    }
    ctx.declare_lexical_shadow(text.to_string());
}

fn register_unrelated_lexical_target_shadow(name: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let text = slice(name, ctx.source);
    if text.is_empty() {
        return;
    }
    ctx.declare_lexical_shadow(text.to_string());
}

fn register_lexical_type_shadow(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if let Some(name) = lexically_nested_type_declaration_name(node, ctx.source)
        && name == ctx.target_short
    {
        ctx.type_binding_engine.declare_shadow(name.to_string());
    }
}

/// Emit an `Import`-binding hit for each ESM `import` specifier whose local
/// binding resolves to the target (per `ctx.edges`). This makes LSP
/// find-references report the import line, while the call-graph / relevance
/// surfaces (which filter `Import` hits) stay import-free. Members are imported
/// through their owner rather than by their own name, so member targets emit
/// nothing here — mirroring the Python graph's `handle_import_candidate`.
fn handle_import_statement(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if ctx.target_member.is_some() {
        return;
    }
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        match current.kind() {
            // `{ Target }` or `{ Orig as Alias }`: the local binding is the alias
            // when present, else the imported name; the token that *is* the target
            // is always the imported-name node.
            "import_specifier" => {
                let name = current.child_by_field_name("name");
                let local = current.child_by_field_name("alias").or(name);
                if let (Some(name_node), Some(local_node)) = (name, local) {
                    let local_name = slice(local_node, ctx.source);
                    if ctx.edges.iter().any(|edge| edge.local_name == local_name) {
                        record_import_hit(name_node, ctx);
                    }
                }
            }
            // `import Target from "…"`: the default binding is a bare `identifier`
            // child of the clause (named/namespace bindings are their own nodes).
            "import_clause" => {
                let mut cursor = current.walk();
                for child in current.named_children(&mut cursor) {
                    if child.kind() != "identifier" {
                        continue;
                    }
                    let local_name = slice(child, ctx.source);
                    if ctx.edges.iter().any(|edge| {
                        edge.local_name == local_name
                            && matches!(edge.kind, ImportEdgeKind::Default)
                    }) {
                        record_import_hit(child, ctx);
                    }
                }
            }
            // `import * as Target from "..."`: a file-scope query names the
            // imported module object itself, so its alias token is the import
            // binding hit. Member queries continue to resolve the property
            // token through `namespace_member_matches_target` below (#2305).
            "namespace_import" if ctx.target.is_file_scope() => {
                let mut cursor = current.walk();
                for child in current.named_children(&mut cursor) {
                    if child.kind() != "identifier" {
                        continue;
                    }
                    let local_name = slice(child, ctx.source);
                    if ctx.edges.iter().any(|edge| {
                        edge.local_name == local_name
                            && matches!(edge.kind, ImportEdgeKind::Namespace)
                    }) {
                        record_import_hit(child, ctx);
                    }
                }
            }
            _ => {}
        }
        let mut cursor = current.walk();
        for child in current.named_children(&mut cursor) {
            stack.push(child);
        }
    }
}

fn register_local_binding(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let lhs = slice(name_node, ctx.source);
    if lhs.is_empty() {
        return;
    }
    let Some(value_node) = node.child_by_field_name("value") else {
        register_declarator_pattern_shadows(name_node, ctx);
        return;
    };

    if matches!(name_node.kind(), "object_pattern" | "array_pattern") {
        register_declarator_pattern_shadows(name_node, ctx);
        if name_node.kind() == "object_pattern" {
            if expression_carries_target_object(value_node, ctx)
                || expression_resolves_to_target_owner(value_node, ctx)
            {
                seed_target_destructuring_bindings(name_node, ctx);
            }
            seed_target_owner_destructuring_binding(name_node, value_node, ctx);
        } else if expression_iterates_target_owner(value_node, ctx) {
            // `const [{ texture }] = frames` destructures ONE ELEMENT of the
            // iterable, which is the same question `for (const { texture } of
            // frames)` asks and the same answer the forward route reads for
            // the key (#2039).
            let mut cursor = name_node.walk();
            for element in name_node.named_children(&mut cursor) {
                if element.kind() == "object_pattern" {
                    seed_target_destructuring_bindings(element, ctx);
                }
            }
        }
        return;
    }

    if is_target_declaration_binding(name_node, lhs, ctx, true) {
        if ctx.target_member.is_some_and(|member| member == lhs) {
            ctx.binding_engine
                .seed_symbol(lhs.to_string(), TARGET_VALUE_BINDING);
        }
        return;
    }

    ctx.binding_engine.declare_shadow(lhs.to_string());

    if expression_carries_target_object(value_node, ctx) {
        ctx.binding_engine
            .seed_symbol(lhs.to_string(), TARGET_OBJECT_BINDING);
        return;
    }
    if expression_resolves_to_target_value(value_node, ctx) {
        ctx.seed_stable_target_value(name_node);
        return;
    }
    let rhs = match value_node.kind() {
        "identifier" | "type_identifier" => slice(value_node, ctx.source),
        _ => return,
    };
    if rhs.is_empty()
        || !ctx.import_binding_is_active_at(rhs, value_node.start_byte())
        || ctx.binding_engine.resolve_symbol(rhs).is_unknown()
    {
        return;
    }
    ctx.binding_engine.alias_symbol(lhs.to_string(), rhs);
}

/// Records object-pattern field labels when a typed `for .. of` iterable yields the target owner.
fn register_for_in_destructuring_bindings(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if node
        .child_by_field_name("operator")
        .is_none_or(|operator| operator.kind() != "of")
    {
        return;
    }
    let Some(iterable) = node.child_by_field_name("right") else {
        return;
    };
    if !expression_iterates_target_owner(iterable, ctx) {
        return;
    }
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    if left.kind() == "object_pattern" {
        let pattern = left;
        seed_target_destructuring_bindings(pattern, ctx);
    }
}

fn seed_target_destructuring_bindings(pattern: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(target_member) = ctx.target_member else {
        return;
    };
    // The key is the field reference on its own, whatever the entry binds from
    // it: a renamed entry can bind a further pattern (`{ texture: { width } }`)
    // instead of one name, which leaves the key a reference all the same.
    for entry in object_pattern_entries(pattern) {
        if slice(entry.key, ctx.source) != target_member {
            continue;
        }
        // The introduced local is separately seeded only to carry that field
        // value through later expressions.
        record_hit(entry.key, ctx);
        if let Some(local) = entry.binder
            && !slice(local, ctx.source).is_empty()
        {
            ctx.seed_stable_target_value(local);
        }
    }
}

/// Whether the declarator's initializer is a module value: a `require` call, or
/// a call whose explicit type argument names an imported module (#2160).
///
/// Such a declarator introduces names the import binder already bound to that
/// module's exports, so this scan must leave them to the import graph rather
/// than declare them local shadows that hide their own imported target.
fn binds_module_value(declarator: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    declarator_module_value_specifier(declarator, ctx.source, &ctx.imports).is_some()
}

/// A RENAMED destructuring entry over a module value names an export of that
/// module without binding it, so its key is a read of that export (#2160).
///
/// `const { useBaseQuery: originImpl } = await vi.importActual<typeof M>('./m')`
/// reads `useBaseQuery` off `M`'s export surface and binds the value to
/// `originImpl`. The identifier walk cannot report the key, because a pattern
/// key sits in a declaration position; the read is recorded here instead, off
/// the same declarator the import binder read. #2039 answers that key forward
/// through the call's type argument, so the inverse has to answer it too or the
/// census reports a forward-only finding.
///
/// A shorthand entry (`const { Client } = require('./lib')`) is left alone: its
/// one token both names the export and binds the local, and this scan reports a
/// module binder as a binding rather than a usage. Members are named through
/// their owner rather than by their own name, so a member target emits nothing
/// here -- the same rule `handle_import_statement` states for an ESM specifier.
///
/// Both halves of the remaining test are needed. The initializer's module
/// specifier ties the local to the module it destructures, which keeps a
/// same-named local shadowing an import from claiming the import's edge; the
/// edge then ties that module to the queried target's file, which this scan
/// cannot resolve specifiers to on its own.
fn handle_module_value_destructuring(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if ctx.target_member.is_some() {
        return;
    }
    let Some(pattern) = node.child_by_field_name("name") else {
        return;
    };
    if pattern.kind() != "object_pattern" {
        return;
    }
    let Some(module_specifier) = declarator_module_value_specifier(node, ctx.source, &ctx.imports)
    else {
        return;
    };
    for entry in object_pattern_entries(pattern) {
        // A shorthand entry's binder IS its key: one token that names and binds.
        let Some(binder) = entry.binder.filter(|node| node.id() != entry.key.id()) else {
            continue;
        };
        let local = slice(binder, ctx.source);
        let imported_name = slice(entry.key, ctx.source);
        let bound_here = ctx.imports.bindings_for(local).any(|binding| {
            binding.kind == ImportKind::Named
                && binding.imported_name.as_deref() == Some(imported_name)
                && binding.module_specifier == module_specifier
        });
        if !bound_here {
            continue;
        }
        if ctx.edges.iter().any(|edge| {
            edge.local_name == local
                && matches!(&edge.kind, ImportEdgeKind::Named(exported) if exported == imported_name)
        }) {
            record_hit(entry.key, ctx);
        }
    }
}

fn seed_target_owner_destructuring_binding(
    pattern: Node<'_>,
    value: Node<'_>,
    ctx: &mut ScanCtx<'_>,
) {
    let Some(value_receiver) = static_member_receiver(value, ctx.source) else {
        return;
    };
    let value_root = slice(value_receiver.root, ctx.source);
    for target_receiver in ctx.target_property_receivers {
        if value_root != target_receiver.root
            || value_receiver.members.len() > target_receiver.members.len()
            || !value_receiver
                .members
                .iter()
                .zip(&target_receiver.members)
                .all(|(actual, expected)| slice(*actual, ctx.source) == expected)
        {
            continue;
        }
        seed_target_owner_pattern_path(
            pattern,
            &target_receiver.members[value_receiver.members.len()..],
            ctx,
        );
    }
}

fn seed_target_owner_pattern_path(pattern: Node<'_>, owner_path: &[String], ctx: &mut ScanCtx<'_>) {
    let mut stack = vec![(pattern, owner_path)];
    while let Some((pattern, owner_path)) = stack.pop() {
        let Some((next_member, remaining)) = owner_path.split_first() else {
            seed_target_destructuring_bindings(pattern, ctx);
            continue;
        };
        let mut cursor = pattern.walk();
        for property in pattern.named_children(&mut cursor) {
            let (key_node, value_node) = match property.kind() {
                "shorthand_property_identifier_pattern" => (property, property),
                "pair_pattern" => {
                    let (Some(key), Some(value)) = (
                        property.child_by_field_name("key"),
                        property.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    (key, value)
                }
                "object_assignment_pattern" => {
                    let Some(left) = property.child_by_field_name("left") else {
                        continue;
                    };
                    (left, left)
                }
                _ => continue,
            };
            if slice(key_node, ctx.source) != next_member {
                continue;
            }
            if remaining.is_empty()
                && let Some(local) = direct_pattern_binding(value_node)
            {
                let local = slice(local, ctx.source);
                if !local.is_empty() {
                    ctx.binding_engine
                        .seed_symbol(local.to_string(), TARGET_OBJECT_BINDING);
                }
                continue;
            }
            let nested = match value_node.kind() {
                "assignment_pattern" | "object_assignment_pattern" => {
                    value_node.child_by_field_name("left")
                }
                _ => Some(value_node),
            };
            if let Some(nested) = nested.filter(|node| node.kind() == "object_pattern") {
                stack.push((nested, remaining));
            }
        }
    }
}

fn expression_carries_target_object(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    match node.kind() {
        "this" => this_receiver_matches_target(node, ctx),
        "identifier" | "type_identifier" => {
            let text = slice(node, ctx.source);
            ctx.binds_target_object(text, node.start_byte())
        }
        "call_expression" => node
            .child_by_field_name("function")
            .and_then(|callee| simple_identifier_text(callee, ctx.source))
            .is_some_and(|callee| ctx.binds_target(callee, node.start_byte())),
        "member_expression" => local_member_expression_carries_target_object(node, ctx),
        _ => false,
    }
}

/// Whether a same-file member chain is the exact receiver on which the target
/// property is declared. This lets a call such as `consume(self.options)`
/// carry `self.options.timeout` into the callee parameter without treating an
/// unrelated scope's same-spelled `self.options` as the same object.
fn local_member_expression_carries_target_object(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    // Same-file local-property identity is established by the target's
    // assignment. Do not let the broader target-object propagation route turn
    // a read before that assignment into a usage; the direct read matcher
    // applies the same ordering rule. Cross-file propagation has no comparable
    // byte ordering and reaches this helper without local definitions.
    if let Some(definitions) = ctx.local_property_definitions.as_deref()
        && definitions
            .iter()
            .all(|definition| definition.property_range.end_byte > node.start_byte())
        && !definitions.iter().any(|definition| {
            later_object_literal_definition_is_captured(node, &definition.property_range)
        })
    {
        return false;
    }

    if let Some((lexical_bindings, definitions)) = ctx
        .lexical_bindings
        .as_ref()
        .zip(ctx.local_property_definitions.as_deref())
        && let Some(receiver) = local_property_receiver_alias(node, ctx.source, lexical_bindings)
        && definitions.iter().any(|definition| {
            definition.receiver_root == receiver.receiver_root
                && definition.receiver_members == receiver.receiver_members
                && receiver.binding_scope == Some(definition.scope)
        })
    {
        return true;
    }

    if let Some(receiver) = static_member_receiver(node, ctx.source)
        && let Some(lexical_bindings) = ctx.lexical_bindings.as_ref()
        && let Some(owner) = this_alias_owner_binding(receiver.root, ctx.source, lexical_bindings)
        && ctx
            .local_property_definitions
            .as_deref()
            .is_some_and(|definitions| {
                definitions
                    .iter()
                    .any(|definition| definition.receiver_owner_binding.as_deref() == Some(&owner))
            })
    {
        return true;
    }

    let Some(target_member) = ctx.target_member else {
        return false;
    };
    matches!(
        ctx.receiver_facts.resolve_member_targets(
            node,
            target_member,
            node.start_byte(),
            ReceiverAnalysisBudget::default(),
        ),
        ReceiverAnalysisOutcome::Precise(targets)
            if targets.iter().any(|target| same_js_ts_target(target, ctx.target))
    )
}

/// Whether a member read in a nested callable can capture an outer binding
/// initialized by a later object literal. The callable cannot execute merely
/// because its body appears earlier in source order; direct reads and later
/// assignments in the same execution scope remain order-sensitive.
fn later_object_literal_definition_is_captured(node: Node<'_>, range: &Range) -> bool {
    let Some(function) = enclosing_function_scope(node) else {
        return false;
    };
    if function.start_byte() <= range.start_byte && range.end_byte <= function.end_byte() {
        return false;
    }

    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let Some(mut definition) = root.descendant_for_byte_range(range.start_byte, range.end_byte)
    else {
        return false;
    };
    while !matches!(
        definition.kind(),
        "pair" | "shorthand_property_identifier" | "method_definition"
    ) {
        let Some(parent) = definition.parent() else {
            return false;
        };
        if matches!(parent.kind(), "assignment_expression" | "program") {
            return false;
        }
        definition = parent;
    }
    definition
        .parent()
        .is_some_and(|parent| parent.kind() == "object")
}

fn expression_resolves_to_target_value(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    if let Some(text) = simple_identifier_text(node, ctx.source) {
        return ctx.binds_target_value(text, node.start_byte());
    }
    if node.kind() != "member_expression" {
        return false;
    }
    let (Some(object), Some(property), Some(target_member)) = (
        node.child_by_field_name("object"),
        node.child_by_field_name("property"),
        ctx.target_member,
    ) else {
        return false;
    };
    slice(property, ctx.source) == target_member && expression_carries_target_object(object, ctx)
}

fn is_target_declaration_binding(
    name_node: Node<'_>,
    lhs: &str,
    ctx: &ScanCtx<'_>,
    allow_owner_fallback: bool,
) -> bool {
    if !ctx.target_self_file
        || (lhs != ctx.target_short && ctx.target_member.is_none_or(|member| lhs != member))
    {
        return false;
    }
    let range = Range {
        start_byte: name_node.start_byte(),
        end_byte: name_node.end_byte(),
        start_line: 0,
        end_line: 0,
    };
    if ctx
        .analyzer
        .ranges(ctx.target)
        .iter()
        .any(|target_range| target_range.contains(&range))
    {
        return true;
    }
    if !allow_owner_fallback {
        return false;
    }
    if let Some(owner) = ctx.target_owner
        && ctx
            .analyzer
            .ranges(owner)
            .iter()
            .any(|owner_range| owner_range.contains(&range))
    {
        return true;
    }
    let Some(enclosing) = ctx.analyzer.enclosing_code_unit(ctx.file, &range) else {
        return false;
    };
    if &enclosing == ctx.target {
        return true;
    }
    ctx.target_owner.is_some_and(|owner| &enclosing == owner)
}

fn register_function_parameters(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return;
    };
    for_each_parameter(parameters, |parameter| {
        register_pattern_bindings(parameter, ctx)
    });
}

fn register_target_object_call_arguments(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if ctx.target_property_receivers.is_empty() {
        return;
    }
    let callee_field = if node.kind() == "new_expression" {
        "constructor"
    } else {
        "function"
    };
    let Some(callee) = node.child_by_field_name(callee_field) else {
        return;
    };
    let Some(target) = local_function_target_for_reference(callee, ctx) else {
        return;
    };
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut cursor = arguments.walk();
    for (index, argument) in arguments.named_children(&mut cursor).enumerate() {
        if expression_carries_target_object(argument, ctx) {
            ctx.target_object_parameters
                .entry(target.clone())
                .or_default()
                .insert(index);
        }
    }
}

fn seed_target_object_function_parameters(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if ctx.target_object_parameters.is_empty() {
        return;
    }
    let Some(target) = local_function_target_for_declaration(node, ctx) else {
        return;
    };
    let Some(indices) = ctx.target_object_parameters.get(&target) else {
        return;
    };
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return;
    };
    let mut cursor = parameters.walk();
    for (index, parameter) in parameters.named_children(&mut cursor).enumerate() {
        if !indices.contains(&index) {
            continue;
        }
        if let Some(binding) = direct_function_parameter_binding(parameter) {
            let name = slice(binding, ctx.source);
            if !name.is_empty() {
                ctx.binding_engine
                    .seed_symbol(name.to_string(), TARGET_OBJECT_BINDING);
            }
        }
    }
}

fn direct_function_parameter_binding(node: Node<'_>) -> Option<Node<'_>> {
    let pattern = match node.kind() {
        "required_parameter" | "optional_parameter" => node
            .child_by_field_name("pattern")
            .or_else(|| node.child_by_field_name("name"))?,
        _ => node,
    };
    direct_pattern_binding(pattern)
}

fn local_function_target_for_reference(reference: Node<'_>, ctx: &ScanCtx<'_>) -> Option<CodeUnit> {
    let name = simple_identifier_text(reference, ctx.source)?;
    let bindings = ctx.lexical_bindings.as_ref()?;
    let binder_ranges = bindings.binding_identifier_ranges_at(name, reference.start_byte());
    let facts = ctx.host.source_facts(ctx.file)?;
    let candidates = ctx
        .definitions
        .file_identifier(ctx.file, name)
        .into_iter()
        .filter(|candidate| candidate.source() == ctx.file && candidate.is_function())
        .filter(|candidate| {
            let declarations = declaration_ids_for_unit(&facts, candidate);
            facts.facts.declaration_bindings.iter().any(|binding| {
                binding.name == name
                    && declarations.contains(&binding.declaration)
                    && binder_ranges.iter().any(|range| {
                        let binder = facts.source.occurrence(binding.binder).range;
                        range.start_byte == binder.start_byte && range.end_byte == binder.end_byte
                    })
            })
        })
        .collect::<Vec<_>>();
    unique_local_function_target(candidates)
}

fn local_function_target_for_declaration(
    function: Node<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    let name = local_function_binding_name(function, ctx.source)?;
    let function_range = Range {
        start_byte: function.start_byte(),
        end_byte: function.end_byte(),
        start_line: 0,
        end_line: 0,
    };
    let candidates = ctx
        .definitions
        .file_identifier(ctx.file, name)
        .into_iter()
        .filter(|candidate| candidate.source() == ctx.file && candidate.is_function())
        .filter(|candidate| {
            ctx.analyzer
                .ranges(candidate)
                .iter()
                .any(|range| range.contains(&function_range))
        })
        .collect::<Vec<_>>();
    unique_local_function_target(candidates)
}

fn unique_local_function_target(mut candidates: Vec<CodeUnit>) -> Option<CodeUnit> {
    candidates.sort();
    candidates.dedup();
    (candidates.len() == 1).then(|| candidates.remove(0))
}

fn local_function_binding_name<'a>(function: Node<'_>, source: &'a str) -> Option<&'a str> {
    if matches!(
        function.kind(),
        "function_declaration" | "generator_function_declaration"
    ) {
        return function
            .child_by_field_name("name")
            .and_then(|name| simple_identifier_text(name, source));
    }
    let parent = function.parent()?;
    if parent.kind() == "assignment_expression"
        && parent
            .child_by_field_name("right")
            .is_some_and(|right| right.id() == function.id())
    {
        return parent
            .child_by_field_name("left")
            .and_then(|left| simple_identifier_text(left, source));
    }
    let declarator = (parent.kind() == "variable_declarator").then_some(parent)?;
    if declarator
        .child_by_field_name("value")
        .is_none_or(|value| value.id() != function.id())
    {
        return None;
    }
    declarator
        .child_by_field_name("name")
        .and_then(|name| simple_identifier_text(name, source))
}

fn register_scope_parameters(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return;
    };
    for_each_parameter(parameters, |parameter| {
        register_parameter_binding(parameter, ctx)
    });
}

fn register_parameter_binding(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "required_parameter" | "optional_parameter" => {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    let binding = if has_target_type_annotation(node, ctx) {
                        if pattern_binders_are_reassigned(pattern, ctx) {
                            LocalBinding::Conflicted
                        } else {
                            LocalBinding::TargetReceiver
                        }
                    } else {
                        LocalBinding::Other
                    };
                    collect_pattern_identifiers(pattern, ctx, binding);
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
            "rest_pattern" | "object_pattern" | "array_pattern" => {
                let mut cursor = node.walk();
                let children = node.named_children(&mut cursor).collect::<Vec<_>>();
                stack.extend(children.into_iter().rev());
            }
            _ => {}
        }
    }
}

/// Whether any simple binder in an annotated parameter is assigned inside its
/// function body. TypeScript annotations are structural and survive writes,
/// so the annotation alone cannot prove the runtime owner after a write to a
/// structurally compatible unrelated class. The graph scan is flow-insensitive;
/// retaining explicit conflicting evidence is the only sound answer (#2495).
fn pattern_binders_are_reassigned(pattern: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    let bindings = ctx
        .imports
        .lexical_bindings()
        .expect("candidate binder has lexical scopes");
    pattern_binder_identifiers(pattern)
        .into_iter()
        .any(|binder| {
            let name = slice(binder, ctx.source);
            bindings.is_binding_reassigned_at(name, binder.start_byte())
        })
}

/// Declares one shadow per binder of a `let`/`const`/`var` declarator's
/// left-hand side, except a binder that is the target's own declaration.
///
/// A destructuring declarator binds one ordinary declaration per binder
/// (`add_destructured_binder_units` indexes each of them), so the binder that
/// declares the target must not shadow it: shadowing hid every later read of a
/// module-level `const { cyan } = palette` from the usage scan (#1769). The
/// plainly named form already returns before `declare_shadow` for the same
/// reason. Containment in the target's own ranges is the whole test, so a
/// same-named binder in a nested scope still shadows.
fn register_declarator_pattern_shadows(name_node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    for binder in pattern_binder_identifiers(name_node) {
        let name = slice(binder, ctx.source);
        if name.is_empty() || is_target_declaration_binding(binder, name, ctx, false) {
            continue;
        }
        ctx.binding_engine.declare_shadow(name.to_string());
    }
}

fn register_pattern_bindings(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    for binder in pattern_binder_identifiers(node) {
        let text = slice(binder, ctx.source);
        if !text.is_empty() {
            ctx.binding_engine.declare_shadow(text.to_string());
        }
    }
}

fn register_declaration(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let binding = infer_receiver_binding(node, ctx).unwrap_or(LocalBinding::Other);
    collect_pattern_identifiers(name_node, ctx, binding);
}

fn collect_pattern_identifiers(node: Node<'_>, ctx: &mut ScanCtx<'_>, binding: LocalBinding) {
    let Some(scope) = ctx.scope_stack.last_mut() else {
        return;
    };
    collect_pattern_identifiers_into(node, ctx.source, binding, scope);
}

fn collect_pattern_identifiers_into(
    node: Node<'_>,
    source: &str,
    binding: LocalBinding,
    out: &mut HashMap<String, LocalBinding>,
) {
    for binder in pattern_binder_identifiers(node) {
        let name = slice(binder, source);
        if !name.is_empty() {
            out.insert(name.to_string(), binding);
        }
    }
}

fn handle_identifier_candidate(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let qualified_part = super::qualified_type_part(node);
    if qualified_part == Some(super::QualifiedTypePart::Member) {
        return;
    }
    let text = slice(node, ctx.source);
    if text.is_empty()
        || is_declaration_identifier(node)
        || is_named_function_expression_declaration(node)
        || is_property_key_in_member(node)
    {
        return;
    }
    if ctx.edges.iter().any(|edge| edge.local_name == text)
        && matches!(
            ctx.imports.binding_at(text, node.start_byte()),
            JsTsImportBindingResolution::Ambiguous
        )
    {
        record_unproven_hit(node, ctx);
        return;
    }
    // Stable local aliases and exact named imports can bind a member value
    // to a bare local name. Other member references require a receiver.
    if ctx.target_member.is_some()
        && ctx.browser_global_object.is_none()
        && !ctx.binds_imported_target_value(text, node.start_byte())
        && !(ctx.binds_target_value(text, node.start_byte())
            && (ctx.target.is_function()
                || (ctx.target_member == Some(text)
                    && ctx.target_owner.is_some_and(CodeUnit::is_function))))
    {
        if identifier_is_enclosing_enum_member_reference(node, text, ctx) {
            record_hit(node, ctx);
        }
        return;
    }
    if ctx.browser_global_object.is_some() && ctx.lexically_bound_at(text, node.start_byte()) {
        return;
    }
    let binds_target = if node.kind() == "type_identifier"
        || qualified_part == Some(super::QualifiedTypePart::Owner)
    {
        ctx.binds_target_type(text, node.start_byte())
    } else if ctx.target_is_type_alias {
        false
    } else {
        ctx.binds_target(text, node.start_byte())
            || ctx.is_bare_browser_global_read(text, node.start_byte())
    };
    if !binds_target {
        return;
    }
    if is_object_in_member_expression(node) {
        return;
    }
    record_hit(node, ctx);
}

fn identifier_is_enclosing_enum_member_reference(
    node: Node<'_>,
    text: &str,
    ctx: &ScanCtx<'_>,
) -> bool {
    if ctx.language != Language::TypeScript || ctx.target_member != Some(text) {
        return false;
    }
    let Some((declaration, assignment)) = typescript_enclosing_enum_initializer(node) else {
        return false;
    };
    let Some(enum_name) = declaration.child_by_field_name("name") else {
        return false;
    };
    let Some(owner) = ctx.target_owner else {
        return false;
    };
    owner.source() == ctx.file
        && owner.terminal_name() == slice(enum_name, ctx.source)
        && ctx
            .analyzer
            .ranges(ctx.target)
            .iter()
            .any(|range| range.end_byte <= assignment.start_byte())
}

fn handle_export_specifier(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    let exported_name = node.child_by_field_name("alias").unwrap_or(name);
    let exported_name = slice(exported_name, ctx.source);
    if ctx.binds_target(slice(name, ctx.source), name.start_byte())
        || ctx
            .seeds
            .contains(&(ctx.file.clone(), exported_name.to_string()))
    {
        record_reexport_hit(name, ctx);
    }
}

fn handle_nested_type_identifier(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some((module, name)) = nested_type_identifier_parts(node) else {
        return;
    };
    let name_text = slice(name, ctx.source);
    if name_text.is_empty() {
        return;
    }

    if ctx
        .target_member
        .is_some_and(|target_member| target_member == name_text)
    {
        match type_qualification_owner_match_status(module, ctx) {
            ReceiverMatchStatus::Proven => record_hit(name, ctx),
            ReceiverMatchStatus::Declared => record_declared_reference_hit(name, ctx),
            ReceiverMatchStatus::Unproven => record_unproven_hit(name, ctx),
            ReceiverMatchStatus::UnprovenDeclared => {
                record_unproven_hit(name, ctx);
                record_declared_reference_hit(name, ctx);
            }
            ReceiverMatchStatus::NoMatch => {}
        }
        return;
    }

    if ctx.target_member.is_none()
        && simple_identifier_text(module, ctx.source).is_some_and(|module_text| {
            namespace_member_matches_target(module, module_text, name_text, ctx)
        })
    {
        record_hit(name, ctx);
    }
}

fn type_qualification_owner_match_status(
    module: Node<'_>,
    ctx: &ScanCtx<'_>,
) -> ReceiverMatchStatus {
    if let Some(module_text) = simple_identifier_text(module, ctx.source) {
        return if ctx.binds_target_type(module_text, module.start_byte()) {
            ReceiverMatchStatus::Proven
        } else {
            ReceiverMatchStatus::NoMatch
        };
    }

    ReceiverMatchStatus::NoMatch
}

fn namespace_member_matches_target(
    object: Node<'_>,
    object_text: &str,
    property_text: &str,
    ctx: &ScanCtx<'_>,
) -> bool {
    if simple_identifier_text(object, ctx.source).is_some()
        && ctx.binding_engine.is_shadowed(object_text)
    {
        return false;
    }
    ctx.edges.iter().any(|edge| {
        edge.local_name == object_text
            && match &edge.kind {
                // A member target seeds its owner's export as well as any
                // export spelling the member itself, so a single-segment
                // `ns.Owner` / `dom.Owner` access can match the seed while
                // naming only the owner: a usage of the owner declaration,
                // not of the scanned member (#3390). Only a property that
                // spells the member (its own re-export, as in a CommonJS
                // barrel) is the member's usage; longer owner-qualified
                // chains are classified by `handle_imported_member_chain`
                // before this walk reaches them.
                ImportEdgeKind::Namespace => {
                    ctx.target_member
                        .is_none_or(|member| member == property_text)
                        && ctx
                            .seeds
                            .contains(&(edge.target_file.clone(), property_text.to_string()))
                }
                ImportEdgeKind::CommonJsRequire(export_name) => {
                    ctx.target_member
                        .is_none_or(|member| member == property_text)
                        && property_text == export_name
                }
                ImportEdgeKind::Named(_) | ImportEdgeKind::Default => false,
            }
            || match &edge.kind {
                ImportEdgeKind::CommonJsRequire(export_name) => commonjs_nested_member_matches(
                    object,
                    ctx.source,
                    property_text,
                    &edge.local_name,
                    export_name,
                ),
                ImportEdgeKind::Namespace | ImportEdgeKind::Named(_) | ImportEdgeKind::Default => {
                    false
                }
            }
    })
}

fn handle_member_expression(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if handle_imported_member_chain(node, ctx) {
        return;
    }
    // member_expression has `object` (expr) and `property` (property_identifier).
    let Some(object) = node.child_by_field_name("object") else {
        return;
    };
    let Some((property, property_text)) = static_member_property(node, ctx.source) else {
        return;
    };
    let object_text = slice(object, ctx.source);

    if ctx
        .target_member
        .is_some_and(|target_member| property_text == target_member)
    {
        if let Some((lexical_bindings, definitions)) = ctx
            .lexical_bindings
            .as_ref()
            .zip(ctx.local_property_definitions.as_deref())
        {
            if local_property_read_matches(
                object,
                property,
                ctx.source,
                lexical_bindings,
                definitions,
            ) {
                record_hit(property, ctx);
                return;
            }
            // The declaring file can also destructure the property's owner:
            // `const { cache } = state` binds `cache` to `state.cache`, so
            // `cache.originalCreateDirectory` reads
            // `state.cache.originalCreateDirectory` even though the receiver
            // above spells a different root in a different scope. Only the
            // structured owner seeds reach here, and the same key destructured
            // from another root never gets one.
            if expression_carries_target_object(object, ctx) {
                record_hit(property, ctx);
            }
            return;
        }
        if global_property_read_matches(object, ctx) {
            record_hit(property, ctx);
            return;
        }
        if ctx.lookup_only_local_property {
            if expression_carries_target_object(object, ctx) {
                record_hit(property, ctx);
            }
            return;
        }
        // An exported local property cannot be reached from another module
        // without the target-specific import edge. Do not pass an unrelated
        // same-spelled local receiver to generic receiver facts.
        if ctx.exported_local_property_root.is_some()
            && !ctx.target_self_file
            && ctx.edges.is_empty()
        {
            return;
        }
    }

    if let (Some(global_object), Some(target_member)) =
        (ctx.browser_global_object, ctx.target_member)
        && property_text == target_member
    {
        if simple_identifier_text(object, ctx.source) == Some(global_object)
            && !ctx.lexically_bound_at(global_object, object.start_byte())
        {
            record_hit(property, ctx);
        }
        return;
    }

    // `window.X = ...` declares browser global `X`, so a bare `X` reads the
    // target in the object slot too (`location.hash`). `handle_identifier_candidate`
    // admits the same read but suppresses member-expression objects to avoid
    // double-counting member targets, so record it here (#1778).
    if ctx.browser_global_object.is_some()
        && simple_identifier_text(object, ctx.source).is_some()
        && (ctx.binds_target(object_text, object.start_byte())
            || ctx.is_bare_browser_global_read(object_text, object.start_byte()))
    {
        record_hit(object, ctx);
        return;
    }

    // `Namespace.Foo` / `require("./mod").Foo` style access. ESM namespace imports
    // still key by the target's local name; CommonJS module-object edges carry the
    // exported property name so aliases such as `module.exports = { Bar: Foo }` work.
    if namespace_member_matches_target(object, object_text, &property_text, ctx) {
        record_hit(property, ctx);
        return;
    }

    // `Ky.create()` style access still references the exported `Ky` value. The
    // identifier visitor suppresses member-expression objects to avoid double-counting
    // member targets, so record the object here for non-member target queries.
    if ctx.target_member.is_none()
        && simple_identifier_text(object, ctx.source).is_some()
        && ctx.binds_target(object_text, object.start_byte())
    {
        record_hit(object, ctx);
        return;
    }

    if simple_identifier_text(object, ctx.source).is_some()
        && ctx.binds_target_value(object_text, object.start_byte())
    {
        record_hit(object, ctx);
        return;
    }

    if object.kind() != "this"
        && ctx
            .target_member
            .is_some_and(|member| member == property_text)
        && expression_carries_target_object(object, ctx)
    {
        record_hit(property, ctx);
        return;
    }

    // `this.method()` inside the target owner class: editor references should see it,
    // but scan_usages / call-graph surfaces filter it as an internal receiver hit.
    if let Some(member) = ctx.target_member
        && property_text == member
    {
        if this_receiver_matches_target(object, ctx) {
            if ctx.target.is_field() {
                record_hit(property, ctx);
            } else {
                record_self_receiver_hit(property, ctx);
            }
            return;
        }
        // `BaseClass.staticMethod()` style — object binds to the target's parent class, the
        // property is the requested member.
        match member_object_match_status(object, object_text, ctx) {
            ReceiverMatchStatus::Proven => record_hit(property, ctx),
            ReceiverMatchStatus::Declared => record_declared_reference_hit(property, ctx),
            ReceiverMatchStatus::Unproven => record_unproven_hit(property, ctx),
            ReceiverMatchStatus::UnprovenDeclared => {
                record_unproven_hit(property, ctx);
                record_declared_reference_hit(property, ctx);
            }
            ReceiverMatchStatus::NoMatch => {}
        }
    }
}

/// Handle one imported member chain as a unit. Intermediate owner expressions
/// are candidates used to reach the endpoint, never proof that the endpoint's
/// declaration was read. This is the distinction that prevents
/// `mapping.aliasToReal[name]` from becoming a proven use of every
/// `aliasToReal.*` member.
fn handle_imported_member_chain(node: Node<'_>, ctx: &mut ScanCtx<'_>) -> bool {
    if ctx.target_member.is_none() || ctx.edges.is_empty() {
        return false;
    }

    let chain_root_matches_edge = |root_name: &str| {
        ctx.edges.iter().any(|edge| edge.local_name == root_name)
            && ctx.imports.has_binding_records(root_name)
    };

    // The syntax walker visits both `mapping.aliasToReal` and its enclosing
    // `.each`/`[name]`. Once the root is an imported candidate, only the
    // outermost chain may classify a usage; otherwise the owner token is
    // counted before the endpoint is even inspected.
    if node.parent().is_some_and(|parent| {
        matches!(parent.kind(), "member_expression" | "subscript_expression")
            && parent
                .child_by_field_name("object")
                .is_some_and(|object| object.id() == node.id())
    }) && let JsTsImportedMemberChainResolution::Exact(chain) =
        resolve_import_member_chain(node, ctx.source)
        && chain_root_matches_edge(chain.root_name(ctx.source))
    {
        return true;
    }

    let chain = match resolve_import_member_chain(node, ctx.source) {
        JsTsImportedMemberChainResolution::Exact(chain) => {
            if chain.members.len() == 1 {
                return false;
            }
            chain
        }
        JsTsImportedMemberChainResolution::Dynamic { range } => {
            let Some(object) = node.child_by_field_name("object") else {
                return false;
            };
            let JsTsImportedMemberChainResolution::Exact(owner_chain) =
                resolve_import_member_chain(object, ctx.source)
            else {
                return false;
            };
            if owner_chain.members.is_empty()
                || !chain_root_matches_edge(owner_chain.root_name(ctx.source))
            {
                return false;
            }
            if let Some(index) =
                smallest_named_node_covering(node, range.start_byte, range.end_byte)
            {
                record_unproven_hit(index, ctx);
            }
            return true;
        }
        JsTsImportedMemberChainResolution::Unsupported { .. }
        | JsTsImportedMemberChainResolution::ExceededBudget { .. } => return false,
    };
    let root_name = chain.root_name(ctx.source);
    if !chain_root_matches_edge(root_name) {
        return false;
    }
    let binding = match ctx.imports.binding_at(root_name, chain.root.start_byte()) {
        JsTsImportBindingResolution::Exact(binding) => binding,
        JsTsImportBindingResolution::Ambiguous
        | JsTsImportBindingResolution::Shadowed
        | JsTsImportBindingResolution::Reassigned
        | JsTsImportBindingResolution::Truncated
        | JsTsImportBindingResolution::Inactive
        | JsTsImportBindingResolution::Incomplete
        | JsTsImportBindingResolution::Unresolved => return true,
    };
    match resolve_js_ts_imported_member_chain(
        ctx.host,
        ctx.definitions,
        ctx.language,
        ctx.file,
        &binding.binding,
        &chain,
        Some(ctx.host.alias_resolver().as_ref()),
        !ctx.target_is_type_alias,
        ReceiverAnalysisBudget::default(),
    ) {
        ReceiverAnalysisOutcome::Precise(resolved)
            if resolved.len() == 1 && resolved[0].declaration == *ctx.target =>
        {
            if let Some(endpoint) = chain.endpoint() {
                record_hit(endpoint.property, ctx);
            }
        }
        ReceiverAnalysisOutcome::Unknown => {
            // A whole-module CommonJS barrel can retain an exact target-specific
            // re-export edge without materializing its intermediate owner.
            if let Some(object) = node.child_by_field_name("object")
                && let Some(endpoint) = chain.endpoint()
                && namespace_member_matches_target(
                    object,
                    slice(object, ctx.source),
                    &endpoint.name,
                    ctx,
                )
            {
                record_hit(endpoint.property, ctx);
            }
        }
        ReceiverAnalysisOutcome::Incomplete { .. }
        | ReceiverAnalysisOutcome::Ambiguous(_)
        | ReceiverAnalysisOutcome::Unsupported { .. }
        | ReceiverAnalysisOutcome::Stopped { .. }
        | ReceiverAnalysisOutcome::ExceededBudget { .. }
        | ReceiverAnalysisOutcome::Precise(_) => {}
    }
    true
}

fn handle_contextual_object_literal(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let (Some(target_member), Some(target_owner)) = (ctx.target_member, ctx.target_owner) else {
        return;
    };
    let owners = contextual_object_literal_owners(node, ctx);
    if !owners.iter().any(|owner| {
        owner.source() == target_owner.source() && owner.fq_name() == target_owner.fq_name()
    }) {
        return;
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let Some(name) = crate::typescript::ts_object_literal_property_name(child, ctx.source)
        else {
            continue;
        };
        if name != target_member {
            continue;
        }
        if let Some(key) = object_literal_property_key_node(child) {
            record_hit(key, ctx);
        }
    }
}

fn contextual_object_literal_owners(node: Node<'_>, ctx: &ScanCtx<'_>) -> Vec<CodeUnit> {
    let Some(type_node) = crate::ts_owners::ts_contextual_object_literal_type_node(node) else {
        return Vec::new();
    };
    ts_resolve_type_text_to_property_owners(
        ctx.host,
        ctx.definitions,
        ctx.file,
        ctx.source,
        &ctx.imports,
        ctx.host.alias_resolver(),
        ts_type_annotation_text(type_node, ctx.source).as_str(),
        0,
    )
}

fn commonjs_nested_member_matches(
    object: Node<'_>,
    source: &str,
    property_text: &str,
    local_name: &str,
    export_name: &str,
) -> bool {
    // `export_name` is a CommonJS export member NAME (`module.exports.a.b`'s
    // trailing `a.b`), not a file/module path, so it never carries a `/` — the
    // shared structured splitter's "everything but the last segment" rejoin
    // reproduces `rsplit_once('.')`'s (export_object, export_member) split
    // exactly.
    let segments = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
        Language::JavaScript,
        export_name,
    );
    let Some((export_member, export_object_parts)) = segments.split_last() else {
        return false;
    };
    if export_object_parts.is_empty() {
        return false;
    }
    let Some(receiver) = static_member_receiver(object, source) else {
        return false;
    };
    property_text == export_member
        && slice(receiver.root, source) == local_name
        && receiver.members.len() == export_object_parts.len()
        && receiver
            .members
            .iter()
            .zip(export_object_parts)
            .all(|(actual, expected)| slice(*actual, source) == expected)
}

fn handle_jsx_attributes(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if let Some(target_member) = ctx.target_member {
        let mut cursor = node.walk();
        let matching_attributes = node
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "jsx_attribute")
            .filter_map(|attribute| attribute.named_child(0))
            .filter(|name| slice(*name, ctx.source) == target_member)
            .collect::<Vec<_>>();
        if !matching_attributes.is_empty() {
            for name in matching_attributes {
                if let Some(result) = ctx
                    .receiver_facts
                    .resolve_jsx_attribute_targets(name, ReceiverAnalysisBudget::default())
                {
                    if result.incomplete {
                        record_unproven_hit(name, ctx);
                    } else if result
                        .iter()
                        .any(|target| same_js_ts_target(target, ctx.target))
                    {
                        record_hit(name, ctx);
                    }
                }
            }
        }
    }

    // Element names use the ordinary identifier/member walk. Only attribute
    // names need JSX-specific contextual resolution.
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiverMatchStatus {
    Proven,
    Declared,
    Unproven,
    UnprovenDeclared,
    NoMatch,
}

fn member_object_match_status(
    node: Node<'_>,
    object_text: &str,
    ctx: &ScanCtx<'_>,
) -> ReceiverMatchStatus {
    if ctx.target_is_static_member {
        return if ctx.binds_target(object_text, node.start_byte()) {
            ReceiverMatchStatus::Proven
        } else {
            receiver_fact_match_status(node, ctx)
        };
    }

    if ctx.target_self_file
        && simple_identifier_text(node, ctx.source).is_some()
        && ctx.binds_target(object_text, node.start_byte())
    {
        return ReceiverMatchStatus::Proven;
    }

    if expression_is_target_constructor(node, ctx) {
        return ReceiverMatchStatus::Proven;
    }

    if let Some(binding) = simple_identifier_text(node, ctx.source).and_then(|name| {
        ctx.scope_stack
            .iter()
            .rev()
            .find_map(|scope| scope.get(name))
            .copied()
    }) {
        return match binding {
            LocalBinding::TargetReceiver => ReceiverMatchStatus::Proven,
            LocalBinding::DeclaredTargetReceiver => ReceiverMatchStatus::Declared,
            LocalBinding::ConflictedDeclaredTargetReceiver => ReceiverMatchStatus::UnprovenDeclared,
            LocalBinding::Conflicted => ReceiverMatchStatus::Unproven,
            LocalBinding::KnownUnrelated if ctx.language == Language::TypeScript => {
                receiver_fact_match_status(node, ctx)
            }
            LocalBinding::KnownUnrelated => ReceiverMatchStatus::NoMatch,
            LocalBinding::Other
                if simple_identifier_text(node, ctx.source)
                    .is_some_and(|name| ctx.shadows_import_binding(name)) =>
            {
                ReceiverMatchStatus::NoMatch
            }
            LocalBinding::Other => receiver_fact_match_status(node, ctx),
        };
    }

    if simple_identifier_text(node, ctx.source).is_some_and(|name| ctx.shadows_import_binding(name))
    {
        return ReceiverMatchStatus::NoMatch;
    }

    receiver_fact_match_status(node, ctx)
}

fn receiver_fact_match_status(node: Node<'_>, ctx: &ScanCtx<'_>) -> ReceiverMatchStatus {
    let Some(member) = ctx.target_member else {
        return ReceiverMatchStatus::Unproven;
    };
    match ctx.receiver_facts.resolve_member_targets(
        node,
        member,
        node.start_byte(),
        ReceiverAnalysisBudget::default(),
    ) {
        ReceiverAnalysisOutcome::Precise(targets) => {
            if targets
                .iter()
                .any(|target| same_js_ts_target(target, ctx.target))
            {
                ReceiverMatchStatus::Proven
            } else if let Some(status) = synthetic_factory_surface_match_status(node, ctx) {
                status
            } else if node.kind() == "call_expression" {
                ReceiverMatchStatus::Unproven
            } else {
                ReceiverMatchStatus::NoMatch
            }
        }
        ReceiverAnalysisOutcome::Ambiguous(targets) => {
            if targets
                .iter()
                .any(|target| same_js_ts_target(target, ctx.target))
            {
                ReceiverMatchStatus::Unproven
            } else if let Some(status) = synthetic_factory_surface_match_status(node, ctx) {
                status
            } else {
                ReceiverMatchStatus::NoMatch
            }
        }
        ReceiverAnalysisOutcome::Incomplete { .. } => ReceiverMatchStatus::Unproven,
        ReceiverAnalysisOutcome::Unknown
        | ReceiverAnalysisOutcome::Unsupported { .. }
        | ReceiverAnalysisOutcome::Stopped { .. }
        | ReceiverAnalysisOutcome::ExceededBudget { .. } => {
            synthetic_factory_surface_match_status(node, ctx)
                .unwrap_or(ReceiverMatchStatus::Unproven)
        }
    }
}

/// A TypeScript function's anonymous result shape is indexed under the
/// function itself (`fetchLatest.sha`), while ordinary member lookup through
/// its declared result type resolves the structural member
/// (`LatestResult.sha`). Preserve the factory wrapper carried by receiver
/// analysis so those two valid identities do not erase one another.
fn synthetic_factory_surface_match_status(
    node: Node<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<ReceiverMatchStatus> {
    if !ctx.target.is_synthetic() {
        return None;
    }
    let target_factory = ctx.target.fq().parent()?;
    let matches_factory = |mut value: &ReceiverValue| loop {
        match value {
            ReceiverValue::FactoryReturn {
                factory,
                value: returned,
            } => {
                if factory.source() == ctx.target.source() && factory.fq() == &target_factory {
                    break true;
                }
                value = returned;
            }
            _ => break false,
        }
    };
    let retried = match ctx
        .receiver_facts
        .resolve_receiver_node(node, ReceiverAnalysisBudget::default())
    {
        ReceiverAnalysisOutcome::Precise(values) => Some(if values.iter().any(matches_factory) {
            ReceiverMatchStatus::Proven
        } else {
            ReceiverMatchStatus::NoMatch
        }),
        ReceiverAnalysisOutcome::Ambiguous(values) => Some(if values.iter().any(matches_factory) {
            ReceiverMatchStatus::Unproven
        } else {
            ReceiverMatchStatus::NoMatch
        }),
        ReceiverAnalysisOutcome::Incomplete { .. } => Some(ReceiverMatchStatus::Unproven),
        ReceiverAnalysisOutcome::Unknown
        | ReceiverAnalysisOutcome::Unsupported { .. }
        | ReceiverAnalysisOutcome::Stopped { .. }
        | ReceiverAnalysisOutcome::ExceededBudget { .. } => None,
    };
    // The retry reads only the inputs that survived. While a candidate source a
    // summary required is unavailable, a Precise answer from the survivors
    // cannot settle the site as Proven or NoMatch: the unread candidate may
    // return the factory (or the wrapper) the survivors do not. Source access
    // in a selected snapshot is deterministic, so a retry cannot cover the same
    // candidates later; the site stays unproven (#14869). The gap set is the
    // provider's, so a later site in the same file is held back too: sound, and
    // it costs only an unproven hit where a negative could have been drawn.
    match retried {
        Some(ReceiverMatchStatus::Proven | ReceiverMatchStatus::NoMatch)
            if ctx.receiver_facts.has_source_gaps() =>
        {
            Some(ReceiverMatchStatus::Unproven)
        }
        other => other,
    }
}

fn same_js_ts_target(left: &CodeUnit, right: &CodeUnit) -> bool {
    left.source() == right.source() && left.fq_name() == right.fq_name()
}

fn this_receiver_matches_target(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    if node.kind() != "this" || !ctx.target_self_file {
        return false;
    }
    let Some(owner) = ctx.target_owner else {
        return false;
    };
    let range = Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: 0,
        end_line: 0,
    };
    let Some(enclosing) = ctx.analyzer.enclosing_code_unit(ctx.file, &range) else {
        return false;
    };
    if &enclosing == owner {
        return true;
    }
    ctx.analyzer
        .parent_of(&enclosing)
        .is_some_and(|parent| &parent == owner)
}

pub fn simple_identifier_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    crate::graph::common::simple_identifier_text(node, source)
}

fn infer_receiver_binding(node: Node<'_>, ctx: &ScanCtx<'_>) -> Option<LocalBinding> {
    let value = node.child_by_field_name("value")?;
    let (reassigned_target, reassigned_other) = reassignment_class_evidence(node, ctx);
    let value_names_target = expression_is_target_constructor(value, ctx)
        || expression_resolves_to_target_owner(value, ctx);
    let value_names_unrelated = expression_resolves_to_unrelated_owner(value, ctx);
    let contextual_object_names_target = value.kind() == "object"
        && ctx.target_owner.is_some_and(|target_owner| {
            contextual_object_literal_owners(value, ctx)
                .iter()
                .any(|owner| {
                    owner.source() == target_owner.source()
                        && owner.fq_name() == target_owner.fq_name()
                })
        });
    // A TypeScript annotation constrains structure, not nominal runtime
    // identity. The initializer is the first runtime write and may satisfy the
    // annotation while naming an unrelated class with the same members. Prove
    // this target only when the initializer and every later visible write name
    // it; otherwise retain an explicit conflict (#2495).
    if has_target_type_annotation(node, ctx) || contextual_object_names_target {
        return Some(
            match (
                value_names_target || contextual_object_names_target,
                value_names_unrelated,
                reassigned_target,
                reassigned_other,
            ) {
                (true, _, _, false) => LocalBinding::TargetReceiver,
                (false, true, false, false) => LocalBinding::DeclaredTargetReceiver,
                (false, false, false, false) => LocalBinding::ConflictedDeclaredTargetReceiver,
                _ => LocalBinding::Conflicted,
            },
        );
    }
    if value_names_target || reassigned_target || value.kind() == "new_expression" {
        let names_target = value_names_target || reassigned_target;
        let names_other = !value_names_target || reassigned_other;
        if names_target && names_other {
            return Some(LocalBinding::Conflicted);
        }
        if names_target {
            return Some(LocalBinding::TargetReceiver);
        }
    }
    let name = node.child_by_field_name("name")?;
    if name.kind() == "identifier"
        && value.kind() == "object"
        && node.child_by_field_name("type").is_none()
        && ctx
            .target_owner
            .is_none_or(|owner| slice(name, ctx.source) != owner.identifier())
    {
        return Some(LocalBinding::KnownUnrelated);
    }

    simple_identifier_text(value, ctx.source).map(|ident| {
        ctx.scope_stack
            .iter()
            .rev()
            .find_map(|scope| scope.get(ident))
            .copied()
            .unwrap_or(LocalBinding::Other)
    })
}

/// Whether other visible assignments to this declarator's symbol name the
/// target class (`.0`) or anything that cannot prove that class (`.1`).
///
/// The walk covers the binding's own scope subtree -- the nearest enclosing
/// scope node for a lexical declaration, the nearest function or program node
/// for a `var` -- so it sees a write inside a nested block or closure. A write
/// in a nested scope that redeclares the name is counted anyway: the cost of
/// that imprecision is a proven row degrading to unproven, never the reverse.
/// An assignment whose right side carries no exact target evidence is a
/// conflicting write. Otherwise an unresolved/dynamic write followed by a
/// target constructor could erase uncertainty and manufacture proof.
fn reassignment_class_evidence(declarator: Node<'_>, ctx: &ScanCtx<'_>) -> (bool, bool) {
    let Some(name) = declarator
        .child_by_field_name("name")
        .filter(|name| name.kind() == "identifier")
        .map(|name| slice(name, ctx.source))
    else {
        return (false, false);
    };
    let function_scoped = declarator
        .parent()
        .is_some_and(|parent| parent.kind() == "variable_declaration");
    let mut root = declarator;
    while let Some(parent) = root.parent() {
        root = parent;
        let is_function = matches!(
            root.kind(),
            "arrow_function"
                | "function_expression"
                | "generator_function"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "program"
        );
        if is_function || (!function_scoped && root.kind() == "statement_block") {
            break;
        }
    }

    let (mut saw_target, mut saw_other) = (false, false);
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "assignment_expression"
            && let Some(left) = node.child_by_field_name("left")
            && left.kind() == "identifier"
            && slice(left, ctx.source) == name
            && let Some(right) = node.child_by_field_name("right")
        {
            if expression_is_target_constructor(right, ctx)
                || expression_resolves_to_target_owner(right, ctx)
            {
                saw_target = true;
            } else {
                saw_other = true;
            }
            if saw_target && saw_other {
                break;
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    (saw_target, saw_other)
}

fn expression_is_target_constructor(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    match node.kind() {
        "new_expression" => expression_resolves_to_target_owner(node, ctx),
        "identifier" | "type_identifier" => {
            let text = slice(node, ctx.source);
            ctx.binds_target(text, node.start_byte())
        }
        _ => false,
    }
}

fn expression_resolves_to_target_owner(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    let Some(owner) = ctx.target_owner else {
        return false;
    };
    matches!(
        ctx.receiver_facts
            .resolve_receiver_node(node, ReceiverAnalysisBudget::default()),
        ReceiverAnalysisOutcome::Precise(values)
            if values.iter().any(|value| receiver_value_matches_owner(value, owner))
    )
}

fn expression_resolves_to_unrelated_owner(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    let Some(owner) = ctx.target_owner else {
        return false;
    };
    matches!(
        ctx.receiver_facts
            .resolve_receiver_node(node, ReceiverAnalysisBudget::default()),
        ReceiverAnalysisOutcome::Precise(values)
            if !values.is_empty()
                && values
                    .iter()
                    .all(|value| !receiver_value_matches_owner(value, owner))
    )
}

fn expression_iterates_target_owner(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    let Some(owner) = ctx.target_owner else {
        return false;
    };
    matches!(
        ctx.receiver_facts
            .resolve_iterable_element(node, ReceiverAnalysisBudget::default()),
        ReceiverAnalysisOutcome::Precise(values)
            if values.iter().any(|value| receiver_value_matches_owner(value, owner))
    )
}

fn receiver_value_matches_owner(value: &ReceiverValue, owner: &CodeUnit) -> bool {
    let resolved = value.owner();
    resolved.source() == owner.source() && resolved.fq_name() == owner.fq_name()
}

fn has_target_type_annotation(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    node.child_by_field_name("type")
        .or_else(|| node.child_by_field_name("return_type"))
        .is_some_and(|type_node| type_annotation_mentions_target(type_node, ctx))
        || node
            .child_by_field_name("name")
            .is_some_and(|name| name_subtree_mentions_target_type(name, ctx))
        || node
            .child_by_field_name("pattern")
            .is_some_and(|pattern| name_subtree_mentions_target_type(pattern, ctx))
}

fn type_annotation_mentions_target(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if let Some(text) = simple_identifier_text(node, ctx.source)
            && ctx.binds_target(text, node.start_byte())
        {
            if let Some(owner_source) = ctx.target_owner_source {
                if ctx.target_self_file {
                    if text == ctx.target_short {
                        return true;
                    }
                } else if ctx
                    .edges
                    .iter()
                    .any(|edge| edge.local_name == text && edge.target_file == *owner_source)
                {
                    return true;
                }
            } else {
                return true;
            }
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

fn name_subtree_mentions_target_type(node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if node.kind() == "type_annotation" {
            if type_annotation_mentions_target(node, ctx) {
                return true;
            }
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

fn simple_identifier_text_for_source<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    match node.kind() {
        "identifier" | "type_identifier" | "property_identifier" => {
            let text = slice(node, source).trim();
            (!text.is_empty()).then_some(text)
        }
        _ => None,
    }
}

fn property_name_text(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier"
        | "type_identifier"
        | "property_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern" => {
            let text = slice(node, source)
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            (!text.is_empty()).then(|| text.to_string())
        }
        "string" => {
            let name = js_ts_string_literal_value(node, source)?;
            (!name.is_empty()).then_some(name)
        }
        _ => None,
    }
}

fn first_named_child_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    if node.kind() == kind {
        return Some(node);
    }
    first_named_child_in_children(node, kind)
}

// ===================================================================================
// ExportIndex extraction
// ===================================================================================

pub(crate) fn collect_export_statement(
    node: Node<'_>,
    source: &str,
    module_object_exports: &HashSet<String>,
    commonjs: &crate::commonjs::CommonJsObjects,
    index: &mut ExportIndex,
) {
    if node.kind() == "export_statement" {
        visit_export_statement(node, source, index);
    } else if node.kind() == "expression_statement" {
        visit_commonjs_export_statement(node, source, commonjs, index);
        visit_module_object_member_export_statement(node, source, module_object_exports, index);
    }
}

pub(crate) fn collect_module_object_exports(
    root: Node<'_>,
    source: &str,
    commonjs: &crate::commonjs::CommonJsObjects,
) -> HashSet<String> {
    let mut exports = HashSet::default();
    for index_id in 0..root.named_child_count() {
        let Some(child) = root.named_child(index_id) else {
            continue;
        };
        if child.kind() != "expression_statement" {
            continue;
        }
        let Some(assignment) = first_named_child_of_kind(child, "assignment_expression") else {
            continue;
        };
        let Some(left) = assignment.child_by_field_name("left") else {
            continue;
        };
        if !matches!(
            commonjs_export_target(left, source, commonjs),
            Some(CommonJsExportTarget::ModuleExports)
        ) {
            continue;
        }
        let Some(right) = assignment.child_by_field_name("right") else {
            continue;
        };
        let Some(local_name) = simple_identifier_text_for_source(right, source) else {
            continue;
        };
        exports.insert(local_name.to_string());
    }
    exports
}

fn visit_commonjs_export_statement(
    node: Node<'_>,
    source: &str,
    commonjs: &crate::commonjs::CommonJsObjects,
    index: &mut ExportIndex,
) {
    let Some(assignment) = first_named_child_of_kind(node, "assignment_expression") else {
        return;
    };
    let Some(left) = assignment.child_by_field_name("left") else {
        return;
    };
    let Some(right) = assignment.child_by_field_name("right") else {
        return;
    };

    match commonjs_export_target(left, source, commonjs) {
        Some(CommonJsExportTarget::Named(exported_name)) => {
            let local_name = commonjs_export_value_name(right, source, || exported_name.clone());
            index
                .exports_by_name
                .insert(exported_name, ExportEntry::Local { local_name });
        }
        Some(CommonJsExportTarget::ModuleExports) => {
            register_module_exports_assignment(right, source, index);
        }
        None => {}
    }
}

fn visit_module_object_member_export_statement(
    node: Node<'_>,
    source: &str,
    module_object_exports: &HashSet<String>,
    index: &mut ExportIndex,
) {
    let Some(assignment) = first_named_child_of_kind(node, "assignment_expression") else {
        return;
    };
    let Some(left) = assignment.child_by_field_name("left") else {
        return;
    };
    let Some((object_name, exported_name)) = local_member_assignment_target(left, source) else {
        return;
    };
    if !module_object_exports.contains(object_name) {
        return;
    }
    let local_name = format!("{object_name}.{exported_name}");
    index
        .exports_by_name
        .insert(exported_name.to_string(), ExportEntry::Local { local_name });
}

fn is_commonjs_export_statement(
    node: Node<'_>,
    source: &str,
    commonjs: &crate::commonjs::CommonJsObjects,
) -> bool {
    let Some(assignment) = first_named_child_of_kind(node, "assignment_expression") else {
        return false;
    };
    assignment
        .child_by_field_name("left")
        .is_some_and(|left| commonjs_export_target(left, source, commonjs).is_some())
}

enum CommonJsExportTarget {
    Named(String),
    ModuleExports,
}

fn commonjs_export_target(
    node: Node<'_>,
    source: &str,
    commonjs: &crate::commonjs::CommonJsObjects,
) -> Option<CommonJsExportTarget> {
    if node.kind() != "member_expression" {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    let property_name = property_name_text(property, source)?;

    if commonjs.is_exports(object) {
        return Some(CommonJsExportTarget::Named(property_name));
    }

    if commonjs.is_exports(node) {
        return Some(CommonJsExportTarget::ModuleExports);
    }

    None
}

fn local_member_assignment_target<'a>(
    node: Node<'_>,
    source: &'a str,
) -> Option<(&'a str, String)> {
    if node.kind() != "member_expression" {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    let object_name = simple_identifier_text_for_source(object, source)?;
    let property_name = property_name_text(property, source)?;
    Some((object_name, property_name))
}

fn register_module_exports_assignment(right: Node<'_>, source: &str, index: &mut ExportIndex) {
    if right.kind() == "object" {
        register_module_exports_object(right, source, index);
        return;
    }

    if let Some(module_specifier) = require_call_module_specifier(right, source) {
        index
            .reexport_stars
            .push(brokk_bifrost_core::analyzer::usages::model::ReexportStar { module_specifier });
        return;
    }

    if let Some(local_name) = local_export_name(right, source) {
        if let Some(object) = program_object_binding(right, source, &local_name) {
            register_module_exports_bound_object(object, source, &local_name, index);
        }
        index.exports_by_name.insert(
            "default".to_string(),
            ExportEntry::Default {
                local_name: Some(local_name),
            },
        );
    }
}

/// Resolve `module.exports = local` to the one program-scope object literal
/// that binds `local`. A CommonJS consumer can destructure the object's named
/// properties even though the assignment exports the object through a local
/// binding instead of an inline literal.
fn program_object_binding<'tree>(
    reference: Node<'tree>,
    source: &str,
    local_name: &str,
) -> Option<Node<'tree>> {
    if simple_identifier_text_for_source(reference, source) != Some(local_name) {
        return None;
    }
    let mut root = reference;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    if root.kind() != "program" {
        return None;
    }

    let mut object = None;
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        if !matches!(
            statement.kind(),
            "lexical_declaration" | "variable_declaration"
        ) {
            continue;
        }
        let mut declaration_cursor = statement.walk();
        for declarator in statement.named_children(&mut declaration_cursor) {
            if declarator.kind() != "variable_declarator"
                || declarator
                    .child_by_field_name("name")
                    .and_then(|name| simple_identifier_text_for_source(name, source))
                    != Some(local_name)
            {
                continue;
            }
            let value = declarator.child_by_field_name("value")?;
            if value.kind() != "object" || object.replace(value).is_some() {
                return None;
            }
        }
    }
    object
}

fn register_module_exports_bound_object(
    object: Node<'_>,
    source: &str,
    object_name: &str,
    index: &mut ExportIndex,
) {
    register_module_exports_object_with_fallback(
        object,
        source,
        |exported_name| format!("{object_name}.{exported_name}"),
        index,
    );
}

fn register_module_exports_object(node: Node<'_>, source: &str, index: &mut ExportIndex) {
    register_module_exports_object_with_fallback(node, source, str::to_string, index);
}

fn register_module_exports_object_with_fallback(
    object: Node<'_>,
    source: &str,
    mut fallback_local_name: impl FnMut(&str) -> String,
    index: &mut ExportIndex,
) {
    let mut cursor = object.walk();
    for child in object.named_children(&mut cursor) {
        match child.kind() {
            "shorthand_property_identifier" | "shorthand_property_identifier_pattern" => {
                let name = slice(child, source).trim();
                if !name.is_empty() {
                    index.exports_by_name.insert(
                        name.to_string(),
                        ExportEntry::Local {
                            local_name: name.to_string(),
                        },
                    );
                }
            }
            "pair" => {
                let Some(key) = child.child_by_field_name("key") else {
                    continue;
                };
                let Some(value) = child.child_by_field_name("value") else {
                    continue;
                };
                let Some(exported_name) = property_name_text(key, source) else {
                    continue;
                };
                let local_name = commonjs_export_value_name(value, source, || {
                    fallback_local_name(&exported_name)
                });
                index
                    .exports_by_name
                    .insert(exported_name, ExportEntry::Local { local_name });
            }
            _ => {}
        }
    }
}

// A fresh exported function is indexed under its exported slot. Its expression
// name is scoped to the function body and is not a binding in the module.
fn commonjs_export_value_name(
    node: Node<'_>,
    source: &str,
    fallback: impl FnOnce() -> String,
) -> String {
    if matches!(node.kind(), "function_expression" | "arrow_function") {
        fallback()
    } else {
        local_export_name(node, source).unwrap_or_else(fallback)
    }
}

fn local_export_name(node: Node<'_>, source: &str) -> Option<String> {
    if let Some(name) = simple_identifier_text_for_source(node, source) {
        return Some(name.to_string());
    }
    if let Some(name) = named_function_expression_name(node, source) {
        return Some(name);
    }
    member_expression_name(node, source)
}

fn default_export_local_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find_map(|child| local_export_name(child, source))
}

fn named_function_expression_name(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "function_expression" {
        return None;
    }
    let name = node.child_by_field_name("name")?;
    simple_identifier_text_for_source(name, source).map(str::to_string)
}

fn member_expression_name(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "member_expression" {
        return None;
    }
    let mut object = node;
    while object.kind() == "member_expression" {
        object = object.child_by_field_name("object")?;
    }
    if object.kind() != "identifier" {
        return None;
    }
    let receiver = static_member_receiver(node, source)?;
    if receiver.members.is_empty() {
        return None;
    }
    let mut name = slice(receiver.root, source).to_string();
    for member in receiver.members {
        name.push('.');
        name.push_str(&property_name_text(member, source)?);
    }
    Some(name)
}

#[derive(Clone, Copy)]
enum ExportDeclarationKind {
    CallableOrClass,
    Bindings,
    Named,
    Ambient,
}

fn export_declaration_kind(kind: &str) -> Option<ExportDeclarationKind> {
    Some(match kind {
        "class_declaration"
        | "abstract_class_declaration"
        | "interface_declaration"
        | "function_declaration"
        | "generator_function_declaration"
        | "function_signature" => ExportDeclarationKind::CallableOrClass,
        "lexical_declaration" | "variable_declaration" | "using_declaration" => {
            ExportDeclarationKind::Bindings
        }
        "enum_declaration"
        | "type_alias_declaration"
        | "internal_module"
        | "module"
        | "import_alias" => ExportDeclarationKind::Named,
        "ambient_declaration" => ExportDeclarationKind::Ambient,
        _ => return None,
    })
}

fn visit_export_statement(node: Node<'_>, source: &str, index: &mut ExportIndex) {
    // `export_clause` and `namespace_export` are direct named children, NOT accessible
    // via a `clause` field — find them by iterating named children.
    let export_clause_child = {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|c| c.kind() == "export_clause")
    };

    // export {a, b} from "..."  /  export * from "..."  / export ... from
    if let Some(source_node) = node.child_by_field_name("source") {
        let Some(module_specifier) = js_ts_string_literal_value(source_node, source) else {
            return;
        };
        if let Some(clause) = export_clause_child {
            let mut cursor = clause.walk();
            for spec in clause.named_children(&mut cursor) {
                if spec.kind() != "export_specifier" {
                    continue;
                }
                let imported_name = spec
                    .child_by_field_name("name")
                    .map(|n| slice(n, source).to_string())
                    .unwrap_or_default();
                let exported_name = spec
                    .child_by_field_name("alias")
                    .map(|n| slice(n, source).to_string())
                    .unwrap_or_else(|| imported_name.clone());
                if imported_name.is_empty() || exported_name.is_empty() {
                    continue;
                }
                index.exports_by_name.insert(
                    exported_name,
                    ExportEntry::ReexportedNamed {
                        module_specifier: module_specifier.clone(),
                        imported_name,
                    },
                );
            }
        } else if let Some(namespace) = node
            .named_children(&mut node.walk())
            .find(|c| c.kind() == "namespace_export")
        {
            let name = namespace
                .named_children(&mut namespace.walk())
                .find(|child| !child.is_extra())
                .and_then(|name| {
                    if name.kind() == "string" {
                        js_ts_string_literal_value(name, source)
                    } else {
                        Some(slice(name, source).to_string())
                    }
                })
                .or_else(|| {
                    namespace
                        .children(&mut namespace.walk())
                        .any(|child| child.kind() == "default")
                        .then(|| "default".to_string())
                });
            if let Some(name) = name {
                index
                    .exports_by_name
                    .insert(name, ExportEntry::ReexportedModule { module_specifier });
            }
        } else {
            // No clause => `export * from "..."`.
            index
                .reexport_stars
                .push(brokk_bifrost_core::analyzer::usages::model::ReexportStar {
                    module_specifier,
                });
        }
        return;
    }

    // `export { a, b as c }` (no module specifier => re-binding locals).
    if let Some(clause) = export_clause_child {
        let mut cursor = clause.walk();
        for spec in clause.named_children(&mut cursor) {
            if spec.kind() != "export_specifier" {
                continue;
            }
            let local_name = spec
                .child_by_field_name("name")
                .map(|n| slice(n, source).to_string())
                .unwrap_or_default();
            let exported_name = spec
                .child_by_field_name("alias")
                .map(|n| slice(n, source).to_string())
                .unwrap_or_else(|| local_name.clone());
            if local_name.is_empty() || exported_name.is_empty() {
                continue;
            }
            index
                .exports_by_name
                .insert(exported_name, ExportEntry::Local { local_name });
        }
        return;
    }

    // `export default <expr-or-decl>` and `export <decl>`.
    let is_default = node
        .children(&mut node.walk())
        .any(|child| !child.is_named() && slice(child, source) == "default");

    if let Some(mut declaration) = node.child_by_field_name("declaration") {
        // The grammar nests repeated modifiers (`declare declare const x`), so
        // unwrap every ambient layer.
        while declaration.kind() == "ambient_declaration" {
            let Some(inner) = declaration
                .named_children(&mut declaration.walk())
                .find(|child| export_declaration_kind(child.kind()).is_some())
            else {
                // An ambient global augmentation has no declaration to export.
                return;
            };
            declaration = inner;
        }
        match export_declaration_kind(declaration.kind())
            .unwrap_or_else(|| panic!("unexpected export declaration kind: {}", declaration.kind()))
        {
            ExportDeclarationKind::CallableOrClass => {
                if let Some(name_node) = declaration.child_by_field_name("name") {
                    let name = slice(name_node, source).to_string();
                    if !name.is_empty() {
                        if is_default {
                            index.exports_by_name.insert(
                                "default".to_string(),
                                ExportEntry::Default {
                                    local_name: Some(name.clone()),
                                },
                            );
                        } else {
                            index
                                .exports_by_name
                                .insert(name.clone(), ExportEntry::Local { local_name: name });
                        }
                    }
                }
            }
            ExportDeclarationKind::Bindings => {
                let mut cursor = declaration.walk();
                for declarator in declaration.named_children(&mut cursor) {
                    if declarator.kind() != "variable_declarator" {
                        continue;
                    }
                    let Some(name_node) = declarator.child_by_field_name("name") else {
                        continue;
                    };
                    for binder in pattern_binder_identifiers(name_node) {
                        let name = slice(binder, source).to_string();
                        index
                            .exports_by_name
                            .insert(name.clone(), ExportEntry::Local { local_name: name });
                    }
                }
            }
            ExportDeclarationKind::Named => {
                if let Some(name_node) = declaration.child_by_field_name("name").or_else(|| {
                    (declaration.kind() == "import_alias")
                        .then(|| {
                            declaration
                                .named_children(&mut declaration.walk())
                                .find(|child| !child.is_extra())
                        })
                        .flatten()
                }) {
                    // `namespace A.B {}` binds only the outer name `A`.
                    let mut name_node = name_node;
                    while matches!(name_node.kind(), "nested_identifier" | "member_expression") {
                        let Some(object) = name_node
                            .child_by_field_name("object")
                            .or_else(|| name_node.named_child(0))
                        else {
                            break;
                        };
                        name_node = object;
                    }
                    let name = slice(name_node, source).to_string();
                    if !name.is_empty() {
                        index
                            .exports_by_name
                            .insert(name.clone(), ExportEntry::Local { local_name: name });
                    }
                }
            }
            ExportDeclarationKind::Ambient => unreachable!("ambient layers are unwrapped above"),
        }
        return;
    }

    if is_default {
        // `export default expr;` with no declaration child — anonymous default.
        let local_name = default_export_local_name(node, source);
        index
            .exports_by_name
            .insert("default".to_string(), ExportEntry::Default { local_name });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#18300: destructured exports collapsed binders and namespace reexports became stars"
    )]
    fn export_statement_facts_cover_declarations() {
        for (source, javascript, names) in [
            (
                "export const {a, b: c, ...rest} = x; export let [d, e = 1, ...tail] = x; export function* gen() {} export declare const v: number; export declare function f(): void; export declare class C {} export declare enum E { X } export declare namespace N {} export declare declare const dd: number; export namespace Outer.Inner {} export namespace X.Y.Z {} export declare namespace API.V1 { interface Item {} } export import /* api */ A = B.C; export * as /* api */ ns from './m';",
                false,
                vec![
                    "a", "c", "rest", "d", "e", "tail", "gen", "v", "f", "C", "E", "N", "dd",
                    "Outer", "X", "API", "A", "ns",
                ],
            ),
            (
                "export using resource = acquire(); export * as /* api */ ns from './m'; export * as default from './m';",
                true,
                vec!["resource", "ns", "default"],
            ),
        ] {
            let tree = if javascript {
                crate::test_support::parse_javascript(source)
            } else {
                crate::test_support::parse_typescript(source)
            };
            assert!(
                !tree.root_node().has_error(),
                "{}",
                tree.root_node().to_sexp()
            );
            let mut exports = ExportIndex::empty();
            for node in tree
                .root_node()
                .named_children(&mut tree.root_node().walk())
            {
                visit_export_statement(node, source, &mut exports);
            }
            for name in names {
                assert!(
                    exports.exports_by_name.contains_key(name),
                    "missing {name}: {:?}; tree {}",
                    exports.exports_by_name,
                    tree.root_node().to_sexp()
                );
            }
            assert!(
                matches!(exports.exports_by_name.get("ns"), Some(ExportEntry::ReexportedModule { module_specifier }) if module_specifier == "./m")
            );
            assert!(exports.reexport_stars.is_empty());
            assert!(
                exports
                    .exports_by_name
                    .keys()
                    .all(|name| !name.contains("/*")),
                "comment selected as export name: {:?}",
                exports.exports_by_name
            );
            assert!(
                !exports.exports_by_name.contains_key("API.V1")
                    && !exports.exports_by_name.contains_key("Outer.Inner")
                    && !exports.exports_by_name.contains_key("X.Y")
                    && !exports.exports_by_name.contains_key("X.Y.Z"),
                "dotted namespace exported under its full name: {:?}",
                exports.exports_by_name
            );
        }
    }

    #[test]
    fn named_default_declarations_export_only_default() {
        for source in [
            "export default function f() {}",
            "export default class C {}",
        ] {
            let tree = crate::test_support::parse_typescript(source);
            assert!(!tree.root_node().has_error());
            let mut exports = ExportIndex::empty();
            visit_export_statement(
                tree.root_node().named_child(0).unwrap(),
                source,
                &mut exports,
            );
            assert_eq!(exports.exports_by_name.len(), 1);
            assert!(matches!(
                exports.exports_by_name.get("default"),
                Some(ExportEntry::Default {
                    local_name: Some(_)
                })
            ));
        }
    }

    #[test]
    fn export_declaration_kinds_cover_pinned_grammars() {
        for json in [
            tree_sitter_javascript::NODE_TYPES,
            tree_sitter_typescript::TYPESCRIPT_NODE_TYPES,
            tree_sitter_typescript::TSX_NODE_TYPES,
        ] {
            let nodes: serde_json::Value = serde_json::from_str(json).unwrap();
            let declaration = nodes
                .as_array()
                .unwrap()
                .iter()
                .find(|n| n["type"] == "declaration")
                .unwrap();
            for subtype in declaration["subtypes"].as_array().unwrap() {
                let kind = subtype["type"].as_str().unwrap();
                assert!(
                    export_declaration_kind(kind).is_some(),
                    "unhandled export declaration: {kind}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#4271: abstract class member reads lacked class-scoped alias identity (c2138)")]
    fn abstract_class_member_read_resolves_through_same_class_receiver_alias() {
        let source = "abstract class Owner {\n  read() {\n    const local = this.member = {};\n    local.target = 1;\n    return this.member.target;\n  }\n}\n";
        let tree = crate::test_support::parse_typescript(source);
        let root = tree.root_node();
        let mut nodes = vec![root];
        let mut definition_property = None;
        let mut reference = None;
        while let Some(node) = nodes.pop() {
            if node.kind() == "assignment_expression"
                && let Some(left) = node.child_by_field_name("left")
                && left.kind() == "member_expression"
                && left
                    .child_by_field_name("object")
                    .is_some_and(|object| slice(object, source) == "local")
                && let Some(property) = left.child_by_field_name("property")
                && slice(property, source) == "target"
            {
                definition_property = Some(property);
            }
            if node.kind() == "member_expression"
                && node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "return_statement")
                && node
                    .child_by_field_name("property")
                    .is_some_and(|property| slice(property, source) == "target")
            {
                reference = Some(node);
            }
            let mut cursor = node.walk();
            nodes.extend(node.named_children(&mut cursor));
        }

        let definition_property = definition_property.expect("target property definition");
        let target_range = Range {
            start_byte: definition_property.start_byte(),
            end_byte: definition_property.end_byte(),
            start_line: definition_property.start_position().row,
            end_line: definition_property.end_position().row,
        };
        let lexical_bindings = JsTsLexicalBindingIndex::build(root, source);
        let definitions = collect_local_property_definitions(
            root,
            source,
            &[target_range],
            "target",
            &lexical_bindings,
            None,
        );
        assert_eq!(definitions.len(), 1);

        let reference = reference.expect("abstract class member reference");
        let object = reference
            .child_by_field_name("object")
            .expect("member receiver");
        let property = reference
            .child_by_field_name("property")
            .expect("member name");
        assert!(local_property_read_matches(
            object,
            property,
            source,
            &lexical_bindings,
            &definitions,
        ));
    }
    #[test]
    #[hardwon("#19158: a comment inside a parenthesized chained assignment hid receiver aliases")]
    fn commented_chained_assignment_preserves_receiver_alias() {
        let source = "abstract class Owner {\n  read() {\n    const local = (/* c */ this.member = {});\n    local.target = 1;\n    return this.member.target;\n  }\n}\n";
        let tree = crate::test_support::parse_typescript(source);
        let root = tree.root_node();
        let mut nodes = vec![root];
        let mut definition_property = None;
        let mut reference = None;
        while let Some(node) = nodes.pop() {
            if node.kind() == "assignment_expression"
                && let Some(left) = node.child_by_field_name("left")
                && left.kind() == "member_expression"
                && left
                    .child_by_field_name("object")
                    .is_some_and(|object| slice(object, source) == "local")
                && let Some(property) = left.child_by_field_name("property")
                && slice(property, source) == "target"
            {
                definition_property = Some(property);
            }
            if node.kind() == "member_expression"
                && node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "return_statement")
                && node
                    .child_by_field_name("property")
                    .is_some_and(|property| slice(property, source) == "target")
            {
                reference = Some(node);
            }
            let mut cursor = node.walk();
            nodes.extend(node.named_children(&mut cursor));
        }

        let definition_property = definition_property.expect("target property definition");
        let target_range = Range {
            start_byte: definition_property.start_byte(),
            end_byte: definition_property.end_byte(),
            start_line: definition_property.start_position().row,
            end_line: definition_property.end_position().row,
        };
        let lexical_bindings = JsTsLexicalBindingIndex::build(root, source);
        let definitions = collect_local_property_definitions(
            root,
            source,
            &[target_range],
            "target",
            &lexical_bindings,
            None,
        );
        assert_eq!(definitions.len(), 1);

        let reference = reference.expect("abstract class member reference");
        let object = reference
            .child_by_field_name("object")
            .expect("member receiver");
        let property = reference
            .child_by_field_name("property")
            .expect("member name");
        assert!(local_property_read_matches(
            object,
            property,
            source,
            &lexical_bindings,
            &definitions,
        ));
    }
}

#[cfg(test)]
mod binding_pattern_depth_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn direct_parameter_binding_grammar_matrix() {
        for (source, kind, expected) in [
            ("function f(p: number) {}", "required_parameter", Some("p")),
            ("function f(p?: number) {}", "optional_parameter", Some("p")),
            ("function f(p = 0) {}", "required_parameter", Some("p")),
            ("function f(...p: number[]) {}", "required_parameter", None),
            (
                "function f({p}: {p: number}) {}",
                "required_parameter",
                None,
            ),
        ] {
            let tree = crate::test_support::parse_typescript(source);
            assert!(!tree.root_node().has_error(), "{source}");
            let parameter = tree
                .root_node()
                .named_child(0)
                .expect("function")
                .child_by_field_name("parameters")
                .expect("parameters")
                .named_child(0)
                .expect("parameter");
            assert_eq!(parameter.kind(), kind, "{source}");
            assert_eq!(
                direct_function_parameter_binding(parameter).map(|binder| slice(binder, source)),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: reexport sources used raw escaped spelling"
    )]
    fn reexport_sources_use_literal_values() {
        for source in [
            r#"export * from "\x2e/m";"#,
            r#"export { inner as Public } from "\u002e/m";"#,
        ] {
            let tree = crate::test_support::parse_typescript(source);
            assert!(!tree.root_node().has_error(), "{source}");
            let mut exports = ExportIndex::empty();
            visit_export_statement(
                tree.root_node().named_child(0).expect("export statement"),
                source,
                &mut exports,
            );
            if let Some(entry) = exports.exports_by_name.get("Public") {
                assert!(
                    matches!(entry, ExportEntry::ReexportedNamed { module_specifier, imported_name } if module_specifier == "./m" && imported_name == "inner")
                );
            } else {
                assert_eq!(
                    exports.reexport_stars,
                    vec![brokk_bifrost_core::analyzer::usages::model::ReexportStar {
                        module_specifier: "./m".to_string()
                    }]
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: CommonJS receiver matching interpreted source trivia as identity"
    )]
    fn commonjs_namespace_receiver_trivia() {
        for (source, expected) in [
            ("ns.object.method;", true),
            ("ns /* owner */ . object . method;", true),
            ("ns['object'].method;", true),
            ("other.object.method;", false),
            ("ns.other.method;", false),
        ] {
            let tree = crate::test_support::parse_javascript(source);
            assert!(!tree.root_node().has_error(), "{source}");
            let member = tree
                .root_node()
                .named_child(0)
                .expect("statement")
                .named_child(0)
                .expect("member expression");
            let object = member.child_by_field_name("object").expect("receiver");
            assert_eq!(
                commonjs_nested_member_matches(object, source, "method", "ns", "object.method"),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn commonjs_export_names_follow_grammar_fields() {
        let source = "exports.publicName = function inner() {}; exports.anonymous = () => {}; exports.forwarded = ns . object . method;";
        let tree = crate::test_support::parse_javascript(source);
        let file = ProjectFile::new(
            std::env::current_dir().expect("absolute root"),
            "exports.js",
        );
        let parsed = crate::javascript::parse_javascript_file(&file, source, &tree);
        let exports =
            parsed
                .source_facts
                .expect("published source facts")
                .js_ts
                .expect("published JS/TS facts")
                .exports
                .into_iter()
                .map(|fact| {
                    let brokk_bifrost_core::analyzer::js_ts_facts::JsTsExportKind::Local {
                        local_name,
                    } = fact.kind
                    else {
                        panic!("all fixture exports are named local values");
                    };
                    (fact.name.expect("named export"), local_name)
                })
                .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(
            exports,
            std::collections::BTreeMap::from([
                ("publicName".to_string(), "publicName".to_string()),
                ("anonymous".to_string(), "anonymous".to_string()),
                ("forwarded".to_string(), "ns.object.method".to_string()),
            ])
        );
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: nested binding patterns used unbounded Rust recursion"
    )]
    fn deep_binding_pattern_uses_explicit_stack() {
        let depth = 10000;
        let source = format!(
            "const {}leaf{} = input;",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let tree = crate::test_support::parse_javascript(&source);
        assert!(!tree.root_node().has_error(), "deep pattern must parse");
        let pattern = tree
            .root_node()
            .named_child(0)
            .expect("declaration")
            .named_child(0)
            .expect("declarator")
            .child_by_field_name("name")
            .expect("binding pattern");
        let mut bindings = HashMap::default();
        collect_pattern_identifiers_into(pattern, &source, LocalBinding::Other, &mut bindings);
        assert_eq!(
            bindings.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["leaf"]
        );
    }
}
