//! Candidate-local and selection-wide never-dead vetoes for JVM dead code.
//!
//! Selection scans memoize complete per-file evidence. Each report still checks
//! admission, reads indexed bytes and folds evidence in selected path order.
//!
//! Every unreadable input fails closed: a candidate whose source, range,
//! or owner declaration cannot be read is vetoed with a reason naming the
//! missing input, never silently passed through.

use brokk_bifrost_analysis::analyzer::semantic::{LengthDelimitedDigest, StableDigest};
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::model::LanguageDialect;
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetRegion, RetainedBytes, RetentionBudget, SelfCharged, SharedAllocation,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use brokk_bifrost_analysis::analyzer::declaration_range::DeclarationNameRangeContext;
use brokk_bifrost_analysis::analyzer::languages::DeadCodeCoverage;
use brokk_bifrost_analysis::analyzer::store::Result;
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer, ProjectFile};
use brokk_bifrost_core::analyzer::common::language_for_file;
use brokk_bifrost_core::analyzer::model::{CallableOverrideModifier, ImportInfo, Language};
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::tree_walk::{
    TreeWalkAction, named_children, node_for_exact_range, walk_tree_iterative,
};
use brokk_bifrost_jvm::annotation_effect::{
    AnnotationEffect, classify_annotation, implicit_annotation_fqn,
};
use brokk_bifrost_jvm::java::declarations::{
    callable_arity_for_parameters, extract_raw_supertypes, java_record_components,
};
use brokk_bifrost_jvm::java::graph::extractor::{admit_selected_source, java_usage_terminal};
use brokk_bifrost_jvm::java::graph::resolver::is_declaration_name;
use brokk_bifrost_jvm::java::imports::{non_static_import_path, parse_import_info};
use brokk_bifrost_jvm::kotlin::declarations::kotlin_has_modifier;
use brokk_bifrost_jvm::kotlin::imports::kotlin_import_info_from_node;
use brokk_bifrost_jvm::kotlin::supertypes::{
    extract_kotlin_supertype_segments, kotlin_user_type_segments,
};
use brokk_bifrost_jvm::scala::ambient_use::scala_declaration_ambient_use;
use brokk_bifrost_jvm::scala::imports::scala_import_infos_from_node;
use brokk_bifrost_jvm::scala::supertypes::{
    scala_supertype_lookup_nodes, scala_type_lookup_segments,
};

/// Supertype roots every type has implicitly; an external link to one
/// of these alone never makes a hierarchy externally dispatched.
const BENIGN_SUPERTYPE_ROOTS: &[&str] = &[
    "java.lang.Object",
    "kotlin.Any",
    "scala.Any",
    "scala.AnyRef",
];

type Sites = (
    Vec<super::reflection::Trigger>,
    Vec<super::sam::Trigger>,
    Vec<(Option<Vec<String>>, String)>,
);
type Matches = Vec<(String, usize)>;

#[derive(Clone, Hash, Eq, PartialEq)]
struct SiteKey(StableDigest, LanguageDialect, ProjectFile);

impl RetainedBytes for SiteKey {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>() + self.2.allocated_heap_bytes()
    }
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct DemandKey(StableDigest, LanguageDialect, u8, StableDigest);

impl RetainedBytes for DemandKey {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
    }
}

struct Evidence<V> {
    value: V,
    charge: AllocationCharge,
}

impl<V> SelfCharged for Evidence<V> {
    fn allocation_charge(&self) -> &AllocationCharge {
        &self.charge
    }
}

type VetoRegion<K, V> = BudgetRegion<K, SharedAllocation<Evidence<V>>>;

pub(super) struct DeadCodeVetoMemoHandles {
    sites: VetoRegion<SiteKey, Sites>,
    demand: VetoRegion<DemandKey, Matches>,
}

// Slots pin the same pair across generations. Only weak references survive the workspace.
pub(super) fn memo_handles(budget: &RetentionBudget) -> Arc<DeadCodeVetoMemoHandles> {
    static REGISTRY: OnceLock<Mutex<HashMap<u64, Weak<DeadCodeVetoMemoHandles>>>> = OnceLock::new();
    let mut registry = REGISTRY
        .get_or_init(Default::default)
        .lock()
        .expect("dead-code veto memo poisoned");
    registry.retain(|_, handles| handles.strong_count() != 0);
    if let Some(handles) = registry.get(&budget.owner_id()).and_then(Weak::upgrade) {
        return handles;
    }
    const CAP: u64 = 64 * 1024 * 1024;
    let handles = Arc::new(DeadCodeVetoMemoHandles {
        sites: budget.region_with_byte_cap("jvm.dead_code_veto_sites", CAP),
        demand: budget.region_with_byte_cap("jvm.dead_code_veto_demand", CAP),
    });
    registry.insert(budget.owner_id(), Arc::downgrade(&handles));
    handles
}

fn workspace_budget(analyzer: &dyn IAnalyzer) -> Option<&RetentionBudget> {
    use crate::analyzer::{java::JavaAnalyzer, kotlin::KotlinAnalyzer, scala::ScalaAnalyzer};
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

    resolve_analyzer::<JavaAnalyzer>(analyzer)
        .map(|a| a.inner().analyzer_store())
        .or_else(|| {
            resolve_analyzer::<KotlinAnalyzer>(analyzer)
                .map(|a| a.tree_sitter_analyzer().analyzer_store())
        })
        .or_else(|| {
            resolve_analyzer::<ScalaAnalyzer>(analyzer)
                .map(|a| a.tree_sitter_analyzer().analyzer_store())
        })
        .map(|store| store.retention_budget())
}

// The Java scanner rejects a variable's own name as a field read. Its
// generic name-field check also matches calls and annotation names, and
// method declarations can be override hits. Exclude only these two binding
// positions, never the initializer or a parameter (including varargs).
fn java_variable_binding(node: tree_sitter::Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "variable_declarator"
            && is_declaration_name(node)
            && parent.parent().is_some_and(|declaration| {
                matches!(
                    declaration.kind(),
                    "field_declaration" | "local_variable_declaration"
                )
            })
    })
}

fn demand_digest<'a>(
    domain: &'static [u8],
    names: impl Iterator<Item = &'a String>,
) -> StableDigest {
    let mut names: Vec<_> = names.collect();
    names.sort_unstable();
    let mut digest = LengthDelimitedDigest::new(domain);
    for name in names {
        digest.push(name.as_bytes());
    }
    digest.finish()
}

// A miss remains request-owned until all missing producers finish on a clean tree.
struct Probe<'a, K, V: RetainedBytes> {
    region: Option<&'a VetoRegion<K, V>>,
    key: K,
    hit: Option<Arc<Evidence<V>>>,
    fresh: Option<V>,
}

impl<'a, K, V> Probe<'a, K, V>
where
    K: RetainedBytes + Eq + std::hash::Hash + Clone + Send + Sync + 'static,
    V: RetainedBytes + Send + Sync + 'static,
{
    fn new(region: Option<&'a VetoRegion<K, V>>, key: K) -> Self {
        let hit = region.and_then(|r| r.get(&key).map(|entry| Arc::clone(entry.arc())));
        Self {
            region,
            key,
            hit,
            fresh: None,
        }
    }

    fn missing(&self) -> bool {
        self.hit.is_none()
    }

    fn finish(self) -> Arc<Evidence<V>> {
        if let Some(hit) = self.hit {
            return hit;
        }
        let value = self.fresh.expect("every missing producer ran");
        let Some(region) = self.region else {
            return Arc::new(Evidence {
                value,
                charge: AllocationCharge::default(),
            });
        };
        let bytes = allocation_size(size_of::<Evidence<V>>() + 2 * size_of::<usize>())
            + (value.retained_bytes() - size_of::<V>());
        let value = Arc::new(Evidence {
            value,
            charge: region.acquire_shared_charge_for_key(&self.key, bytes),
        });
        if value.allocation_charge().is_charged() {
            drop(region.insert_shared(self.key, SharedAllocation::new(Arc::clone(&value))));
        }
        value
    }
}

#[cfg(test)]
thread_local! {
    static CANCEL_ON_PARSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PEER_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The `dead_code_coverage` hook body shared by the three JVM language
/// supports. `analyzer` is the concrete Java/Kotlin/Scala analyzer the
/// support resolved; candidates all belong to one language because the
/// consumer groups them that way.
pub(crate) fn coverage(
    analyzer: &dyn IAnalyzer,
    candidates: &[CodeUnit],
    file_cap: usize,
) -> Result<DeadCodeCoverage> {
    let mut coverage = DeadCodeCoverage::default();
    if candidates.is_empty() {
        return Ok(coverage);
    }
    if scan_cancelled() {
        return Ok(cancelled_coverage(analyzer, candidates));
    }
    // Reflection and functional conversions in any JVM source can reach a
    // candidate in another JVM language. A partial caller inventory cannot
    // establish their absence.
    let present = analyzer.languages();
    let gaps =
        brokk_bifrost_analysis::analyzer::selected_source_gaps::reverse_source_inventory(analyzer);
    let missing = gaps.iter().any(|gap| {
        [Language::Java, Language::Kotlin, Language::Scala]
            .into_iter()
            .any(|language| {
                brokk_bifrost_analysis::analyzer::selected_source_gaps::covers_reverse_domain(
                    gap, language, &present,
                )
            })
    });
    let indexed: HashSet<_> = analyzer
        .analyzed_files_for_languages(&[Language::Java, Language::Kotlin, Language::Scala])
        .into_iter()
        .collect();
    // `source_file_inventory` filters by the analyzer's own languages. Inspect
    // the selection itself too: a single-language analyzer must not silently
    // miss selected callers owned by a JVM peer it does not have.
    let unindexed = analyzer
        .project()
        .all_files_with_ignore_observation()
        .and_then(|observed| {
            brokk_bifrost_core::analyzer::project::observed_selection(analyzer.project(), &observed)
        })
        .map_or(true, |selection| {
            selection.selected.iter().any(|file| {
                matches!(
                    language_for_file(file),
                    Language::Java | Language::Kotlin | Language::Scala
                ) && !indexed.contains(file)
            })
        });
    if missing || unindexed {
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "JVM source inventory incomplete; reflection and SAM reach unknown".into(),
            ),
        );
        let reason =
            "dead-code veto: JVM source inventory incomplete; reflection and SAM reach unknown"
                .to_string();
        coverage.note = Some(reason.clone());
        for candidate in candidates {
            coverage
                .vetoes
                .insert(candidate.declaration_id(), reason.clone());
        }
        return Ok(coverage);
    }
    let mut cache = FileCache::default();
    // Build the vocabulary from declarations before walking peers. This bounds
    // retained mention evidence by the requested candidates, not workspace size.
    let mut candidate_languages = HashSet::new();
    let mut wanted = HashSet::new();
    for candidate in candidates {
        if scan_cancelled() {
            return Ok(cancelled_coverage(analyzer, candidates));
        }
        let language = language_for_file(candidate.source());
        candidate_languages.insert(language);
        let facts = decl_facts_of(analyzer, &mut cache, language, candidate);
        for names in peer_candidate_names(analyzer, &mut cache, candidate, language, &facts) {
            if let Some(spellings) = names.spellings() {
                wanted.extend(spellings.iter().cloned());
            }
            if let Some(spellings) = names.structural_properties() {
                wanted.extend(spellings.iter().cloned());
            }
        }
    }
    // Import discovery cannot see a Java member read by fully qualified name,
    // through a subtype or through a chained receiver (#22152). Every such
    // read spells the member's terminal name, so the files that spell it
    // bound the precise scan's callers. Sets stop one past the file cap; the
    // report treats a set over the cap as inconclusive.
    let mut reach_candidates = Vec::new();
    let mut wanted_reach = HashMap::<String, brokk_bifrost_core::hash::HashSet<ProjectFile>>::new();
    for candidate in candidates {
        if language_for_file(candidate.source()) != Language::Java {
            continue;
        }
        let facts = decl_facts_of(analyzer, &mut cache, Language::Java, candidate);
        if java_private_state(analyzer, Language::Java, candidate, &facts) != Some(true) {
            wanted_reach
                .entry(candidate.terminal_name().to_owned())
                .or_default();
            reach_candidates.push(candidate);
        }
    }
    let mut mentions: [Vec<(Option<Vec<String>>, String)>; 3] = Default::default();
    let mut seen: [HashSet<String>; 3] = Default::default();
    let mut peer_present = [false; 3];
    let mut reflection = Vec::new();
    let mut conversions = Vec::new();
    let mut structural = Vec::new();
    let mut scan_files: Vec<_> = indexed.iter().collect();
    scan_files.sort();
    let budget = workspace_budget(analyzer);
    let handles = budget.map(memo_handles);
    let reach_id = demand_digest(b"jvm.java-usage-terminal:v1", wanted_reach.keys());
    let peer_id = demand_digest(b"jvm.peer-mentions:v1", wanted.iter());
    for file in scan_files {
        if scan_cancelled() {
            return Ok(cancelled_coverage(analyzer, candidates));
        }
        let file_language = language_for_file(file);
        if !matches!(
            file_language,
            Language::Java | Language::Kotlin | Language::Scala
        ) {
            continue;
        }
        let path = file.rel_path().to_string_lossy().into_owned();
        let peer_index = jvm_language_index(file_language).expect("JVM language");
        peer_present[peer_index] = true;
        // Always replay selection and indexed reads, even for a complete cache hit.
        let reach = file_language == Language::Java && !wanted_reach.is_empty();
        let peer = !wanted.is_empty() && candidate_languages.iter().any(|&l| l != file_language);
        let unavailable = || {
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                    file.clone(),
                ),
            );
            let reason = format!(
                "dead-code veto: selected JVM source {path} is unreadable; \
                 reflection and SAM reach unknown"
            );
            DeadCodeCoverage {
                note: Some(reason.clone()),
                vetoes: candidates
                    .iter()
                    .map(|candidate| (candidate.declaration_id(), reason.clone()))
                    .collect(),
                name_reach: Default::default(),
            }
        };
        if reach && admit_selected_source(analyzer, file).is_err() {
            return Ok(unavailable());
        }
        let Some(source) = analyzer.indexed_source(file) else {
            return Ok(unavailable());
        };
        let digest = StableDigest::sha256(source.as_bytes());
        let dialect = LanguageDialect::for_path(file_language, file.rel_path());
        let mut sites = Probe::new(
            handles.as_ref().map(|h| &h.sites),
            SiteKey(digest, dialect, file.clone()),
        );
        let demand = handles.as_ref().map(|h| &h.demand);
        let mut java = reach.then(|| Probe::new(demand, DemandKey(digest, dialect, 0, reach_id)));
        let mut peers = peer.then(|| Probe::new(demand, DemandKey(digest, dialect, 1, peer_id)));
        if sites.missing()
            || java.as_ref().is_some_and(Probe::missing)
            || peers.as_ref().is_some_and(Probe::missing)
        {
            if scan_cancelled() {
                return Ok(cancelled_coverage(analyzer, candidates));
            }
            #[cfg(test)]
            {
                PARSES.update(|count| count + 1);
                if CANCEL_ON_PARSE.replace(false) {
                    brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation()
                        .unwrap()
                        .cancel();
                }
            }
            let context = DeclarationNameRangeContext::new(file, source);
            let Some(root) = context.root_node().filter(|root| !root.has_error()) else {
                return Ok(unavailable());
            };
            let source = context.content();
            if let Some(probe) = java.as_mut().filter(|p| p.missing()) {
                let mut names = Vec::new();
                let mut local = HashSet::new();
                walk_tree_iterative(
                    root,
                    &mut names,
                    |node, names| {
                        if let Some(name) = java_usage_terminal(node, source)
                            && wanted_reach.contains_key(name)
                            && !java_variable_binding(node)
                            && local.insert(name)
                        {
                            names.push((name.to_owned(), node.start_position().row + 1));
                        }
                        TreeWalkAction::Descend
                    },
                    |_| {},
                );
                probe.fresh = Some(names);
            }
            if let Some(probe) = peers.as_mut().filter(|p| p.missing()) {
                probe.fresh = Some(collect_peer_mentions(root, source, file_language, &wanted));
            }
            if sites.missing() {
                sites.fresh = Some((
                    super::reflection::scan(root, source, file_language, &path),
                    super::sam::scan(root, source, file_language, &path),
                    if file_language == Language::Scala {
                        super::structural_calls::members(root, source, &path)
                    } else {
                        Vec::new()
                    },
                ));
            }
            if scan_cancelled() {
                return Ok(cancelled_coverage(analyzer, candidates));
            }
        }
        if let Some(java) = java {
            for (name, _) in java.finish().value.iter() {
                let files = wanted_reach.get_mut(name).expect("matched Java demand");
                if files.len() <= file_cap {
                    files.insert(file.clone());
                }
            }
        }
        if let Some(peers) = peers {
            for (name, line) in peers.finish().value.iter() {
                if seen[peer_index].insert(name.clone()) {
                    mentions[peer_index].push((Some(vec![name.clone()]), format!("{path}:{line}")));
                }
            }
        }
        let sites = sites.finish();
        reflection.extend(sites.value.0.iter().cloned());
        conversions.extend(sites.value.1.iter().cloned());
        structural.extend(sites.value.2.iter().cloned());
    }
    let shared: HashMap<_, _> = wanted_reach
        .into_iter()
        .map(|(name, files)| (name, std::sync::Arc::new(files)))
        .collect();
    for candidate in reach_candidates {
        coverage.name_reach.insert(
            candidate.declaration_id(),
            shared[candidate.terminal_name()].clone(),
        );
    }
    // A package import makes every selected declaration reachable. Report it
    // ahead of narrower sites, including sites whose line numbers sort earlier
    // as strings, so users can identify the actual maximal boundary.
    reflection.sort_by(|a, b| {
        (a.name != "reflection package")
            .cmp(&(b.name != "reflection package"))
            .then(a.location.cmp(&b.location))
            .then(a.name.cmp(&b.name))
    });
    conversions.sort_by(|a, b| a.location().cmp(b.location()));
    structural.sort();
    let Some(reflection_index) = super::reflection::ReachIndex::new(&reflection, scan_cancelled)
    else {
        return Ok(cancelled_coverage(analyzer, candidates));
    };
    let Some(sam_index) = super::sam::Index::new(&conversions, scan_cancelled) else {
        return Ok(cancelled_coverage(analyzer, candidates));
    };
    let Some(structural_index) = super::structural_calls::Index::new(&structural, scan_cancelled)
    else {
        return Ok(cancelled_coverage(analyzer, candidates));
    };
    let Some(mention_indexes) = mentions
        .iter()
        .map(|sites| super::structural_calls::Index::new(sites, scan_cancelled))
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(cancelled_coverage(analyzer, candidates));
    };
    coverage.note = Some("JVM reflection: Scala package scopes at scala, scala.reflect, scala.reflect.runtime or scala.reflect.api, Kotlin package scopes in kotlin.reflect.full/jvm, and imports or qualified uses of scala.reflect.runtime/api or kotlin.reflect.full/jvm veto all declarations, including production declarations when the trigger is in a test file (#20780); Java root names use the JDK 21 API and overload arities use the union of JDK 8, 11, 17, 21 and 25 APIs. Later names and overloads are outside this coverage for unresolved receivers. Other unresolved receivers use the known non-safe name table. Selected Kotlin or Scala sources may contain SAM conversions; possible interface slots and Scala SAM-class slots remain vetoed (#20750, #21056). External class-literal consumers, java.beans.Introspector, PropertyDescriptor, and ServiceLoader are outside coverage (#20752, #20753); class and JVM-name narrowing are tracked by #20748 and #20749. Scala 3 _N and unapply results, Kotlin @JvmRecord record patterns, value-class mangled names, Scala name-expanded members, and Groovy remain outside coverage (#22217)".to_string());
    for candidate in candidates {
        if scan_cancelled() {
            return Ok(cancelled_coverage(analyzer, candidates));
        }
        let language = language_for_file(candidate.source());
        let facts = decl_facts_of(analyzer, &mut cache, language, candidate);
        let reflected = reflection_index.find(&super::reflection::CandidateReach {
            name: candidate.terminal_name(), java: language == Language::Java,
            class: candidate.is_class(), constructor: facts.is_constructor,
            method: candidate.is_function() && !facts.is_constructor, field: candidate.is_field(),
        }).map(|site| format!("dead-code veto: reflective {} at {}; {:?} reach{} across selected JVM classes (#20748, #20749)", site.name, site.location, site.reach, site.member_name.as_ref().map_or_else(String::new, |name| format!(" named {name:?} for Java"))));
        let unknown_name = match language {
            Language::Kotlin => kotlin_jvm_name_unknown(analyzer, &mut cache, candidate, &facts),
            Language::Scala => scala_jvm_name_unknown(analyzer, &mut cache, candidate, &facts),
            _ => false,
        };
        let candidate_names = super::member_names::CandidateNames::new(
            candidate.terminal_name(),
            language,
            unknown_name,
            language == Language::Scala && candidate.is_field() && facts.scala_var,
        );
        let structural_reason = structural_index.reason(
            &candidate_names,
            candidate.is_field(),
            candidate.is_function(),
        );
        if let Some(reason) = reflected
            .or_else(|| {
                super::sam::reason(
                    analyzer,
                    &mut cache,
                    candidate,
                    &facts,
                    &sam_index,
                    &candidate_names,
                )
            })
            .or(structural_reason)
            .or_else(|| {
                let reason = super::convention_calls::dead_code_reason(
                    analyzer, &mut cache, candidate, &facts,
                );
                reason.map(|reason| format!("dead-code veto: {reason}"))
            })
            .or_else(|| {
                let reason = veto_reason(
                    analyzer,
                    language,
                    &mut cache,
                    candidate,
                    &facts,
                    &candidate_names,
                );
                // @JvmName itself makes the spelling unknown; describe this
                // evidence without inventing a site in the peer source.
                if matches!(reason.as_deref(), Some("dead-code veto: member-generating annotation @JvmName" | "dead-code veto: annotation @JvmName is not known inert"))
                    && jvm_language_index(language).is_some_and(|own| peer_present.iter().enumerate().any(|(peer, present)| peer != own && *present))
                {
                    Some("unknown JVM name; peer-language sources are present; cross-language references are not proven".to_string())
                } else {
                    reason
                }
            })
            .or_else(|| {
                let kotlin_top_level_type = language == Language::Kotlin
                    && candidate.is_class()
                    && analyzer.parent_of(candidate).is_none_or(|parent| parent.is_file_scope());
                if matches!(language, Language::Java | Language::Kotlin)
                    && facts.has_private && !kotlin_top_level_type
                {
                    return None;
                }
                let own = jvm_language_index(language)?;
                let names = peer_candidate_names(analyzer, &mut cache, candidate, language, &facts);
                let mut peers = peer_present;
                peers[own] = false;
                if names.iter().any(|name| !name.is_known()) && peers.iter().any(|present| *present) {
                    return Some("unknown JVM name; peer-language sources are present; cross-language references are not proven".to_string());
                }
                for peer in 0..3 {
                    if peer == own {
                        continue;
                    }
                    let rank = names.iter().filter_map(|name| mention_indexes[peer].first_match(
                        name,
                        candidate.is_field(),
                        candidate.is_function() && !facts.is_constructor,
                    )).min();
                    if let Some(rank) = rank {
                        let peer_name = ["Java", "Kotlin", "Scala"][peer];
                        let component = facts.kotlin_data_component_index
                            .map(|index| format!("component{index}"))
                            .filter(|name| mentions[peer][rank].0.as_ref().is_some_and(|tokens| tokens.contains(name)));
                        let spelling = component.map_or_else(String::new, |name| format!(" (as {name})"));
                        return Some(format!(
                            "named in {peer_name} {}{spelling}; cross-language references are not proven",
                            mentions[peer][rank].1
                        ));
                    }
                }
                if let Some((reason, peer)) = super::convention_calls::peer_convention(
                    analyzer, &mut cache, candidate, &facts, peers[0], peers[1], peers[2],
                ) {
                    let peer_name = ["Java", "Kotlin", "Scala"][peer];
                    return Some(format!(
                        "{peer_name} convention {reason}; cross-language references are not proven"
                    ));
                }
                None
            })
        {
            coverage.vetoes.insert(candidate.declaration_id(), reason);
        }
    }
    Ok(coverage)
}

fn scan_cancelled() -> bool {
    brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation()
        .is_some_and(|cancellation| cancellation.is_cancelled())
}

fn cancelled_coverage(analyzer: &dyn IAnalyzer, candidates: &[CodeUnit]) -> DeadCodeCoverage {
    analyzer
        .record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled);
    let reason = "dead-code veto: JVM reflection and SAM scan cancelled".to_string();
    DeadCodeCoverage {
        name_reach: Default::default(),
        note: Some(reason.clone()),
        vetoes: candidates
            .iter()
            .map(|candidate| (candidate.declaration_id(), reason.clone()))
            .collect(),
    }
}

/// Per-report parsed-file cache. Contexts die with the report; nothing is
/// retained across requests.
#[derive(Default)]
pub(crate) struct FileCache {
    contexts: HashMap<ProjectFile, Option<DeclarationNameRangeContext>>,
    imports: HashMap<ProjectFile, Vec<Import>>,
    declarations: HashMap<ProjectFile, Vec<CodeUnit>>,
    decl_facts: HashMap<(brokk_bifrost_core::analyzer::model::DeclarationId, Language), DeclFacts>,
    indexed_member_files: HashSet<ProjectFile>,
    overridable_members:
        HashMap<brokk_bifrost_core::analyzer::model::DeclarationId, OverridableNames>,
}

#[derive(Default)]
struct OverridableNames {
    names: HashSet<String>,
    unknown: bool,
}

/// One structured import binder from the language's own import reader:
/// `target` is the dotted path imported, `bound` is the local name it
/// binds in this file (`None` for wildcard/on-demand imports, whose
/// target names a package).
#[derive(Clone)]
struct Import {
    target: Vec<String>,
    bound: Option<String>,
    wildcard: bool,
}

impl FileCache {
    fn has_overridable_member(
        &mut self,
        analyzer: &dyn IAnalyzer,
        owner: &CodeUnit,
        names: &super::member_names::CandidateNames,
    ) -> bool {
        let file = owner.source();
        if self.indexed_member_files.insert(file.clone()) {
            for member in self.declarations_of(analyzer, file) {
                let member_language = language_for_file(member.source());
                if !(member.is_function()
                    || (member_language != Language::Java && member.is_field()))
                {
                    continue;
                }
                let Some(parent) = analyzer.parent_of(&member) else {
                    continue;
                };
                if !parent.is_class() {
                    continue;
                }
                let facts = decl_facts_of(analyzer, self, member_language, &member);
                if !facts.unreadable
                    && (facts.is_constructor
                        || definitely_non_overridable(analyzer, member_language, &member, &facts))
                {
                    continue;
                }
                let unknown = match member_language {
                    Language::Kotlin => kotlin_jvm_name_unknown(analyzer, self, &member, &facts),
                    Language::Scala => scala_jvm_name_unknown(analyzer, self, &member, &facts),
                    _ => false,
                };
                let member_names = super::member_names::CandidateNames::new(
                    member.terminal_name(),
                    member_language,
                    unknown,
                    member_language == Language::Scala && member.is_field() && facts.scala_var,
                );
                let inventory = self
                    .overridable_members
                    .entry(parent.declaration_id())
                    .or_default();
                if let Some(names) = member_names.spellings() {
                    inventory.names.extend(names.iter().cloned());
                } else {
                    inventory.unknown = true;
                }
            }
        }
        self.overridable_members
            .get(&owner.declaration_id())
            .is_some_and(|members| names.matches_inventory(&members.names, members.unknown))
    }
    /// Run `f` with a file's source and parse root. Returns `None` when the
    /// source or its tree is unavailable.
    pub(super) fn with_file<T>(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        f: impl FnOnce(&str, tree_sitter::Node<'_>) -> T,
    ) -> Option<T> {
        let entry = self.contexts.entry(file.clone()).or_insert_with(|| {
            analyzer
                .indexed_source(file)
                .map(|source| DeclarationNameRangeContext::new(file, source))
        });
        let context = entry.as_ref()?;
        let root = context.root_node()?;
        Some(f(context.content(), root))
    }

    fn declarations_of(&mut self, analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Vec<CodeUnit> {
        if let Some(declarations) = self.declarations.get(file) {
            return declarations.clone();
        }
        let declarations: Vec<CodeUnit> = analyzer.declarations(file).into_iter().collect();
        self.declarations.insert(file.clone(), declarations.clone());
        declarations
    }

    fn imports(
        &mut self,
        analyzer: &dyn IAnalyzer,
        language: Language,
        file: &ProjectFile,
    ) -> Vec<Import> {
        if let Some(imports) = self.imports.get(file) {
            return imports.clone();
        }
        let imports = self
            .with_file(analyzer, file, |source, root| {
                extract_imports(language, root, source)
            })
            .unwrap_or_default();
        self.imports.insert(file.clone(), imports.clone());
        imports
    }
}

// Groovy is not an analyzed language and is outside this coverage.
fn jvm_language_index(language: Language) -> Option<usize> {
    match language {
        Language::Java => Some(0),
        Language::Kotlin => Some(1),
        Language::Scala => Some(2),
        _ => None,
    }
}

fn peer_candidate_names(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    language: Language,
    facts: &DeclFacts,
) -> Vec<super::member_names::CandidateNames> {
    let owner = facts
        .is_constructor
        .then(|| analyzer.parent_of(candidate))
        .flatten();
    let raw = owner
        .as_ref()
        .map_or_else(|| candidate.terminal_name(), |owner| owner.terminal_name());
    let raw = brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes(raw);
    // Internal Kotlin members use $-suffixed JVM names. The collector indexes
    // that prefix, so internal alone is not an unknown name here.
    let mut peer_facts = facts.clone();
    peer_facts.has_internal = false;
    let unknown = match language {
        Language::Kotlin => kotlin_jvm_name_unknown(analyzer, cache, candidate, &peer_facts),
        Language::Scala => scala_jvm_name_unknown(analyzer, cache, candidate, facts),
        _ => false,
    };
    let scala_var = language == Language::Scala && candidate.is_field() && facts.scala_var;
    let mut names = vec![super::member_names::CandidateNames::new(
        raw, language, unknown, scala_var,
    )];
    if language == Language::Scala
        && candidate.is_class()
        && facts.is_object
        && let Some(authored) = raw.strip_suffix('$')
    {
        names.push(super::member_names::CandidateNames::new(
            authored, language, unknown, false,
        ));
    }
    if let Some(index) = facts.kotlin_data_component_index {
        names.push(super::member_names::CandidateNames::new(
            &format!("component{index}"),
            language,
            unknown,
            false,
        ));
    }
    names
}

fn collect_peer_mentions(
    root: tree_sitter::Node<'_>,
    source: &str,
    language: Language,
    wanted: &HashSet<String>,
) -> Matches {
    #[cfg(test)]
    PEER_SCANS.update(|count| count + 1);
    let mut mentions = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(node.kind())
            || node.kind() == "character_literal"
        {
            continue;
        }
        use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
        let role = match language {
            Language::Java => brokk_bifrost_jvm::java::structural::java_occurrence_role(node),
            Language::Kotlin => brokk_bifrost_jvm::kotlin::structural::kotlin_occurrence_role(node),
            Language::Scala => {
                brokk_bifrost_jvm::scala::structural::scala_occurrence_role(node, source)
            }
            _ => None,
        };
        // Without scope resolution, same-named local reads and statement labels
        // still veto candidates. Other non-reference roles remain mentions.
        let introduced = matches!(
            role,
            Some(
                OccurrenceRole::DeclarationName
                    | OccurrenceRole::Binder
                    | OccurrenceRole::ImportAlias
            )
        ) || (language == Language::Kotlin
            && brokk_bifrost_jvm::kotlin::syntax::kotlin_is_declaration_name(node));
        // Backquoted lookup identity remains unresolved (#18786).
        let stable_pattern = language == Language::Scala
            && role == Some(OccurrenceRole::Binder)
            && brokk_bifrost_jvm::scala::structural::scala_binder_is_backquoted_pattern(node);
        let package = match language {
            Language::Java => node.kind() == "package_declaration",
            Language::Kotlin => node.kind() == "package_header",
            Language::Scala => node.parent().is_some_and(|parent| {
                parent.kind() == "package_clause"
                    && parent.child_by_field_name("name") == Some(node)
            }),
            _ => false,
        };
        if package || (introduced && !stable_pattern) {
            continue;
        }
        if node.kind() == "string_literal" {
            let mut cursor = node.walk();
            let children: Vec<_> = node
                .named_children(&mut cursor)
                .filter(|child| match language {
                    Language::Java => child.kind() == "string_interpolation",
                    Language::Kotlin => matches!(
                        child.kind(),
                        "interpolated_expression" | "interpolated_identifier"
                    ),
                    _ => false,
                })
                .collect();
            stack.extend(children.into_iter().rev());
            continue;
        }
        if node.kind() == "string" {
            continue;
        }
        if node.kind() == "interpolated_string" {
            let mut cursor = node.walk();
            let children: Vec<_> = node
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "interpolation")
                .collect();
            stack.extend(children.into_iter().rev());
            continue;
        }
        if node.child_count() != 0 {
            let mut cursor = node.walk();
            let children: Vec<_> = node.children(&mut cursor).collect();
            stack.extend(children.into_iter().rev());
            continue;
        }
        let text = brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes(node_text(
            node, source,
        ));
        for name in
            std::iter::once(text).chain(text.match_indices('$').map(|(index, _)| &text[..index]))
        {
            if name.is_empty() {
                continue;
            }
            let relevant = wanted.contains(name)
                || super::member_names::structural_property_spellings(name)
                    .iter()
                    .any(|property| wanted.contains(property));
            if relevant && seen.insert(name.to_owned()) {
                mentions.push((name.to_owned(), node.start_position().row + 1));
            }
        }
    }
    mentions
}

/// Owned AST facts read from one declaration node. Keeping these owned lets
/// the file cache lend parse trees one file at a time without lifetime
/// plumbing through the rule checks.
#[derive(Default, Clone)]
pub(super) struct DeclFacts {
    pub(super) possibly_abstract: Option<bool>,
    pub(super) sam_noninterface_owner: bool,
    /// Written annotation spellings, one segment list per annotation.
    pub(super) annotations: Vec<Vec<String>>,
    /// Written supertype spellings, one segment list per direct supertype.
    supertypes: Vec<Vec<String>>,
    /// Parameter type spellings from the AST, when a parameter list was
    /// readable. `None` means unreadable, distinct from proven-empty.
    param_types_ast: Option<Vec<String>>,
    has_public: bool,
    pub(super) has_private: bool,
    pub(super) has_internal: bool,
    pub(super) accessor_annotations: Vec<Vec<String>>,
    pub(super) scala_var: bool,
    pub(super) has_static: bool,
    has_final: bool,
    has_override_keyword: bool,
    pub(super) convention_reason: Option<&'static str>,
    /// The node is a constructor declaration.
    pub(super) is_constructor: bool,
    /// The Java method is an element declared directly in an annotation type.
    pub(super) java_annotation_element: bool,
    /// Written field/property type spelling when readable.
    field_type: Option<String>,
    /// The node is a Scala `object_definition` (or Kotlin `object_declaration`).
    is_object: bool,
    /// The node could not be located at all.
    pub(super) unreadable: bool,
    pub(super) scala_case_class_component: bool,
    pub(super) scala_primary_constructor: bool,
    pub(super) scala_extension_owner: bool,
    pub(super) kotlin_override_member: bool,
    pub(super) kotlin_member: bool,
    pub(super) kotlin_data_component: bool,
    kotlin_data_component_index: Option<usize>,
    pub(super) kotlin_annotation_component: bool,
    pub(super) scala_symbolic: bool,
    pub(super) jvm_parameter_count: Option<usize>,
    pub(super) jvm_return_type: Option<String>,
    pub(super) kotlin_extension: bool,
    pub(super) java_super_constructor: Option<bool>,
    kotlin_secondary_all_defaults: bool,
}

/// The first veto that applies to `candidate`, in rule order: candidate
/// annotations, owner-chain annotations, entry points, serialization
/// members, then supertype overrides. `None` means no veto applies and the
/// candidate keeps its ordinary verdict.
fn veto_reason(
    analyzer: &dyn IAnalyzer,
    language: Language,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    facts: &DeclFacts,
    candidate_names: &super::member_names::CandidateNames,
) -> Option<String> {
    let file = candidate.source().clone();
    if facts.unreadable {
        return Some("dead-code veto: candidate source unavailable for veto checks".to_string());
    }

    // Candidate-local annotations: anything not known inert vetoes, and a
    // member-generating annotation may generate the very caller that no
    // static reference names.
    let owners = owner_chain(analyzer, candidate);
    let imports = cache.imports(analyzer, language, &file);
    let package = candidate.package_name().to_string();
    for written in &facts.annotations {
        let effect = annotation_effect(analyzer, language, &file, &package, &imports, written);
        match effect {
            AnnotationEffect::Inert => {}
            AnnotationEffect::MemberGenerating => {
                return Some(format!(
                    "dead-code veto: member-generating annotation @{}",
                    written.last().map(String::as_str).unwrap_or_default()
                ));
            }
            AnnotationEffect::Unknown => {
                return Some(format!(
                    "dead-code veto: annotation @{} is not known inert",
                    written.last().map(String::as_str).unwrap_or_default()
                ));
            }
        }
    }

    // Owner-chain annotations. An unknown type-level annotation (a
    // framework stereotype such as a component or entity marker) can route
    // calls to every member from outside the selection, so it vetoes all
    // member candidates. A member-generating owner annotation (Lombok
    // class-level generators and peers) generates code that can call
    // every member including constructors, so it vetoes all members too.
    let mut owner_facts: Vec<(CodeUnit, DeclFacts)> = Vec::new();
    for owner in &owners {
        let owner_file = owner.source().clone();
        let owner_imports = cache.imports(analyzer, language, &owner_file);
        let owner_package = owner.package_name().to_string();
        let facts_of_owner = decl_facts_of(analyzer, cache, language, owner);
        if facts_of_owner.unreadable {
            return Some(
                "dead-code veto: owner declaration unavailable for veto checks".to_string(),
            );
        }
        for written in &facts_of_owner.annotations {
            let effect = annotation_effect(
                analyzer,
                language,
                &owner_file,
                &owner_package,
                &owner_imports,
                written,
            );
            match effect {
                AnnotationEffect::Inert => {}
                AnnotationEffect::Unknown => {
                    return Some(format!(
                        "dead-code veto: owner annotation @{} is not known inert",
                        written.last().map(String::as_str).unwrap_or_default()
                    ));
                }
                AnnotationEffect::MemberGenerating => {
                    return Some(format!(
                        "dead-code veto: owner member-generating annotation @{} may generate members",
                        written.last().map(String::as_str).unwrap_or_default()
                    ));
                }
            }
        }
        owner_facts.push((owner.clone(), facts_of_owner));
    }

    if let Some(reason) =
        entry_point_reason(analyzer, language, candidate, facts, &owner_facts, cache)
    {
        return Some(reason);
    }
    // The type containing a launcher entry point is itself live: the
    // runtime reaches the type through its main method, never through a
    // static reference in the selection.
    if candidate.is_class() && contains_entry_main(analyzer, language, cache, candidate, facts) {
        return Some("dead-code veto: launcher entry-point owner type".to_string());
    }
    // A Scala object extending App is a launcher owner even with no
    // declared main: DelayedInit runs it through the App machinery.
    if language == Language::Scala && candidate.is_class() && facts.is_object {
        let chain = chain_info(analyzer, language, cache, candidate);
        if chain_has_app_named_type(&chain) {
            return Some("dead-code veto: launcher entry-point owner type".to_string());
        }
    }
    if let Some(reason) = serialization_reason(analyzer, candidate, facts, &owner_facts) {
        return Some(reason);
    }
    if let Some(reason) = override_reason(
        analyzer,
        language,
        candidate,
        facts,
        &owner_facts,
        cache,
        candidate_names,
    ) {
        return Some(reason);
    }
    None
}

/// Type-scope owners of `candidate`, innermost first. The walk stops at the
/// first non-type parent: package and file scopes carry no annotations that
/// attach to members (Kotlin file annotations never attach to members).
fn owner_chain(analyzer: &dyn IAnalyzer, candidate: &CodeUnit) -> Vec<CodeUnit> {
    let mut owners = Vec::new();
    let mut seen: HashSet<brokk_bifrost_core::analyzer::model::DeclarationId> = HashSet::new();
    let mut current = analyzer.parent_of(candidate);
    while let Some(owner) = current {
        if !seen.insert(owner.declaration_id()) {
            break;
        }
        if !(owner.is_class() || owner.owner_is_type_scope()) {
            break;
        }
        let is_class = owner.is_class();
        owners.push(owner.clone());
        if !is_class {
            break;
        }
        current = analyzer.parent_of(&owner);
    }
    owners
}

/// Resolve one written annotation spelling to its proven fully
/// qualified identity, or `None` when no proof pins it down:
///
/// - an explicit qualified spelling;
/// - a simple name bound by exactly one import binder to its target;
/// - a wildcard import whose package declares the name in the
///   selection (exactly one such package);
/// - a language implicit import (`java.lang.*`, `kotlin.*`, `scala.*`,
///   plus Kotlin's default `kotlin.jvm.*` for `JvmStatic`), but only
///   when NO workspace declaration anywhere in the selection carries
///   that simple name. This conservative shadow rule is one indexed
///   lookup by simple name across the selection (types, nested types,
///   typealiases), backed by same-file and same-package checks for
///   indexes without a selection-wide lookup. A shadowed implicit
///   name is unproven and resolves to `None`.
fn resolve_annotation_identity(
    analyzer: &dyn IAnalyzer,
    language: Language,
    file: &ProjectFile,
    package: &str,
    imports: &[Import],
    written: &[String],
) -> Option<String> {
    let resolved = resolve_annotation_identity_unshadowed(analyzer, language, imports, written);
    // Structural inert rule: an annotation is inert only when its
    // simple name is in the inert table AND no workspace type with
    // that simple name exists anywhere in the selection, regardless
    // of import form (qualified spellings and explicit binders
    // included). A shadowed inert name is unproven and vetoes.
    match &resolved {
        Some(fqn)
            if classify_annotation(Some(fqn)) == AnnotationEffect::Inert
                && written.last().is_some_and(|simple| {
                    has_workspace_type_named(analyzer, file, package, simple)
                }) =>
        {
            None
        }
        _ => resolved,
    }
}

/// Identity resolution before the inert-shadow gate: qualified
/// spelling, import binder, defining wildcard import, or language
/// implicit import. See [`resolve_annotation_identity`] for the gate.
fn annotation_import_binder<'a>(
    imports: &'a [Import],
    name: &str,
) -> std::result::Result<Option<&'a [String]>, ()> {
    let targets: HashSet<_> = imports
        .iter()
        .filter(|import| !import.wildcard && import.bound.as_deref() == Some(name))
        .map(|import| import.target.as_slice())
        .collect();
    if targets.len() > 1 {
        Err(())
    } else {
        Ok(targets.into_iter().next())
    }
}

fn resolve_annotation_identity_unshadowed(
    analyzer: &dyn IAnalyzer,
    language: Language,
    imports: &[Import],
    written: &[String],
) -> Option<String> {
    if written.len() > 1 {
        return Some(written.join("."));
    }
    let simple = written.first()?;
    if let Some(target) = annotation_import_binder(imports, simple).ok()? {
        return Some(target.join("."));
    }
    let wildcard_targets: HashSet<String> = imports
        .iter()
        .filter(|import| import.wildcard && !import.target.is_empty())
        .map(|import| format!("{}.{}", import.target.join("."), simple))
        .filter(|fqn| {
            analyzer
                .get_definitions(fqn)
                .iter()
                .any(|def| def.is_class())
        })
        .collect();
    if wildcard_targets.len() > 1 {
        return None;
    }
    if let Some(target) = wildcard_targets.into_iter().next() {
        return Some(target);
    }
    // Any wildcard import in the file displaces every bare
    // default-import annotation in it: the simple name may come from
    // the wildcard package, so implicit identity is unproven.
    if imports.iter().any(|import| import.wildcard) {
        return None;
    }
    let implicit = implicit_annotation_fqn(language, simple).or_else(|| {
        // Kotlin's default imports include kotlin.jvm.*, which supplies
        // JvmStatic without an explicit import.
        (language == Language::Kotlin && simple == "JvmStatic").then_some("kotlin.jvm.JvmStatic")
    })?;
    Some(implicit.to_string())
}

/// Whether any type-like declaration named `simple` exists anywhere in
/// the selection: one indexed lookup by simple name, backed by
/// same-file declarations and same-package definitions.
fn has_workspace_type_named(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    package: &str,
    simple: &str,
) -> bool {
    analyzer
        .lookup_candidates_by_identifier(simple)
        .iter()
        .any(|unit| unit.is_class())
        || analyzer
            .declarations_named(file, simple)
            .iter()
            .any(|unit| unit.is_class())
        || (!package.is_empty()
            && analyzer
                .get_definitions(&format!("{package}.{simple}"))
                .iter()
                .any(|def| def.is_class()))
}

/// Resolve one written annotation spelling to its effect through
/// [`resolve_annotation_identity`]; unresolved identity is
/// [`AnnotationEffect::Unknown`] and vetoes.
fn annotation_effect(
    analyzer: &dyn IAnalyzer,
    language: Language,
    file: &ProjectFile,
    package: &str,
    imports: &[Import],
    written: &[String],
) -> AnnotationEffect {
    classify_annotation(
        resolve_annotation_identity(analyzer, language, file, package, imports, written).as_deref(),
    )
}

/// Resolve a written supertype spelling to a fully qualified name, or
/// `None` when no proof pins it down. Supertype spellings resolve
/// through import binders and same-package declarations, then against
/// the language's implicit packages.
fn resolve_written_name(
    analyzer: &dyn IAnalyzer,
    language: Language,
    package: &str,
    imports: &[Import],
    written: &[String],
    annotations: bool,
) -> Option<String> {
    if written.len() > 1 {
        return Some(written.join("."));
    }
    let simple = written.first()?;
    let explicit: HashSet<String> = imports
        .iter()
        .filter(|import| !import.wildcard && import.bound.as_deref() == Some(simple.as_str()))
        .map(|import| import.target.join("."))
        .collect();
    if explicit.len() == 1 {
        return explicit.into_iter().next();
    }
    if explicit.len() > 1 {
        return None;
    }
    if !package.is_empty()
        && !analyzer
            .get_definitions(&format!("{package}.{simple}"))
            .is_empty()
    {
        return Some(format!("{package}.{simple}"));
    }
    let wildcard: HashSet<String> = imports
        .iter()
        .filter(|import| import.wildcard && !import.target.is_empty())
        .map(|import| format!("{}.{}", import.target.join("."), simple))
        .collect();
    if wildcard.len() == 1 {
        return wildcard.into_iter().next();
    }
    if wildcard.len() > 1 {
        return None;
    }
    if annotations {
        return implicit_annotation_fqn(language, simple).map(str::to_string);
    }
    // Supertype spellings resolve against the implicit packages
    // (java.lang / kotlin / scala) with no annotation-table restriction.
    match language {
        Language::Java => Some(format!("java.lang.{simple}")),
        Language::Kotlin => Some(format!("kotlin.{simple}")),
        Language::Scala => Some(format!("scala.{simple}")),
        _ => None,
    }
}

/// Parameter types and arity for one candidate: recorded signature
/// metadata first, AST spellings second. `None` type list means unreadable,
/// distinct from a proven-empty list.
struct ParamInfo {
    types: Option<Vec<String>>,
    arity: Option<usize>,
}

fn param_info(analyzer: &dyn IAnalyzer, candidate: &CodeUnit, facts: &DeclFacts) -> ParamInfo {
    let metadata = analyzer.signature_metadata(candidate);
    let types = metadata
        .iter()
        .find_map(|entry| entry.callable_parameter_types().map(|types| types.to_vec()))
        .or_else(|| facts.param_types_ast.clone());
    let arity = types.as_ref().map(Vec::len).or_else(|| {
        metadata.iter().find_map(|entry| {
            let arity = entry.callable_arity()?;
            (arity.required() == arity.total() && !arity.is_repeated()).then_some(arity.total())
        })
    });
    ParamInfo { types, arity }
}

/// Launcher-main parameter count rule: zero or one parameter of ANY
/// type. No parameter-type text check remains (IntArray, spaced
/// brackets, and foreign element types all count the same); a readable
/// count above one is an ordinary method, and an unreadable count
/// fails closed.
fn main_param_count_ok(params: &ParamInfo) -> bool {
    match &params.types {
        Some(types) => types.len() <= 1,
        None => params.arity.is_none_or(|arity| arity <= 1),
    }
}

/// Whether any direct member function of `owner` is a launcher entry
/// point. An unreadable member fails closed: it may be the launcher.
fn contains_entry_main(
    analyzer: &dyn IAnalyzer,
    language: Language,
    cache: &mut FileCache,
    owner: &CodeUnit,
    owner_facts: &DeclFacts,
) -> bool {
    let file = owner.source().clone();
    let members = cache.declarations_of(analyzer, &file);
    let owner_id = owner.declaration_id();
    let parent_id = |unit: &CodeUnit| {
        analyzer
            .parent_of(unit)
            .map(|parent| parent.declaration_id())
    };
    // Direct member functions of the owner.
    let direct: Vec<CodeUnit> = members
        .iter()
        .filter(|member| member.is_function() && parent_id(member).as_ref() == Some(&owner_id))
        .cloned()
        .collect();
    for member in &direct {
        let member_facts = decl_facts_of(analyzer, cache, language, member);
        if member_facts.unreadable {
            return true;
        }
        let member_owner_facts = vec![(owner.clone(), owner_facts.clone())];
        if entry_point_reason(
            analyzer,
            language,
            member,
            &member_facts,
            &member_owner_facts,
            cache,
        )
        .is_some()
        {
            return true;
        }
    }
    // Member functions of direct nested types (one level), Kotlin
    // companions only: their statics live on the enclosing class, so a
    // launcher main there makes the enclosing type live. Java/Scala
    // nested types keep their own identity and never propagate.
    let nested: Vec<CodeUnit> = members
        .iter()
        .filter(|unit| unit.is_class() && parent_id(unit).as_ref() == Some(&owner_id))
        .cloned()
        .collect();
    for child in &nested {
        let is_kotlin_companion = language == Language::Kotlin
            && analyzer
                .signature_metadata(child)
                .iter()
                .any(|entry| entry.is_companion_object());
        if !is_kotlin_companion {
            continue;
        }
        let child_id = child.declaration_id();
        let child_facts = decl_facts_of(analyzer, cache, language, child);
        if child_facts.unreadable {
            continue;
        }
        let child_members: Vec<CodeUnit> = members
            .iter()
            .filter(|member| member.is_function() && parent_id(member).as_ref() == Some(&child_id))
            .cloned()
            .collect();
        for member in &child_members {
            let member_facts = decl_facts_of(analyzer, cache, language, member);
            if member_facts.unreadable {
                return true;
            }
            let member_owner_facts = vec![(child.clone(), child_facts.clone())];
            if entry_point_reason(
                analyzer,
                language,
                member,
                &member_facts,
                &member_owner_facts,
                cache,
            )
            .is_some()
            {
                return true;
            }
        }
    }
    false
}

/// Program entry points. Java `main` and Scala `main` shapes live here;
/// Kotlin entry points are already excluded at candidate selection by the
/// shared consumer (top-level and `@JvmStatic` object `main`), and a Scala
/// `@main` annotation is already vetoed by the annotation rule above
/// (`scala.main` is not known inert).
fn entry_point_reason(
    analyzer: &dyn IAnalyzer,
    language: Language,
    candidate: &CodeUnit,
    facts: &DeclFacts,
    owner_facts: &[(CodeUnit, DeclFacts)],
    cache: &mut FileCache,
) -> Option<String> {
    if !candidate.is_function() || candidate.terminal_name() != "main" {
        return None;
    }
    match language {
        Language::Java => java_main_reason(analyzer, candidate, facts),
        Language::Scala => scala_main_reason(analyzer, candidate, facts, owner_facts, cache),
        Language::Kotlin => {
            // Named objects/companions only (reached through the owner
            // scan; top-level and proven-@JvmStatic object mains are
            // already excluded at candidate selection). A member main
            // is a launcher candidate iff (a) it carries a written
            // annotation whose identity is proven kotlin.jvm.JvmStatic
            // OR unresolved/unknown (could be JvmStatic; a wildcard
            // import displacing the implicit identity counts as
            // unresolved, never as proven non-JvmStatic), and (b) its
            // parameter list is empty or exactly one array/vararg
            // parameter (zero-argument mains are Java launchers).
            // Unannotated mains and mains whose annotations all resolve
            // to known non-JvmStatic types emit instance methods and
            // stay reportable. Unreadable parameters with a possible
            // JvmStatic annotation fail closed.
            let owner_is_object = owner_facts
                .first()
                .is_some_and(|(_, owner_facts)| owner_facts.is_object);
            if !owner_is_object {
                return None;
            }
            let file = candidate.source().clone();
            let package = candidate.package_name().to_string();
            let imports = cache.imports(analyzer, language, &file);
            let possible_jvm_static = facts.annotations.iter().any(|written| {
                match resolve_annotation_identity(
                    analyzer, language, &file, &package, &imports, written,
                ) {
                    Some(fqn) => fqn == "kotlin.jvm.JvmStatic",
                    None => true,
                }
            });
            let params = param_info(analyzer, candidate, facts);
            let params_ok = main_param_count_ok(&params);
            (possible_jvm_static && params_ok)
                .then(|| "dead-code veto: program entry point main".to_string())
        }
        _ => None,
    }
}

fn java_main_reason(
    analyzer: &dyn IAnalyzer,
    candidate: &CodeUnit,
    facts: &DeclFacts,
) -> Option<String> {
    let metadata = analyzer.signature_metadata(candidate);
    let recorded = metadata
        .iter()
        .find(|entry| entry.callable_modifiers_recorded());
    let is_static = match recorded {
        Some(entry) => entry.callable_is_static(),
        None => facts.has_static,
    };
    if !is_static {
        return None;
    }
    let params = param_info(analyzer, candidate, facts);
    main_param_count_ok(&params).then(|| "dead-code veto: program entry point main".to_string())
}

fn scala_main_reason(
    analyzer: &dyn IAnalyzer,
    candidate: &CodeUnit,
    facts: &DeclFacts,
    owner_facts: &[(CodeUnit, DeclFacts)],
    cache: &mut FileCache,
) -> Option<String> {
    let params = param_info(analyzer, candidate, facts);
    // Only an object's main is launcher-compatible: the JVM finds it
    // through the static forwarder. A class instance `main` (any
    // parameter shape) and a Seq-parameter main are ordinary methods.
    let owner_is_object = owner_facts
        .first()
        .is_some_and(|(_, facts)| facts.is_object);
    if owner_is_object && main_param_count_ok(&params) {
        return Some("dead-code veto: program entry point main".to_string());
    }

    // A `main` in a subtype of `scala.App` runs through the DelayedInit
    // machinery the supertype provides.
    if let Some((owner, _)) = owner_facts.first() {
        let chain = chain_info(analyzer, Language::Scala, cache, owner);
        if chain_has_app_named_type(&chain) {
            return Some("dead-code veto: main in scala.App subtype".to_string());
        }
    }
    None
}

/// Whether the chain names any type whose simple name is `App`
/// (resolved or unresolved, any package): a Scala launcher shape.
fn chain_has_app_named_type(info: &ChainInfo) -> bool {
    info.fqns
        .iter()
        .any(|fqn| fqn.rsplit('.').next().is_some_and(|leaf| leaf == "App"))
}

/// What an owner's supertype walk found: every resolved supertype name on
/// the chain, and whether any link is external or unresolved.
struct ChainInfo {
    external: bool,
    fqns: HashSet<String>,
    ancestors: Vec<CodeUnit>,
}

/// Walk `owner`'s direct supertypes transitively through in-selection
/// declarations. A supertype spelling that does not resolve to an
/// in-selection declaration marks the chain external; the walk never
/// invents members for it.
fn chain_info(
    analyzer: &dyn IAnalyzer,
    language: Language,
    cache: &mut FileCache,
    owner: &CodeUnit,
) -> ChainInfo {
    let mut info = ChainInfo {
        external: false,
        fqns: HashSet::new(),
        ancestors: Vec::new(),
    };
    let mut visited: HashSet<brokk_bifrost_core::analyzer::model::DeclarationId> = HashSet::new();
    let mut pending: Vec<CodeUnit> = vec![owner.clone()];
    while let Some(current) = pending.pop() {
        if !visited.insert(current.declaration_id()) {
            continue;
        }
        let facts = decl_facts_of(analyzer, cache, language, &current);
        if facts.unreadable {
            info.external = true;
            continue;
        }
        let file = current.source().clone();
        let imports = cache.imports(analyzer, language, &file);
        let package = current.package_name().to_string();
        for written in &facts.supertypes {
            let (fqn, defs) = resolve_supertype(analyzer, language, &package, &imports, written);
            let benign_root = BENIGN_SUPERTYPE_ROOTS.contains(&fqn.as_str());
            info.fqns.insert(fqn);
            if defs.is_empty() {
                if !benign_root {
                    info.external = true;
                }
            } else {
                info.ancestors.extend(defs.iter().cloned());
                pending.extend(defs);
            }
        }
    }
    info
}

/// Resolve one written supertype spelling to a fully qualified name and
/// its in-selection definitions (empty when external or unresolved).
fn resolve_supertype(
    analyzer: &dyn IAnalyzer,
    language: Language,
    package: &str,
    imports: &[Import],
    written: &[String],
) -> (String, Vec<CodeUnit>) {
    let defs_of = |fqn: &str| -> Vec<CodeUnit> {
        analyzer
            .get_definitions(fqn)
            .into_iter()
            .filter(|def| def.is_class() && language_for_file(def.source()) == language)
            .collect()
    };
    if let Some(fqn) = resolve_written_name(analyzer, language, package, imports, written, false) {
        let defs = defs_of(&fqn);
        if !defs.is_empty() {
            return (fqn, defs);
        }
        // A nested spelling (`Outer.Inner`) resolves under the package
        // when the plain join does not.
        if written.len() > 1 && !package.is_empty() {
            let nested = format!("{package}.{}", written.join("."));
            let defs = defs_of(&nested);
            if !defs.is_empty() {
                return (nested, defs);
            }
        }
        return (fqn, defs);
    }
    (written.join("."), Vec::new())
}

/// Whether the candidate is declared private: `Some` when a readable
/// source states it, `None` when no readable source does.
fn java_private_state(
    analyzer: &dyn IAnalyzer,
    language: Language,
    candidate: &CodeUnit,
    facts: &DeclFacts,
) -> Option<bool> {
    if language != Language::Java {
        return Some(facts.has_private);
    }
    let metadata = analyzer.signature_metadata(candidate);
    if let Some(entry) = metadata
        .iter()
        .find(|entry| entry.callable_modifiers_recorded())
    {
        return match entry.callable_declared_visibility() {
            Some(DeclaredVisibility::Private) => Some(true),
            Some(DeclaredVisibility::Unknown) | None => None,
            Some(_) => Some(false),
        };
    }
    Some(facts.has_private)
}

fn definitely_non_overridable(
    analyzer: &dyn IAnalyzer,
    language: Language,
    candidate: &CodeUnit,
    facts: &DeclFacts,
) -> bool {
    if java_private_state(analyzer, language, candidate, facts) == Some(true) {
        return true;
    }
    if language != Language::Java {
        return false;
    }
    let metadata = analyzer.signature_metadata(candidate);
    metadata
        .iter()
        .find(|entry| entry.callable_modifiers_recorded())
        .map_or(facts.has_static, |entry| entry.callable_is_static())
}

/// Java serialization magic members, maximal rule: any member named
/// writeObject/readObject/readObjectNoData/writeReplace/readResolve
/// with at most one parameter (no parameter-type name filter), and
/// any field named serialVersionUID, in any type vetoes. No
/// static/final/access or Serializable-chain shape check may turn
/// these vetoes back into findings; an unreadable parameter count
/// fails closed.
fn serialization_reason(
    analyzer: &dyn IAnalyzer,
    candidate: &CodeUnit,
    facts: &DeclFacts,
    owner_facts: &[(CodeUnit, DeclFacts)],
) -> Option<String> {
    let name = candidate.terminal_name();
    let is_magic_method = candidate.is_function()
        && matches!(
            name,
            "writeObject" | "readObject" | "readObjectNoData" | "writeReplace" | "readResolve"
        );
    let is_magic_field = candidate.is_field() && name == "serialVersionUID";
    if !is_magic_method && !is_magic_field {
        return None;
    }
    // A member of some type: top-level namesakes are not serialization
    // callbacks.
    owner_facts.first()?;
    if is_magic_method {
        let params = param_info(analyzer, candidate, facts);
        if params.arity.is_some_and(|arity| arity > 1) {
            return None;
        }
    }
    Some(format!("dead-code veto: serialization magic member {name}"))
}

/// Whether the candidate carries its language's override marker: Java
/// `@Override` (any spelling), or the Kotlin/Scala `override` modifier
/// (recorded signature metadata first, AST keyword as fallback).
fn override_marker(
    analyzer: &dyn IAnalyzer,
    language: Language,
    candidate: &CodeUnit,
    facts: &DeclFacts,
) -> bool {
    match language {
        Language::Java => facts
            .annotations
            .iter()
            .any(|written| written.last().is_some_and(|leaf| leaf == "Override")),
        _ => {
            let metadata = analyzer.signature_metadata(candidate);
            match metadata
                .iter()
                .find_map(|entry| entry.callable_override_modifier())
            {
                Some(modifier) => modifier == CallableOverrideModifier::Override,
                None => facts.has_override_keyword,
            }
        }
    }
}

/// Overrides and implementations of supertype members, including implicit
/// Object members and external or unresolved supertype chains.
fn override_reason(
    analyzer: &dyn IAnalyzer,
    language: Language,
    candidate: &CodeUnit,
    facts: &DeclFacts,
    owner_facts: &[(CodeUnit, DeclFacts)],
    cache: &mut FileCache,
    candidate_names: &super::member_names::CandidateNames,
) -> Option<String> {
    let is_function = candidate.is_function();
    // Kotlin/Scala val/var properties override supertype properties
    // exactly like methods; Java fields cannot override.
    let is_property = language != Language::Java && candidate.is_field();
    if !is_function && !is_property {
        return None;
    }
    let name = candidate.terminal_name();
    let (owner, _) = owner_facts.first()?;
    if facts.is_constructor {
        return None;
    }
    let marker = override_marker(analyzer, language, candidate, facts);

    if !marker && definitely_non_overridable(analyzer, language, candidate, facts) {
        return None;
    }

    // Every class has an implicit Object/Any root. Match by name alone
    // regardless of marker, parameter spelling or arity, to fail closed.
    if is_function
        && matches!(
            name,
            "equals" | "hashCode" | "toString" | "finalize" | "clone"
        )
    {
        return Some(format!(
            "dead-code veto: overrides java.lang.Object member {name}"
        ));
    }

    if is_function
        && name == "getClass"
        && param_info(analyzer, candidate, facts)
            .arity
            .is_none_or(|arity| arity == 0)
    {
        return Some("dead-code veto: overrides java.lang.Object member getClass".to_string());
    }
    if marker {
        return Some("dead-code veto: override marker on member".to_string());
    }
    let chain = chain_info(analyzer, language, cache, owner);
    for ancestor in &chain.ancestors {
        if cache.has_overridable_member(analyzer, ancestor, candidate_names) {
            return Some(format!(
                "dead-code veto: workspace supertype declares member {name}"
            ));
        }
    }

    // Uniform structural rule (all languages): every non-private,
    // non-static, non-constructor member -- methods including final
    // ones, and Kotlin/Scala val/var properties -- of a type whose
    // supertype chain has ANY external or unresolved link (benign
    // java.lang.Object/kotlin.Any/scala.Any(AnyRef) roots excluded)
    // may be dispatched from outside the selection. The override
    // marker is not required: in Java it is optional, and in
    // Kotlin/Scala an unmarked member of an external hierarchy can
    // still be an implementation the external supertype's callers
    // reach. Private helpers stay reportable.
    {
        let metadata = analyzer.signature_metadata(candidate);
        let recorded = metadata
            .iter()
            .find(|entry| entry.callable_modifiers_recorded());
        let is_private = matches!(
            java_private_state(analyzer, language, candidate, facts),
            Some(true)
        );
        let is_static = match language {
            Language::Java => match recorded {
                Some(entry) => entry.callable_is_static(),
                None => facts.has_static,
            },
            Language::Kotlin => {
                let file = candidate.source().clone();
                let package = candidate.package_name().to_string();
                let imports = cache.imports(analyzer, language, &file);
                facts.annotations.iter().any(|written| {
                    matches!(
                        resolve_annotation_identity(
                            analyzer, language, &file, &package, &imports, written,
                        )
                        .as_deref(),
                        Some("kotlin.jvm.JvmStatic" | "kotlin.jvm.JvmField")
                    )
                })
            }
            _ => false,
        };
        let is_constructor = metadata.iter().any(|entry| entry.callable_is_constructor());
        if !is_private && !is_static && !is_constructor && chain.external {
            return Some(if is_function {
                "dead-code veto: overridable method in external-supertype hierarchy".to_string()
            } else {
                "dead-code veto: overridable member in external-supertype hierarchy".to_string()
            });
        }
    }
    None
}

/// Owned facts for one declaration, located by the analyzer's own ranges.
/// An exact-range node wins; otherwise the smallest declaration-kind node
/// containing a range is used. No node at all is unreadable.
pub(super) fn decl_facts_of(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    language: Language,
    unit: &CodeUnit,
) -> DeclFacts {
    let key = (unit.declaration_id(), language);
    if let Some(facts) = cache.decl_facts.get(&key) {
        return facts.clone();
    }
    let file = unit.source().clone();
    let ranges = analyzer.ranges_of(unit);
    let found = cache.with_file(analyzer, &file, |source, root| {
        let node = ranges
            .iter()
            .find_map(|range| node_for_exact_range(root, range))
            .or_else(|| {
                ranges
                    .iter()
                    .find_map(|range| smallest_container(root, range))
            });
        node.map(|node| {
            let mut facts = extract_facts(language, node, source);
            if matches!(language, Language::Kotlin | Language::Scala)
                && (unit.is_function() || unit.is_class())
                && !node.has_error()
            {
                let owner = match node.kind() {
                    "class_declaration" | "class_definition" => Some(node),
                    "primary_constructor" => node.parent(),
                    "secondary_constructor" | "function_definition" => {
                        node.parent().and_then(|body| body.parent())
                    }
                    _ => None,
                };
                if let Some(owner) = owner.filter(|owner| {
                    matches!(owner.kind(), "class_declaration" | "class_definition")
                        && !owner.has_error()
                }) {
                    let can_extend = match language {
                        Language::Kotlin => {
                            kotlin_has_modifier(owner, "open")
                                || kotlin_has_modifier(owner, "abstract")
                        }
                        Language::Scala => {
                            !brokk_bifrost_jvm::scala::ambient_use::scala_has_modifier(
                                owner, "final",
                            )
                        }
                        _ => unreachable!(),
                    };
                    if !can_extend {
                        facts.java_super_constructor = Some(false);
                    } else if language == Language::Kotlin {
                        let constructor = match node.kind() {
                            "primary_constructor" | "secondary_constructor" => Some(node),
                            "class_declaration" => named_children(owner)
                                .into_iter()
                                .find(|n| n.kind() == "primary_constructor"),
                            _ => None,
                        };
                        facts.java_super_constructor = match constructor {
                            None if unit.is_class() => Some(
                                !named_children(owner)
                                    .into_iter()
                                    .filter(|n| n.kind() == "class_body")
                                    .flat_map(named_children)
                                    .any(|n| n.kind() == "secondary_constructor"),
                            ),
                            Some(constructor) if kotlin_has_modifier(constructor, "private") => {
                                Some(false)
                            }
                            Some(constructor) if constructor.kind() == "primary_constructor" => {
                                let params: Vec<_> = named_children(constructor)
                                    .into_iter()
                                    .filter(|n| n.kind() == "class_parameter")
                                    .collect();
                                if unit.is_class() && !params.is_empty() {
                                    Some(false)
                                } else {
                                    Some(params.iter().all(|p| {
                                        brokk_bifrost_jvm::kotlin::syntax::kotlin_parameter_default(
                                            *p,
                                        )
                                        .is_some()
                                    }))
                                }
                            }
                            Some(constructor) if constructor.kind() == "secondary_constructor" => {
                                named_children(constructor)
                                    .into_iter()
                                    .find(|n| n.kind() == "function_value_parameters")
                                    .map(|p| {
                                        let params: Vec<_> = named_children(p)
                                            .into_iter()
                                            .filter(|n| n.kind() == "parameter")
                                            .collect();
                                        facts.kotlin_secondary_all_defaults = !params.is_empty()
                                            && params.iter().all(|p| brokk_bifrost_jvm::kotlin::syntax::kotlin_parameter_default(*p).is_some());
                                        params.is_empty()
                                    })
                            }
                            _ => None,
                        };
                    } else if node.kind() == "function_definition" && facts.is_constructor {
                        facts.java_super_constructor = if facts.has_private {
                            Some(false)
                        } else {
                            Some(
                                named_children(node)
                                    .into_iter()
                                    .filter(|n| n.kind() == "parameters")
                                    .all(|list| {
                                        named_children(list)
                                            .into_iter()
                                            .all(|n| n.kind() != "parameter")
                                    }),
                            )
                        };
                    } else if node.kind() == "class_definition" {
                        let lists: Vec<_> = named_children(owner)
                            .into_iter()
                            .filter(|n| n.kind() == "class_parameters")
                            .collect();
                        let private = named_children(owner)
                            .into_iter()
                            .find(|n| n.kind() == "access_modifier")
                            .is_some_and(|modifier| {
                                subtree_has_leaf_text(modifier, source, "private")
                            });
                        facts.java_super_constructor = Some(
                            !private
                                && lists.iter().all(|list| {
                                    named_children(*list)
                                        .into_iter()
                                        .all(|n| n.kind() != "class_parameter")
                                })
                                && (!unit.is_class() || lists.is_empty()),
                        );
                    }
                }
            }
            if unit.is_function() && !node.has_error() {
                let children = named_children(node);
                match language {
                    Language::Java if node.kind() == "method_declaration" => {
                        facts.jvm_parameter_count =
                            node.child_by_field_name("parameters").map(|p| {
                                named_children(p)
                                    .into_iter()
                                    .filter(|child| {
                                        matches!(
                                            child.kind(),
                                            "formal_parameter" | "spread_parameter"
                                        )
                                    })
                                    .count()
                            });
                        facts.jvm_return_type = node
                            .child_by_field_name("type")
                            .map(|n| node_text(n, source).to_owned());
                    }
                    Language::Kotlin if node.kind() == "function_declaration" => {
                        facts.jvm_parameter_count = children
                            .iter()
                            .find(|n| n.kind() == "function_value_parameters")
                            .map(|p| {
                                named_children(*p)
                                    .into_iter()
                                    .filter(|n| n.kind() == "parameter")
                                    .count()
                            });
                        facts.kotlin_extension = node.child_by_field_name("receiver").is_some();
                        facts.jvm_return_type =
                            brokk_bifrost_jvm::kotlin::syntax::kotlin_declared_return_type_text(
                                node, source,
                            );
                    }
                    Language::Scala
                        if matches!(
                            node.kind(),
                            "function_definition" | "function_declaration"
                        ) =>
                    {
                        facts.jvm_parameter_count = Some(
                            children
                                .iter()
                                .filter(|n| n.kind() == "parameters")
                                .map(|p| {
                                    named_children(*p)
                                        .into_iter()
                                        .filter(|n| {
                                            matches!(n.kind(), "parameter" | "class_parameter")
                                        })
                                        .count()
                                })
                                .sum(),
                        );
                        facts.jvm_return_type = node
                            .child_by_field_name("return_type")
                            .map(|n| node_text(n, source).to_owned());
                    }
                    _ => {}
                }
            }
            if language == Language::Kotlin
                && unit.is_field()
                && node.kind() == "class_parameter"
                && let Some(owner) = node.parent().and_then(|p| p.parent())
            {
                facts.kotlin_data_component =
                    brokk_bifrost_jvm::kotlin::declarations::kotlin_is_data_class(owner, source);
                if facts.kotlin_data_component {
                    facts.kotlin_data_component_index = node.parent().and_then(|constructor| {
                        named_children(constructor).into_iter()
                            .filter(|child| child.kind() == "class_parameter")
                            .position(|child| child.id() == node.id())
                            .map(|index| index + 1)
                    });
                }
                facts.kotlin_annotation_component = matches!(
                    brokk_bifrost_jvm::kotlin::declarations::kotlin_class_like_kind(owner),
                    Some(brokk_bifrost_jvm::kotlin::declarations::KotlinClassLikeKind::Annotation)
                );
            }
            facts.scala_primary_constructor = language == Language::Scala
                && unit.is_function()
                && node.kind() == "class_definition";
            if language == Language::Scala && (unit.is_function() || unit.is_field()) {
                let declaration = if matches!(
                    node.kind(),
                    "function_definition"
                        | "function_declaration"
                        | "val_definition"
                        | "val_declaration"
                        | "var_definition"
                        | "var_declaration"
                ) {
                    Some(node)
                } else if unit.is_field() {
                    let mut cursor = node.parent();
                    let mut declaration = None;
                    while let Some(current) = cursor {
                        if matches!(
                            current.kind(),
                            "val_definition"
                                | "val_declaration"
                                | "var_definition"
                                | "var_declaration"
                        ) {
                            declaration = Some(current);
                            break;
                        }
                        if matches!(
                            current.kind(),
                            "block"
                                | "template_body"
                                | "class_definition"
                                | "object_definition"
                                | "trait_definition"
                                | "function_definition"
                                | "function_declaration"
                        ) {
                            break;
                        }
                        cursor = current.parent();
                    }
                    declaration
                } else {
                    None
                };
                if let Some(declaration) = declaration
                    && let Some(parent) = declaration.parent()
                {
                    facts.scala_extension_owner = parent.kind() == "extension_definition"
                        || (parent.kind() == "template_body"
                            && parent.parent().is_some_and(|class| {
                                class.kind() == "class_definition"
                                    && brokk_bifrost_jvm::scala::ambient_use::scala_has_modifier(
                                        class, "implicit",
                                    )
                            }));
                }
            }
            if language == Language::Scala && unit.is_field() {
                let mut cursor = Some(node);
                while let Some(current) = cursor {
                    if current.kind() == "class_parameter" {
                        facts.scala_case_class_component = current
                            .parent()
                            .and_then(|p| p.parent())
                            .is_some_and(|owner| {
                                owner.kind() == "full_enum_case"
                                    || brokk_bifrost_jvm::scala::structural::is_case_class(owner)
                            });
                        break;
                    }
                    if matches!(
                        current.kind(),
                        "template_body" | "class_definition" | "function_definition"
                    ) {
                        break;
                    }
                    cursor = current.parent();
                }
            }
            // A containing declaration is not proof of this owner's kind.
            if !ranges.iter().any(|range| {
                node.start_byte() == range.start_byte && node.end_byte() == range.end_byte
            }) {
                facts.sam_noninterface_owner = false;
                facts.possibly_abstract = None;
            }
            if language == Language::Java
                && (unit.is_function() || unit.is_field())
                && matches!(node.kind(), "formal_parameter" | "spread_parameter")
                && node
                    .parent()
                    .and_then(|parameters| parameters.parent())
                    .is_some_and(|record| record.kind() == "record_declaration")
            {
                facts.convention_reason = Some(if unit.is_field() {
                    "Java record component field is used by generated record members"
                } else {
                    "Java record accessor may be called by a record pattern"
                });
            }
            facts
        })
    });
    let mut facts = found.flatten().unwrap_or_else(|| DeclFacts {
        unreadable: true,
        ..DeclFacts::default()
    });
    if unit.is_function() {
        facts.is_constructor |= analyzer
            .signature_metadata(unit)
            .iter()
            .any(|m| m.callable_is_constructor());
    }
    if facts.kotlin_secondary_all_defaults {
        facts.java_super_constructor = convention_annotation(
            analyzer,
            cache,
            unit,
            Language::Kotlin,
            &facts,
            &["kotlin.jvm.JvmOverloads"],
        );
    }
    cache.decl_facts.insert(key, facts.clone());
    facts
}

pub(super) fn convention_annotation(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    language: Language,
    facts: &DeclFacts,
    names: &[&str],
) -> Option<bool> {
    if facts.annotations.is_empty() && facts.accessor_annotations.is_empty() {
        return Some(false);
    }
    let annotations = facts.annotations.iter().chain(&facts.accessor_annotations);
    let imports = cache.imports(analyzer, language, candidate.source());
    let mut unknown = false;
    for written in annotations {
        let identity = if written.len() > 1 {
            if let Ok(Some(target)) = annotation_import_binder(&imports, &written[0]) {
                Some(
                    target
                        .iter()
                        .chain(&written[1..])
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("."),
                )
            } else if annotation_import_binder(&imports, &written[0]).is_err() {
                None
            } else if matches!(written[0].as_str(), "scala" | "kotlin" | "java")
                || analyzer
                    .get_definitions(&written.join("."))
                    .iter()
                    .any(|d| d.is_class())
            {
                Some(written.join("."))
            } else {
                None
            }
        } else {
            resolve_annotation_identity_unshadowed(analyzer, language, &imports, written)
        };
        match identity {
            Some(identity) if names.contains(&identity.as_str()) => return Some(true),
            Some(_) => {}
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(false) }
}

const DECLARATION_KINDS: &[&str] = &[
    "annotation_type_element_declaration",
    "method_declaration",
    "constructor_declaration",
    "compact_constructor_declaration",
    "primary_constructor",
    "secondary_constructor",
    "field_declaration",
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
    "function_declaration",
    "property_declaration",
    "object_declaration",
    "companion_object",
    "function_definition",
    "function_declaration",
    "given_definition",
    "class_definition",
    "object_definition",
    "trait_definition",
    "enum_definition",
    "val_definition",
    "val_declaration",
    "var_definition",
    "var_declaration",
];

/// The smallest declaration-kind node containing `range`, by iterative
/// preorder walk. Used only when no node matches the range exactly.
pub(super) fn smallest_container<'tree>(
    root: tree_sitter::Node<'tree>,
    range: &brokk_bifrost_core::analyzer::model::Range,
) -> Option<tree_sitter::Node<'tree>> {
    let mut best: Option<tree_sitter::Node<'tree>> = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() <= range.start_byte && range.end_byte <= node.end_byte() {
            if DECLARATION_KINDS.contains(&node.kind()) {
                let tighter = best.is_none_or(|current| {
                    node.end_byte() - node.start_byte() < current.end_byte() - current.start_byte()
                });
                if tighter {
                    best = Some(node);
                }
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
    }
    best
}

fn extract_facts(language: Language, node: tree_sitter::Node<'_>, source: &str) -> DeclFacts {
    let mut facts = match language {
        Language::Java => extract_java_facts(node, source),
        Language::Kotlin => extract_kotlin_facts(node, source),
        Language::Scala => extract_scala_facts(node, source),
        _ => DeclFacts {
            unreadable: true,
            ..DeclFacts::default()
        },
    };
    facts.possibly_abstract = match (language, node.kind()) {
        (Language::Java, "method_declaration") => Some(node.child_by_field_name("body").is_none()),
        (Language::Java, "annotation_type_element_declaration") => Some(true),
        (Language::Kotlin, "function_declaration") => Some(
            !named_children(node)
                .iter()
                .any(|child| child.kind() == "function_body"),
        ),
        (Language::Scala, "function_definition") => Some(false),
        (Language::Scala, "function_declaration") => Some(true),
        _ => None,
    };
    facts.sam_noninterface_owner = match language {
        Language::Java => matches!(
            node.kind(),
            "class_declaration" | "enum_declaration" | "annotation_type_declaration"
        ),
        Language::Kotlin => matches!(
            brokk_bifrost_jvm::kotlin::declarations::kotlin_class_like_kind(node),
            Some(
                brokk_bifrost_jvm::kotlin::declarations::KotlinClassLikeKind::Class
                    | brokk_bifrost_jvm::kotlin::declarations::KotlinClassLikeKind::Enum
            )
        ),
        _ => false,
    };
    facts.is_constructor |= is_constructor_node(language, node, source);
    facts
}

fn is_constructor_node(language: Language, node: tree_sitter::Node<'_>, source: &str) -> bool {
    match language {
        Language::Java => matches!(
            node.kind(),
            "constructor_declaration" | "compact_constructor_declaration"
        ),
        Language::Kotlin => matches!(node.kind(), "primary_constructor" | "secondary_constructor"),
        Language::Scala => {
            node.kind() == "function_definition"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| node_text(name, source) == "this")
        }
        _ => false,
    }
}

/// Leaf identifier texts under `node`, in source order. For a scoped or
/// qualified name node these are exactly its dotted segments.
pub(super) fn leaf_identifier_texts(node: tree_sitter::Node<'_>, source: &str) -> Vec<String> {
    const LEAF_KINDS: &[&str] = &[
        "identifier",
        "type_identifier",
        "simple_identifier",
        "stable_identifier",
        "operator_identifier",
    ];
    let mut texts = Vec::new();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if LEAF_KINDS.contains(&current.kind()) && current.child_count() == 0 {
            let text = source[current.byte_range()].trim();
            if !text.is_empty() {
                texts.push(text.to_string());
            }
            continue;
        }
        let mut cursor = current.walk();
        let mut children = Vec::new();
        for child in current.named_children(&mut cursor) {
            children.push(child);
        }
        children.reverse();
        stack.extend(children);
    }
    texts
}

pub(super) fn node_text<'a>(node: tree_sitter::Node<'_>, source: &'a str) -> &'a str {
    source[node.byte_range()].trim()
}

/// The `modifiers` child of a declaration node, when it has one.
fn modifiers_of(node: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    named_children(node)
        .into_iter()
        .find(|child| child.kind() == "modifiers")
}

fn extract_java_facts(node: tree_sitter::Node<'_>, source: &str) -> DeclFacts {
    let mut facts = DeclFacts {
        java_annotation_element: node.kind() == "annotation_type_element_declaration"
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "annotation_type_body"),
        ..DeclFacts::default()
    };
    if node.kind() == "method_declaration"
        && node
            .child_by_field_name("parameters")
            .is_some_and(|params| callable_arity_for_parameters(params).total() == 0)
        && let Some(record) = node.parent().and_then(|body| body.parent())
        && record.kind() == "record_declaration"
        && let Some(name) = node.child_by_field_name("name")
        && let Some(parameters) = record.child_by_field_name("parameters")
        && java_record_components(parameters).map_or(true, |components| {
            components
                .into_iter()
                .any(|component| node_text(component.name, source) == node_text(name, source))
        })
    {
        facts.convention_reason = Some("Java record accessor may be called by a record pattern");
    }
    if let Some(modifiers) = modifiers_of(node) {
        for token in modifiers.children(&mut modifiers.walk()) {
            match token.kind() {
                "marker_annotation" | "annotation" => {
                    let segments = token
                        .child_by_field_name("name")
                        .map(|name| leaf_identifier_texts(name, source))
                        .unwrap_or_default();
                    facts.annotations.push(if segments.is_empty() {
                        vec!["<unreadable>".to_string()]
                    } else {
                        segments
                    });
                }
                "public" => facts.has_public = true,
                "private" => facts.has_private = true,
                "static" => facts.has_static = true,
                "final" => facts.has_final = true,
                _ => {}
            }
        }
    }
    // Structured Java supertype extraction: superclass, interfaces, and
    // interface extends lists, with type arguments and annotations
    // excluded by the extractor itself.
    facts.supertypes = extract_raw_supertypes(node, source)
        .into_iter()
        .map(|text| {
            text.split('.')
                .filter(|segment| !segment.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|segments| !segments.is_empty())
        .collect();
    if node.kind() == "field_declaration" {
        facts.field_type = node
            .child_by_field_name("type")
            .map(|node| node_text(node, source).to_string());
    }
    facts.param_types_ast =
        formal_parameter_types(node, source, "formal_parameters", "formal_parameter");
    facts
}

fn extract_kotlin_facts(node: tree_sitter::Node<'_>, source: &str) -> DeclFacts {
    let mut facts = DeclFacts {
        is_object: matches!(node.kind(), "object_declaration" | "companion_object"),
        ..DeclFacts::default()
    };
    if node.kind() == "function_declaration" && kotlin_has_modifier(node, "operator") {
        facts.convention_reason = Some("Kotlin operator function may be called by convention");
    }
    facts.kotlin_member = node.kind() == "function_declaration"
        && node
            .parent()
            .is_some_and(|parent| matches!(parent.kind(), "class_body" | "enum_class_body"));
    facts.kotlin_override_member = facts.kotlin_member && kotlin_has_modifier(node, "override");
    if let Some(modifiers) = modifiers_of(node) {
        for child in named_children(modifiers) {
            match child.kind() {
                "annotation" | "multi_annotation" => {
                    for annotation in kotlin_annotation_nodes(child) {
                        let mut segments = Vec::new();
                        for user_type in kotlin_annotation_user_types(annotation) {
                            segments.extend(kotlin_user_type_segments(user_type, source));
                        }
                        facts.annotations.push(if segments.is_empty() {
                            vec!["<unreadable>".to_string()]
                        } else {
                            segments
                        });
                    }
                }
                "visibility_modifier" => match node_text(child, source) {
                    "public" => facts.has_public = true,
                    "private" => facts.has_private = true,
                    "internal" => facts.has_internal = true,
                    _ => {}
                },
                _ => {}
            }
        }
    }
    let mut accessors: Vec<_> = named_children(node)
        .into_iter()
        .filter(|child| matches!(child.kind(), "getter" | "setter"))
        .collect();
    if node.kind() == "property_declaration" {
        let mut sibling = node.next_named_sibling();
        while let Some(next) = sibling {
            if matches!(next.kind(), "getter" | "setter") {
                accessors.push(next);
            } else if !next.is_extra() {
                break;
            }
            sibling = next.next_named_sibling();
        }
    }
    for accessor in accessors {
        if let Some(modifiers) = modifiers_of(accessor) {
            for child in named_children(modifiers) {
                if child.kind() == "visibility_modifier" && node_text(child, source) == "internal" {
                    facts.has_internal = true;
                }
                if matches!(child.kind(), "annotation" | "multi_annotation") {
                    for annotation in kotlin_annotation_nodes(child) {
                        let segments: Vec<_> = kotlin_annotation_user_types(annotation)
                            .into_iter()
                            .flat_map(|user_type| kotlin_user_type_segments(user_type, source))
                            .collect();
                        facts.accessor_annotations.push(if segments.is_empty() {
                            vec!["<unreadable>".to_owned()]
                        } else {
                            segments
                        });
                    }
                }
            }
        }
    }
    if modifiers_of(node)
        .is_some_and(|modifiers| subtree_has_leaf_text(modifiers, source, "override"))
    {
        facts.has_override_keyword = true;
    }
    facts.supertypes = extract_kotlin_supertype_segments(node, source);
    if node.kind() == "property_declaration" {
        facts.field_type = kotlin_parameter_type(node, source);
    }
    facts.param_types_ast = kotlin_parameter_types(node, source);
    facts
}

fn kotlin_jvm_name_unknown(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    facts: &DeclFacts,
) -> bool {
    if facts.unreadable || facts.has_internal {
        return true;
    }
    if facts.annotations.is_empty() && facts.accessor_annotations.is_empty() {
        return false;
    }
    let annotations = facts.annotations.iter().chain(&facts.accessor_annotations);
    let imports = cache.imports(analyzer, Language::Kotlin, candidate.source());
    annotations.into_iter().any(|written| {
        written.last().is_some_and(|name| name == "JvmName")
            || resolve_annotation_identity(
                analyzer,
                Language::Kotlin,
                candidate.source(),
                candidate.package_name(),
                &imports,
                written,
            )
            .is_none_or(|fqn| fqn == "kotlin.jvm.JvmName")
    })
}

/// Annotation nodes one modifiers child spells: itself, or every entry of
/// a multi-annotation (`@[A B]`).
fn kotlin_annotation_nodes(node: tree_sitter::Node<'_>) -> Vec<tree_sitter::Node<'_>> {
    if node.kind() == "annotation" {
        return vec![node];
    }
    named_children(node)
        .into_iter()
        .filter(|child| child.kind() == "annotation")
        .collect()
}

/// The `user_type` nodes one Kotlin annotation spells, directly or inside
/// its constructor invocation.
fn kotlin_annotation_user_types(annotation: tree_sitter::Node<'_>) -> Vec<tree_sitter::Node<'_>> {
    named_children(annotation)
        .into_iter()
        .flat_map(|child| match child.kind() {
            "user_type" => vec![child],
            "constructor_invocation" => named_children(child)
                .into_iter()
                .filter(|inner| inner.kind() == "user_type")
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

fn kotlin_parameter_types(node: tree_sitter::Node<'_>, source: &str) -> Option<Vec<String>> {
    let parameters = named_children(node)
        .into_iter()
        .find(|child| child.kind() == "function_value_parameters")?;
    let mut types = Vec::new();
    for parameter in named_children(parameters)
        .into_iter()
        .filter(|child| child.kind() == "parameter")
    {
        types.push(kotlin_parameter_type(parameter, source)?);
    }
    Some(types)
}

fn kotlin_parameter_type(parameter: tree_sitter::Node<'_>, source: &str) -> Option<String> {
    let mut after_colon = false;
    for child in parameter.children(&mut parameter.walk()) {
        if !child.is_named() && child.kind() == ":" {
            after_colon = true;
            continue;
        }
        if after_colon && child.is_named() {
            return Some(node_text(child, source).to_string());
        }
    }
    None
}

fn extract_scala_facts(node: tree_sitter::Node<'_>, source: &str) -> DeclFacts {
    let mut facts = DeclFacts {
        is_object: node.kind() == "object_definition",
        scala_var: matches!(node.kind(), "var_definition" | "var_declaration"),
        ..DeclFacts::default()
    };
    facts.scala_symbolic = node
        .child_by_field_name("name")
        .is_some_and(|name| name.kind() == "operator_identifier");
    if matches!(
        scala_declaration_ambient_use(node),
        Some(
            brokk_bifrost_core::analyzer::model::AmbientUseRole::Implicit
                | brokk_bifrost_core::analyzer::model::AmbientUseRole::Given
        )
    ) {
        facts.convention_reason =
            Some("Scala implicit/given declaration may be selected by implicit search");
    }
    let mut annotation_nodes: Vec<_> = named_children(node)
        .into_iter()
        .filter(|child| child.kind() == "annotation")
        .collect();
    if let Some(modifiers) = modifiers_of(node) {
        for child in modifiers.children(&mut modifiers.walk()) {
            if child.kind() == "annotation" {
                annotation_nodes.push(child);
            } else if child.kind() == "access_modifier" {
                let is_private = child
                    .children(&mut child.walk())
                    .any(|token| token.kind() == "private");
                let qualifier = named_children(child)
                    .into_iter()
                    .find(|node| node.kind() == "access_qualifier");
                facts.has_private = is_private
                    && qualifier.is_none_or(|node| {
                        node.named_child(0).is_some_and(|name| {
                            name.kind() == "identifier" && node_text(name, source) == "this"
                        })
                    });
            }
        }
    }
    if matches!(node.kind(), "val_definition" | "var_definition") {
        facts.field_type = node
            .child_by_field_name("type")
            .map(|node| node_text(node, source).to_string());
    }
    if modifiers_of(node)
        .is_some_and(|modifiers| subtree_has_leaf_text(modifiers, source, "override"))
    {
        facts.has_override_keyword = true;
    }
    for annotation in annotation_nodes {
        let segments = annotation
            .child_by_field_name("name")
            .map(|name| scala_type_lookup_segments(name, source))
            .unwrap_or_default();
        facts.annotations.push(if segments.is_empty() {
            vec!["<unreadable>".to_string()]
        } else {
            segments
        });
    }
    for (_, lookup) in scala_supertype_lookup_nodes(node) {
        let segments = scala_type_lookup_segments(lookup, source);
        if !segments.is_empty() {
            facts.supertypes.push(segments);
        }
    }
    facts.param_types_ast = scala_parameter_types(node, source);
    facts
}

fn scala_jvm_name_unknown(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    facts: &DeclFacts,
) -> bool {
    if facts.unreadable {
        return true;
    }
    if facts.annotations.is_empty() {
        return false;
    }
    let imports = cache.imports(analyzer, Language::Scala, candidate.source());
    facts.annotations.iter().any(|written| {
        written.last().is_some_and(|name| {
            matches!(
                name.as_str(),
                "targetName" | "BeanProperty" | "BooleanBeanProperty"
            )
        }) || resolve_annotation_identity(
            analyzer,
            Language::Scala,
            candidate.source(),
            candidate.package_name(),
            &imports,
            written,
        )
        .is_none_or(|name| {
            matches!(
                name.as_str(),
                "scala.annotation.targetName"
                    | "scala.beans.BeanProperty"
                    | "scala.beans.BooleanBeanProperty"
            )
        })
    })
}

fn scala_parameter_types(node: tree_sitter::Node<'_>, source: &str) -> Option<Vec<String>> {
    let parameters = named_children(node)
        .into_iter()
        .find(|child| child.kind() == "parameters")?;
    let mut types = Vec::new();
    for parameter in named_children(parameters)
        .into_iter()
        .filter(|child| child.kind() == "parameter")
    {
        let mut after_colon = false;
        let mut found = None;
        for child in parameter.children(&mut parameter.walk()) {
            if !child.is_named() && child.kind() == ":" {
                after_colon = true;
                continue;
            }
            if after_colon && child.is_named() {
                found = Some(node_text(child, source).to_string());
                break;
            }
        }
        types.push(found?);
    }
    Some(types)
}

/// Java formal parameter type spellings from a `formal_parameters` node.
fn formal_parameter_types(
    node: tree_sitter::Node<'_>,
    source: &str,
    parameters_kind: &str,
    parameter_kind: &str,
) -> Option<Vec<String>> {
    let parameters = named_children(node)
        .into_iter()
        .find(|child| child.kind() == parameters_kind)?;
    let mut types = Vec::new();
    for parameter in named_children(parameters)
        .into_iter()
        .filter(|child| child.kind() == parameter_kind)
    {
        let type_node = parameter.child_by_field_name("type")?;
        types.push(node_text(type_node, source).to_string());
    }
    Some(types)
}

/// Whether any leaf token under `node` spells `text` exactly. Used for
/// keyword modifiers, which grammars nest under modifier groupings and
/// expose as anonymous tokens rather than named children.
fn subtree_has_leaf_text(node: tree_sitter::Node<'_>, source: &str, text: &str) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.child_count() == 0 {
            if node_text(current, source) == text {
                return true;
            }
            continue;
        }
        let mut cursor = current.walk();
        stack.extend(current.children(&mut cursor));
    }
    false
}

/// Convert one structured import fact from a language's own import
/// reader into a binder: target dotted path plus the local name it
/// binds (alias when renamed, last segment otherwise; none for
/// wildcard imports).
fn import_from_info(info: &ImportInfo) -> Option<Import> {
    let path = info.path.as_ref()?;
    if path.segments.is_empty() {
        return None;
    }
    let bound = match info.is_wildcard {
        true => None,
        false => Some(info.local_name()?.to_string()),
    };
    Some(Import {
        target: path.segments.clone(),
        bound,
        wildcard: info.is_wildcard,
    })
}

/// Top-level import binders of one file, read through each language's
/// structured import reader (target path, bound name, aliases,
/// wildcards) rather than hand-parsed node shapes.
fn extract_imports(language: Language, root: tree_sitter::Node<'_>, source: &str) -> Vec<Import> {
    let mut imports = Vec::new();
    for child in named_children(root) {
        match language {
            Language::Java if child.kind() == "import_declaration" => {
                let raw = source
                    .get(child.byte_range())
                    .unwrap_or_default()
                    .to_string();
                let info = parse_import_info(child, source, raw);
                if non_static_import_path(&info).is_some()
                    && let Some(import) = import_from_info(&info)
                {
                    imports.push(import);
                }
            }
            Language::Kotlin if child.kind() == "import_list" => {
                for header in named_children(child)
                    .into_iter()
                    .filter(|node| node.kind() == "import_header")
                {
                    if let Some(info) = kotlin_import_info_from_node(header, source)
                        && let Some(import) = import_from_info(&info)
                    {
                        imports.push(import);
                    }
                }
            }
            Language::Scala if child.kind() == "import_declaration" => {
                for info in scala_import_infos_from_node(child, source)
                    .into_iter()
                    .filter_map(|info| import_from_info(&info))
                {
                    imports.push(info);
                }
            }
            _ => {}
        }
    }
    imports
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::CancellationToken;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, AnalyzerQueryScope};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#23463: unrelated Java field and local declarations exhausted name reach")]
    fn declaration_noise_does_not_spend_the_file_cap() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "api/Api.java",
                "package api; public class Api { public int count; }",
            )
            .file("a/A.java", "package a; class A { int count; }")
            .file(
                "b/B.java",
                "package b; class B { void f() { int count = 0; } }",
            )
            .file("c/C.java", "package c; class C { int count, other; }")
            .file(
                "d/D.java",
                "package d; class D { int count = new api.Api().count; }",
            )
            .file(
                "e/E.java",
                "package e; public class E { public int count() { return 1; } }",
            )
            .file("f/F.java", "package f; record F(int count) {}")
            .file(
                "g/G.java",
                "package g; class G extends e.E { @Override public int count() { return 2; } }",
            )
            .file(
                "h/H.java",
                "package h; class H extends e.E { void f() { count(); } }",
            )
            .file(
                "i/I.java",
                "package i; @Ann(count = 1) class I {} @interface Ann { int count(); }",
            )
            .file("j/J.java", "package j; class J { J(int count) {} }")
            // Even an invalid self-reference has a value token distinct from the binding.
            .file("k/K.java", "package k; class K { int count = count; }")
            .file(
                "l/L.java",
                "package l; class L extends api.Api { int other = count; }",
            )
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let api = [candidate(
            base.analyzer(),
            &project.file("api/Api.java"),
            "count",
        )];
        let id = api[0].declaration_id();
        let expected = [
            "d/D.java", "e/E.java", "f/F.java", "g/G.java", "h/H.java", "i/I.java", "j/J.java",
            "k/K.java", "l/L.java",
        ]
        .map(|path| project.file(path));
        let full = scan(base.analyzer(), &api, expected.len());
        assert_eq!(*full.name_reach[&id], expected.into_iter().collect());
        let capped = scan(base.analyzer(), &api, 2);
        assert_eq!(capped.name_reach[&id].len(), 3);
        assert_eq!(PARSES.get(), 0);
    }

    fn candidate(analyzer: &dyn IAnalyzer, file: &ProjectFile, name: &str) -> CodeUnit {
        analyzer
            .declarations(file)
            .into_iter()
            .find(|unit| unit.terminal_name() == name)
            .unwrap_or_else(|| panic!("missing {name} in {file:?}"))
    }

    fn scan(analyzer: &dyn IAnalyzer, candidates: &[CodeUnit], cap: usize) -> DeadCodeCoverage {
        let _scope = AnalyzerQueryScope::with_new_outer_request_and_cancellation(
            analyzer,
            &CancellationToken::new(),
        );
        PARSES.set(0);
        PEER_SCANS.set(0);
        coverage(analyzer, candidates, cap).unwrap()
    }

    fn same(left: &DeadCodeCoverage, right: &DeadCodeCoverage) {
        assert_eq!(left.note, right.note);
        assert_eq!(left.vetoes, right.vetoes);
        assert_eq!(left.name_reach, right.name_reach);
    }

    #[test]
    #[hardwon("#21198: repeated selection parses and unused own-language peer walks")]
    fn single_language_warm_scan_survives_new_requests_and_pinning() {
        for (language, path, source) in [
            (
                Language::Java,
                "Api.java",
                "class Api { public void first() {} }",
            ),
            (
                Language::Scala,
                "Api.scala",
                "class Api { def first = 1; def second = 2 }",
            ),
        ] {
            let project = InlineTestProject::with_language(language)
                .file(path, source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let analyzer = workspace.analyzer();
            let first = [candidate(analyzer, &project.file(path), "first")];
            let cold = scan(analyzer, &first, 1);
            assert_eq!((PARSES.get(), PEER_SCANS.get()), (1, 0));
            same(&cold, &scan(analyzer, &first, 1));
            assert_eq!((PARSES.get(), PEER_SCANS.get()), (0, 0));
            let pinned = workspace
                .pin_current_view(&CancellationToken::new())
                .unwrap();
            let view = pinned.analyzer().analyzer();
            same(&cold, &scan(view, &first, 1));
            assert_eq!((PARSES.get(), PEER_SCANS.get()), (0, 0));
            if language == Language::Scala {
                let second = [candidate(view, &project.file(path), "second")];
                let changed = scan(view, &second, 1);
                assert_eq!(changed.note, cold.note);
                assert_eq!((PARSES.get(), PEER_SCANS.get()), (0, 0));
            }
        }
    }

    #[test]
    #[hardwon("#21198: local first mentions must survive an earlier peer's removal")]
    fn warm_peer_witness_moves_after_deletion_and_edit() {
        let project = InlineTestProject::new()
            .file("Api.java", "class Api { public static void target() {} }")
            .file("A.kt", "fun a() { Api.target() }")
            .file("B.kt", "fun b() {\n Api.target()\n}")
            .file("S.scala", "object S { def f = Api.target() }")
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let api = [candidate(
            base.analyzer(),
            &project.file("Api.java"),
            "target",
        )];
        let id = api[0].declaration_id();
        let cold = scan(base.analyzer(), &api, 1);
        assert_eq!((PARSES.get(), PEER_SCANS.get()), (4, 3));
        assert!(
            cold.vetoes[&id].contains("Kotlin A.kt:1"),
            "{:?}",
            cold.vetoes
        );
        same(&cold, &scan(base.analyzer(), &api, 1));
        assert_eq!((PARSES.get(), PEER_SCANS.get()), (0, 0));

        let a = project.file("A.kt");
        std::fs::remove_file(a.abs_path()).unwrap();
        let deleted = base.update(&[a].into());
        let next = scan(deleted.analyzer(), &api, 1);
        assert_eq!((PARSES.get(), PEER_SCANS.get()), (0, 0));
        assert!(
            next.vetoes[&id].contains("Kotlin B.kt:2"),
            "{:?}",
            next.vetoes
        );
        let b = project.file("B.kt");
        b.write("fun b() {}").unwrap();
        let edited = deleted.update(&[b].into());
        let last = scan(edited.analyzer(), &api, 1);
        assert_eq!((PARSES.get(), PEER_SCANS.get()), (1, 1));
        assert!(
            last.vetoes[&id].contains("Scala S.scala:1"),
            "{:?}",
            last.vetoes
        );
        let scratch = project.workspace_analyzer(AnalyzerConfig::default());
        same(&last, &scan(scratch.analyzer(), &api, 1));
    }

    #[test]
    #[hardwon("#21198: identical bytes at different paths must fold independently of the cap")]
    fn identical_java_sites_and_implicit_annotation_reach() {
        let body = "@Ann(1) class Use { void f() { Api.class.getDeclaredMethod(\"target\"); } }";
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "Api.java",
                "class Api { public void target() {} public int value; }",
            )
            .file("a/A.java", body)
            .file("b/B.java", body)
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let api =
            ["target", "value"].map(|n| candidate(base.analyzer(), &project.file("Api.java"), n));
        let target = api[0].declaration_id();
        let value = api[1].declaration_id();
        for cap in [0, 1, 2, 0] {
            let result = scan(base.analyzer(), &api, cap);
            // Only the two annotation uses count, even when the cap admits both.
            assert_eq!(result.name_reach[&value].len(), (cap + 1).min(2));
            assert!(result.vetoes[&target].contains("a/A.java:1"));
            if cap == 2 {
                assert!(result.name_reach[&value].contains(&project.file("b/B.java")));
            }
        }
        assert_eq!(PARSES.get(), 0);
        let a = project.file("a/A.java");
        std::fs::remove_file(a.abs_path()).unwrap();
        let deleted = base.update(&[a].into());
        let result = scan(deleted.analyzer(), &api, 2);
        assert_eq!(PARSES.get(), 0);
        assert!(result.vetoes[&target].contains("b/B.java:1"));
    }

    #[test]
    #[hardwon("#21198: a warm Java witness must not bypass selected-byte admission")]
    fn unreadable_and_changed_java_sources_refuse_warm_hits() {
        let source = "class Api { public void first() {} }";
        let project = InlineTestProject::with_language(Language::Java)
            .file("Api.java", source)
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("Api.java");
        let api = [candidate(base.analyzer(), &file, "first")];
        let cold = scan(base.analyzer(), &api, 1);
        assert_eq!(cold.name_reach.len(), 1);
        file.write("class Api {}").unwrap();
        let changed = scan(base.analyzer(), &api, 1);
        assert!(
            changed
                .note
                .as_deref()
                .unwrap()
                .contains("Api.java is unreadable")
        );
        assert!(changed.name_reach.is_empty());
        std::fs::remove_file(file.abs_path()).unwrap();
        let refused = scan(base.analyzer(), &api, 1);
        assert_eq!(refused.vetoes.len(), 1);
        assert!(refused.name_reach.is_empty());
        file.write(source).unwrap();
        same(&cold, &scan(base.analyzer(), &api, 1));
        assert_eq!(PARSES.get(), 0);
    }

    #[test]
    #[hardwon("#21198: incomplete parses and cancelled scans must not seed warm entries")]
    fn broken_tree_and_cancelled_fill_are_retried() {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Api.java", "class Api { public void first() {} }")
            .file("Z.java", "class Z { void broken( }")
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = base.analyzer();
        let api = [candidate(analyzer, &project.file("Api.java"), "first")];
        let token = CancellationToken::new();
        {
            let _scope =
                AnalyzerQueryScope::with_new_outer_request_and_cancellation(analyzer, &token);
            CANCEL_ON_PARSE.set(true);
            let cancelled = coverage(analyzer, &api, 1).unwrap();
            assert!(cancelled.note.unwrap().contains("cancelled"));
        }
        let broken = scan(analyzer, &api, 1);
        assert_eq!(PARSES.get(), 2);
        assert!(
            broken
                .note
                .as_deref()
                .unwrap()
                .contains("Z.java is unreadable")
        );
        same(&broken, &scan(analyzer, &api, 1));
        assert_eq!(PARSES.get(), 1);
    }

    #[test]
    #[hardwon("#21198: charging veto evidence before its region cap evicted unrelated entries")]
    fn veto_probe_respects_its_region_cap_before_owner_pressure() {
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let other = budget.region::<u8, String>("other", None);
        let veto: VetoRegion<u8, String> = budget.region_with_byte_cap("veto", 14 * 1024);
        let fill = |key, len| {
            let mut probe = Probe::new(Some(&veto), key);
            assert!(probe.missing());
            probe.fresh = Some("x".repeat(len));
            probe.finish()
        };

        // Keep the unrelated entry oldest and large enough to fund either new payload.
        drop(other.insert(0, "y".repeat(24 * 1024)));
        drop(fill(1, 8 * 1024));
        let _pressure = budget
            .shared_backing(budget.capacity_bytes() - budget.accounted_bytes() - 1024)
            .unwrap();
        assert!(other.get(&0).is_some());
        assert!(veto.get(&1).is_some());
        let before = budget.accounted_bytes();

        let oversized = fill(2, 16 * 1024);
        assert!(!oversized.charge.is_charged());
        assert_eq!(budget.accounted_bytes(), before);
        assert!(veto.get(&2).is_none());
        assert!(other.get(&0).is_some());
        assert!(veto.get(&1).is_some());

        // Two fitting payloads cannot coexist in this region. Reclaim its first one.
        let replacement = fill(3, 8 * 1024);
        assert!(replacement.charge.is_charged());
        assert!(veto.get(&1).is_none());
        assert!(veto.get(&3).is_some());
        assert!(other.get(&0).is_some());
    }

    #[test]
    #[hardwon("#21198: budget eviction must only cost recomputation")]
    fn budget_eviction_keeps_the_same_answer() {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Api.java", "class Api { public void first() {} }")
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(1024 * 1024),
            ..Default::default()
        });
        let analyzer = base.analyzer();
        let api = [candidate(analyzer, &project.file("Api.java"), "first")];
        let cold = scan(analyzer, &api, 1);
        same(&cold, &scan(analyzer, &api, 1));
        assert_eq!(PARSES.get(), 0);
        let budget = workspace_budget(analyzer).unwrap();
        let before = budget.eviction_count();
        drop(
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                budget,
                budget.capacity_bytes() as usize,
            ),
        );
        assert!(budget.eviction_count() > before);
        same(&cold, &scan(analyzer, &api, 1));
        assert_eq!(PARSES.get(), 1);
    }

    #[test]
    fn main_param_count_ok_is_count_only() {
        let info = |types: Option<Vec<String>>, arity: Option<usize>| ParamInfo { types, arity };
        assert!(main_param_count_ok(&info(Some(vec![]), Some(0))));
        assert!(main_param_count_ok(&info(
            Some(vec!["IntArray".to_string()]),
            Some(1)
        )));
        assert!(main_param_count_ok(&info(
            Some(vec!["int".to_string()]),
            Some(1)
        )));
        assert!(!main_param_count_ok(&info(
            Some(vec!["String[]".to_string(), "int".to_string()]),
            Some(2)
        )));
        // Unreadable count fails closed (veto-eligible).
        assert!(main_param_count_ok(&info(None, None)));
        assert!(main_param_count_ok(&info(None, Some(1))));
        assert!(!main_param_count_ok(&info(None, Some(2))));
    }
}
