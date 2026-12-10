//! The JS/TS usage graph's language knowledge.
//!
//! The forward scan ([`extractor`] plus [`hits`]), the cacheable resolution
//! index ([`resolver`]), the whole-workspace inverted per-file walk
//! ([`inverted`]) and the receiver-facts index ([`receiver_analysis`]) are one
//! body of code and crossed together: they import each other's items freely.
//!
//! No analyzer handle appears here. `brokk-bifrost-analysis` downcasts once per
//! language and hands over a [`JsTsSource`](crate::providers::JsTsSource);
//! where a scan spans both dialects at once it is handed a [`JsTsHosts`] view,
//! the `JvmSourceRealm` shape.

pub mod common;
pub mod extractor;
mod function_exits;
pub mod hits;
pub mod inverted;
pub mod receiver_analysis;
pub mod resolver;
pub mod source;

fn is_name_shadowed_in_scopes(scopes: &[HashSet<String>], name: &str) -> bool {
    scopes.iter().rev().any(|scope| scope.contains(name))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QualifiedTypePart {
    Owner,
    Member,
}

fn qualified_type_part(node: tree_sitter::Node<'_>) -> Option<QualifiedTypePart> {
    let (owner, member) = crate::syntax::nested_type_identifier_parts(node.parent()?)?;
    if node.id() == owner.id() {
        Some(QualifiedTypePart::Owner)
    } else if node.id() == member.id() {
        Some(QualifiedTypePart::Member)
    } else {
        None
    }
}

fn for_each_type_parameter_name(
    owner: tree_sitter::Node<'_>,
    source: &str,
    mut visit: impl FnMut(&str),
) {
    let Some(parameters) = owner.child_by_field_name("type_parameters") else {
        return;
    };
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        if let Some(name) = parameter.child_by_field_name("name") {
            let name = crate::syntax::slice(name, source);
            if !name.is_empty() {
                visit(name);
            }
        }
    }
}

use crate::graph::extractor::scan_files_for_seeds;
use crate::graph::resolver::{JsTsUsageIndex, is_static_member, member_name};
use crate::graph::source::declaration_ids_for_unit;
use crate::providers::JsTsSource;
use crate::tsconfig::AliasResolver;
use brokk_bifrost_core::analyzer::js_ts_facts::JsTsReceiverBinding;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::usages::model::{ExportEntry, UsageHit, UsageProof};
use brokk_bifrost_core::analyzer::usages::outcome::CandidateUsageHits;
use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use std::collections::BTreeSet;

/// The JS/TS analyzers a workspace has, viewed as one scan surface.
///
/// A single query resolves against one dialect and needs only that dialect's
/// host, but the whole-workspace edge builders walk TypeScript and JavaScript in
/// one pass and need both. Finding the members means downcasting an
/// `&dyn IAnalyzer` to `JavascriptAnalyzer` and `TypescriptAnalyzer` -- two
/// analysis-side types this crate must not name -- so
/// `brokk-bifrost-analysis` does the downcast and hands the list here, exactly
/// as it does for [`JvmSourceRealm`](https://docs.rs/brokk-bifrost-jvm).
pub struct JsTsHosts<'a> {
    hosts: Vec<(Language, &'a dyn JsTsSource)>,
}

impl<'a> JsTsHosts<'a> {
    /// A view over `hosts`, in the order the builder found them.
    pub fn new(hosts: Vec<(Language, &'a dyn JsTsSource)>) -> Self {
        Self { hosts }
    }

    /// Any member's shared alias resolver, or `None` when the workspace
    /// analyzes neither dialect. Every member is built over the same project
    /// root, so a scan that spans both dialects resolves specifiers through one
    /// warm config memo instead of building its own cold one.
    pub fn alias_resolver(&self) -> Option<&'a AliasResolver> {
        self.hosts
            .first()
            .map(|(_, host)| host.alias_resolver().as_ref())
    }

    /// The host for `language`, when the workspace analyzes it.
    pub fn get(&self, language: Language) -> Option<&'a dyn JsTsSource> {
        self.hosts
            .iter()
            .find(|(member, _)| *member == language)
            .map(|(_, host)| *host)
    }
}

/// Resolve every usage of one candidate declaration through the export/import
/// graph.
///
/// The body of the `UsageQueryResolver` impl in `brokk-bifrost-analysis`, which
/// keeps the SPI block, the downcast that produces `host`, the missing-analyzer
/// and cancellation outcomes, and the union over the query's whole candidate
/// group (#1779). `analyzer` is the dispatching analyzer -- in a mixed
/// workspace a `MultiAnalyzer` -- and `host` is the JS/TS analyzer for
/// `language`.
pub fn scan_js_ts_target_usages(
    host: &dyn JsTsSource,
    token: QueryToken<'_>,
    analyzer: &dyn CodeUnitIndex,
    index: &JsTsUsageIndex,
    target: &CodeUnit,
    scan_scope: &UsageScanScope<'_>,
    language: Language,
) -> (CandidateUsageHits, bool) {
    let mut global_coverage_gap = false;
    let mut current = Some(target.clone());
    let mut visited = HashSet::default();
    while let Some(unit) = current {
        assert!(
            visited.insert(unit.clone()),
            "JS/TS declaration parent cycle: {unit:?}"
        );
        if source::global_usage_may_be_missing(host, &unit) {
            global_coverage_gap = true;
            host.record_read_gap(
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "JS/TS global declaration usages may be missing".into(),
                ),
            );
            break;
        }
        current = analyzer.parent_of(&unit);
    }
    let (seeds, exported_local_property) = target_seeds(host, analyzer, index, target, language);
    let scan = if seeds.is_empty() {
        let mut scan_files: HashSet<ProjectFile> =
            scan_scope.candidate_files().iter().cloned().collect();
        if scan_scope.allows(target.source()) {
            scan_files.insert(target.source().clone());
        }

        scan_files_for_seeds(
            host,
            token,
            analyzer,
            index,
            &scan_files,
            target,
            &BTreeSet::new(),
            language,
            exported_local_property
                .as_ref()
                .map(|binding| (binding.receiver_root.as_str(), &binding.exported_names)),
            scan_scope.cancellation(),
        )
    } else {
        let candidate_files = scan_scope.candidate_files();
        let importers = index.importers_of_seeds(&seeds);
        let mut scan_files: HashSet<ProjectFile> = candidate_files.iter().cloned().collect();
        scan_files.extend(importers.into_iter().filter(|file| scan_scope.allows(file)));
        if scan_scope.allows(target.source()) {
            scan_files.insert(target.source().clone());
        }

        scan_files_for_seeds(
            host,
            token,
            analyzer,
            index,
            &scan_files,
            target,
            &seeds,
            language,
            exported_local_property
                .as_ref()
                .map(|binding| (binding.receiver_root.as_str(), &binding.exported_names)),
            scan_scope.cancellation(),
        )
    };
    // Proven hits were classified after recording while syntax was available.
    // An unproven self site is still excluded: it proves neither recursion
    // nor a field-initializer read.
    let (hits, unproven_hits): (BTreeSet<UsageHit>, BTreeSet<UsageHit>) = scan
        .hits
        .into_iter()
        .filter(|hit| hit.proof == UsageProof::Proven || &hit.enclosing != target)
        .partition(|hit| hit.proof == UsageProof::Proven);

    // A scan file whose selected source could not be acquired is a coverage
    // contribution of this candidate even when no hit survives: the caller
    // unions it into an incomplete result instead of reading "no usage".
    (
        CandidateUsageHits {
            hits,
            unproven_hits,
            source_failures: scan.source_failures,
        },
        global_coverage_gap,
    )
}

pub fn js_ts_target_candidate_files(
    host: &dyn JsTsSource,
    analyzer: &dyn CodeUnitIndex,
    index: &JsTsUsageIndex,
    target: &CodeUnit,
    language: Language,
) -> HashSet<ProjectFile> {
    let (seeds, _) = target_seeds(host, analyzer, index, target, language);
    let mut files = index.importers_of_seeds(&seeds);
    files.insert(target.source().clone());
    files
}

fn target_seeds(
    host: &dyn JsTsSource,
    analyzer: &dyn CodeUnitIndex,
    index: &JsTsUsageIndex,
    target: &CodeUnit,
    language: Language,
) -> (
    BTreeSet<(ProjectFile, String)>,
    Option<ExportedLocalPropertyBinding>,
) {
    let target_seed = target_seed_identifier(analyzer, target);
    let owner_seed_allowed = is_static_member(target)
        || !target.short_name().contains('.')
        || analyzer.parent_of(target).is_some();
    let exported_local_property = exported_local_property_binding(host, index, target, language);
    let mut seeds = index.seeds_for_target(
        target.source(),
        &target_seed,
        target.short_name(),
        owner_seed_allowed,
    );
    if target.is_file_scope() {
        // A namespace import binds the imported module object, not one named
        // export. Give that object query a file-identity seed: namespace-edge
        // matching uses the file and deliberately ignores the empty name,
        // while named/default edges cannot match it. This also narrows the scan
        // to actual importers instead of walking every candidate file (#2305).
        seeds.insert((target.source().clone(), String::new()));
    }
    if let Some(binding) = &exported_local_property {
        seeds.extend(
            binding
                .exported_names
                .iter()
                .cloned()
                .map(|name| (target.source().clone(), name)),
        );
    }
    (seeds, exported_local_property)
}

fn target_seed_identifier(analyzer: &dyn CodeUnitIndex, target: &CodeUnit) -> String {
    let parent = analyzer.parent_of(target);
    target_seed_identifier_from_owner(target, parent.as_ref())
}

pub(super) fn target_seed_identifier_from_owner(
    target: &CodeUnit,
    owner: Option<&CodeUnit>,
) -> String {
    if let Some(parent) = owner
        && !parent.is_module()
        && !parent.is_file_scope()
    {
        return parent.identifier().trim_end_matches("$static").to_string();
    }
    if is_static_member(target)
        && let Some((owner, _)) = target.short_name().rsplit_once('.') // fqname-M4: package-less short_name owner; fq.parent() would render the package-qualified owner, changing this string comparison
        && let Some(owner_name) = owner.rsplit('.').next()
    {
        return owner_name.to_string();
    }
    target.identifier().trim_end_matches("$static").to_string()
}

struct ExportedLocalPropertyBinding {
    receiver_root: String,
    exported_names: BTreeSet<String>,
}

fn exported_local_property_binding(
    host: &dyn JsTsSource,
    index: &JsTsUsageIndex,
    target: &CodeUnit,
    language: Language,
) -> Option<ExportedLocalPropertyBinding> {
    if language != Language::JavaScript || (!target.is_field() && !target.is_function()) {
        return None;
    }
    member_name(target)?;
    let facts = host.source_facts(target.source())?;
    let declarations = declaration_ids_for_unit(&facts, target);
    let receiver_root = facts
        .facts
        .property_receivers
        .iter()
        .filter(|property| {
            declarations.contains(&property.declaration)
                && property.members.is_empty()
                && matches!(
                    property.binding,
                    JsTsReceiverBinding::Program | JsTsReceiverBinding::Local
                )
        })
        .map(|property| property.receiver_root.clone())
        .next()?;

    let exported_names = index
        .exports_by_file
        .get(target.source())?
        .exports_by_name
        .iter()
        .filter_map(|(exported_name, entry)| match entry {
            ExportEntry::Local { local_name } if local_name == &receiver_root => {
                Some(exported_name.clone())
            }
            ExportEntry::Default {
                local_name: Some(local_name),
            } if local_name == &receiver_root => Some(exported_name.clone()),
            ExportEntry::Local { .. }
            | ExportEntry::Default { .. }
            | ExportEntry::ReexportedNamed { .. }
            | ExportEntry::ReexportedModule { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    (!exported_names.is_empty()).then_some(ExportedLocalPropertyBinding {
        receiver_root,
        exported_names,
    })
}
