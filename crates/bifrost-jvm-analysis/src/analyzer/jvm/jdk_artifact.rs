use crate::analyzer::jvm::java_artifact::MAX_SOURCE_ENTRY_BYTES;

use crate::analyzer::jvm::java_artifact::ZipDirectoryStatus;

use crate::analyzer::jvm::java_artifact::jdk_curated_java_api_facts_with_loss_budget;

use crate::analyzer::jvm::java_artifact::select_hidden_ancestors;
use crate::analyzer::jvm::java_artifact::{
    JavaSourceTypeScope, SourceEmissionMode, SourceHierarchyInventory, SourceHierarchyType,
    SourceLossBudget, hierarchy_type_nodes, sanitize_source_hierarchy,
    selected_hidden_ancestor_indices, source_api_types_in_mode_with_budget, source_type_kind,
    source_type_parameters, source_type_parameters_complete, source_visibility,
};

use crate::analyzer::jvm::hierarchy::{
    DirectMemberType, MemberTypeCyclePolicy, MemberTypeGraph, MemberTypeWalkOpen,
    inherited_member_types,
};
use crate::analyzer::jvm::java_artifact::{
    declaration_has_recovered_syntax, source_body_recovery, source_declaration_index_from_root,
};

#[cfg(test)]
use crate::analyzer::jvm::java_artifact::zip_directory_declared_entries;
use crate::analyzer::jvm::java_artifact::{
    zip_directory_matches, zip_directory_status_with_limits,
};

use crate::analyzer::jvm::failed_with_diagnostics;

use crate::analyzer::jvm::valid_module_name;

// The verified source witness is still live here, so charge the additional
// owned copy before retaining it. Conflicting spellings invalidate the entry.
fn retain_hierarchy_omission(
    omissions: &mut HashMap<String, String>,
    budget: &mut SourceLossBudget,
    report: &mut ProductionLossReport,
    owner: &str,
    written: &str,
) {
    if let Some(existing) = omissions.get_mut(owner) {
        if existing != written {
            existing.clear();
        }
        return;
    }
    let bytes = std::mem::size_of::<(String, String)>()
        .saturating_add(owner.len())
        .saturating_add(written.len());
    if budget.reserve(report, bytes) {
        omissions.insert(owner.to_owned(), written.to_owned());
    }
}

use brokk_bifrost_core::cancellation::CancellationToken;
#[cfg(test)]
use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactPackProducer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::{
    TypeIdentity, type_declaration_id,
};

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Producer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::{
    ProducerDiagnosticSeverity, ProductionLoss, ProductionLossReport, VerifiedDeclarationLossKey,
};

use brokk_bifrost_analysis::analyzer::semantic_model::{JvmHierarchyOnly, Locator, Visibility};

use brokk_bifrost_analysis::analyzer::semantic_model::carried_source_paths;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact_while;

use brokk_bifrost_core::analyzer::tree_walk::named_children_iter;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::java::declarations::{class_like_body_children_rev, parse_tree};
use brokk_bifrost_jvm::java::graph::return_type::java_type_name_components;
use std::io::{Cursor, Read};
use std::path::{Component, Path};
use zip::ZipArchive;

const MAX_JDK_ARCHIVE_ENTRIES: usize = 100_000;
// Structural indexing is independently bounded; it must not consume the
// caller's declaration/member record budget.
const MAX_JDK_SOURCE_HEADERS: usize = 1_000_000;
const MAX_JDK_TOTAL_SOURCE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_JDK_CENTRAL_DIRECTORY_BYTES: u64 = 128 * 1024 * 1024;

/// Limits for one source hierarchy graph, independent of artifact record limits.
#[derive(Clone, Copy)]
struct SourceGraphLimits {
    bytes: usize,
    declarations: usize,
    edges: usize,
    binders: usize,
    visits_per_lookup: usize,
    depth: usize,
    visits_total: usize,
}

impl Default for SourceGraphLimits {
    fn default() -> Self {
        Self {
            bytes: 64 * 1024 * 1024,
            declarations: 200_000,
            edges: 200_000,
            binders: 700_000,
            visits_per_lookup: 4_096,
            depth: 256,
            visits_total: 5_000_000,
        }
    }
}

/// Admission is checked before retaining graph allocations. Exhaustion is
/// sticky: callers must discard the entire graph, never certify a prefix.
struct SourceGraphBudget {
    limits: SourceGraphLimits,
    cancellation: Option<CancellationToken>,
    bytes: usize,
    peak_bytes: usize,
    declarations: usize,
    edges: usize,
    binders: usize,
    visits: usize,
    construction_work: usize,
    index_lookups: usize,
    lookup_start: Option<usize>,
    lookup_limited: bool,
    lookup_scratch_extra: usize,
    exhausted: bool,
}

impl SourceGraphBudget {
    #[cfg(test)]
    fn new(limits: SourceGraphLimits) -> Self {
        Self::new_with_cancellation(limits, None)
    }

    fn new_with_cancellation(
        limits: SourceGraphLimits,
        cancellation: Option<&CancellationToken>,
    ) -> Self {
        Self {
            limits,
            cancellation: cancellation.cloned(),
            bytes: 0,
            peak_bytes: 0,
            declarations: 0,
            edges: 0,
            binders: 0,
            visits: 0,
            construction_work: 0,
            index_lookups: 0,
            lookup_start: None,
            lookup_limited: false,
            lookup_scratch_extra: 0,
            exhausted: false,
        }
    }

    fn charge(&mut self, bytes: usize, declarations: usize, edges: usize, binders: usize) -> bool {
        let next = self
            .bytes
            .checked_add(bytes)
            .zip(self.declarations.checked_add(declarations))
            .zip(self.edges.checked_add(edges))
            .zip(self.binders.checked_add(binders));
        if let Some((((bytes, declarations), edges), binders)) = next
            && !self.exhausted
            && !self
                .cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            && bytes <= self.limits.bytes
            && declarations <= self.limits.declarations
            && edges <= self.limits.edges
            && binders <= self.limits.binders
        {
            self.bytes = bytes;
            self.peak_bytes = self.peak_bytes.max(bytes);
            self.declarations = declarations;
            self.edges = edges;
            self.binders = binders;
            true
        } else {
            self.exhausted = true;
            false
        }
    }

    // Census and deterministic index construction are bounded separately;
    // the traversal budget counts only hierarchy/certification work.
    fn construction_visit(&mut self) -> bool {
        self.charge_construction_work(1)
    }

    fn charge_construction_work(&mut self, count: usize) -> bool {
        if let Some(next) = self.construction_work.checked_add(count)
            && !self.exhausted
            && !self
                .cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            && next <= self.limits.visits_total
        {
            self.construction_work = next;
            true
        } else {
            self.exhausted = true;
            false
        }
    }

    fn index_lookup(&mut self) -> bool {
        self.index_lookups = self.index_lookups.saturating_add(1);
        !self.exhausted
            && !self.lookup_limited
            && !self
                .cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    fn release_scratch(&mut self, bytes: usize) {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .expect("scratch admission was charged");
    }

    fn begin_lookup(&mut self) {
        assert!(self.lookup_start.is_none(), "source lookups do not overlap");
        assert_eq!(
            self.lookup_scratch_extra, 0,
            "prior lookup scratch was released"
        );
        self.lookup_start = Some(self.visits);
        self.lookup_limited = false;
    }

    fn end_lookup(&mut self) -> bool {
        assert!(
            self.lookup_start.take().is_some(),
            "source lookup is active"
        );
        let complete = !self.lookup_limited && !self.exhausted;
        self.lookup_limited = false;
        let extra = std::mem::take(&mut self.lookup_scratch_extra);
        self.release_scratch(extra);
        complete
    }

    fn visit(&mut self) -> bool {
        self.charge_visits(1)
    }

    fn charge_visits(&mut self, count: usize) -> bool {
        if self.lookup_start.is_some_and(|start| {
            self.visits
                .checked_add(count)
                .is_none_or(|next| next.saturating_sub(start) > self.limits.visits_per_lookup)
        }) {
            self.lookup_limited = true;
            return false;
        }
        if let Some(next) = self.visits.checked_add(count)
            && !self.exhausted
            && !self
                .cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            && next <= self.limits.visits_total
        {
            self.visits = next;
            true
        } else {
            self.exhausted = true;
            false
        }
    }
}

// Heapsort has a deterministic work bound regardless of the initial hash
// iteration order. Reserve its worst-case comparisons before sorting.
fn sort_graph_values<T>(
    values: &mut [T],
    budget: &mut SourceGraphBudget,
    cancellation: Option<&CancellationToken>,
    compare: impl Fn(&T, &T) -> std::cmp::Ordering,
) -> Option<()> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    let count = values.len();
    if count < 2 {
        return Some(());
    }
    let levels = usize::BITS as usize - count.leading_zeros() as usize + 1;
    let work = count.checked_mul(2)?.checked_mul(levels)?;
    if !budget.charge_construction_work(work) {
        return None;
    }
    fn sift<T>(
        values: &mut [T],
        mut root: usize,
        end: usize,
        cancellation: Option<&CancellationToken>,
        compare: &impl Fn(&T, &T) -> std::cmp::Ordering,
    ) -> Option<()> {
        loop {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let left = root * 2 + 1;
            if left >= end {
                return Some(());
            }
            let right = left + 1;
            let child = if right < end && compare(&values[left], &values[right]).is_lt() {
                right
            } else {
                left
            };
            if !compare(&values[root], &values[child]).is_lt() {
                return Some(());
            }
            values.swap(root, child);
            root = child;
        }
    }
    for root in (0..count / 2).rev() {
        sift(values, root, count, cancellation, &compare)?;
    }
    for end in (1..count).rev() {
        values.swap(0, end);
        sift(values, 0, end, cancellation, &compare)?;
    }
    Some(())
}

fn reserve_graph_slots<T>(
    values: &mut Vec<T>,
    bytes_per_slot: usize,
    budget: &mut SourceGraphBudget,
) -> bool {
    if values.len() < values.capacity() {
        return true;
    }
    let Some(capacity) = values.capacity().checked_mul(2).map(|value| value.max(4)) else {
        return false;
    };
    let Some(bytes) = capacity
        .checked_sub(values.capacity())
        .and_then(|growth| growth.checked_mul(bytes_per_slot))
        .and_then(|growth| growth.checked_mul(2))
    else {
        return false;
    };
    if !budget.charge(bytes, 0, 0, 0) {
        return false;
    }
    values.reserve_exact(capacity - values.len());
    true
}

fn loss_diagnostic_bytes(path: &str) -> usize {
    // Charge a conservative amount for bounded display location/message
    // storage independently of the caller's display limits.
    path.len().saturating_mul(2).saturating_add(4096)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JdkSourceArchiveLayout {
    ModulePrefixed,
    Flat,
}

#[derive(Debug, Clone, Copy)]
pub struct JdkSourceArchivePackProducer {
    layout: JdkSourceArchiveLayout,
}

impl JdkSourceArchivePackProducer {
    pub const fn new(layout: JdkSourceArchiveLayout) -> Self {
        Self { layout }
    }

    fn produce(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::JdkSourceZip {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message: "JDK producer requires a JDK source ZIP artifact".to_owned(),
                },
                limits,
            );
        }
        if request.activation.is_empty() {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "jdk.activation.missing".to_owned(),
                    location: None,
                    declaration: None,
                    message: "JDK production requires an exact toolchain activation selector"
                        .to_owned(),
                },
                limits,
            );
        }
        let artifact = match read_exact_artifact_while(&request.path, limits, || {
            cancellation.is_some_and(CancellationToken::is_cancelled)
        }) {
            Ok(artifact) => artifact,
            Err(diagnostic) => return ArtifactProduction::failed(diagnostic, limits),
        };
        self.produce_loaded_artifact(request, limits, cancellation, &artifact)
    }

    pub fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact,
    ) -> ArtifactProduction {
        self.produce_loaded_artifact_with_merge_evidence(request, limits, cancellation, artifact)
            .0
    }

    pub(super) fn produce_loaded_artifact_with_merge_evidence(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact,
    ) -> (ArtifactProduction, super::external::JvmMergeEvidence) {
        let mut evidence = super::external::JvmMergeEvidence::default();
        let production = self.produce_loaded_artifact_inner(
            request,
            limits,
            cancellation,
            artifact,
            &mut evidence,
            (limits.max_records, SourceGraphLimits::default()),
        );
        (production, evidence)
    }

    fn produce_loaded_artifact_inner(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact,
        evidence: &mut super::external::JvmMergeEvidence,
        local_limits: (usize, SourceGraphLimits),
    ) -> ArtifactProduction {
        let (loss_limit, graph_limits) = local_limits;
        let directory_status = zip_directory_status_with_limits(
            artifact.bytes(),
            MAX_JDK_ARCHIVE_ENTRIES,
            MAX_JDK_CENTRAL_DIRECTORY_BYTES,
        );
        if directory_status != ZipDirectoryStatus::Valid {
            let exceeded = directory_status == ZipDirectoryStatus::Exceeded;
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: if exceeded {
                        "limit.archive_directory"
                    } else {
                        "jdk.archive.invalid"
                    }
                    .to_owned(),
                    location: None,
                    declaration: None,
                    message: if exceeded {
                        "JDK ZIP central directory exceeds bounded entry or byte limits"
                    } else {
                        "artifact is not a readable JDK source ZIP"
                    }
                    .to_owned(),
                },
                limits,
            );
        }
        let mut archive = match ZipArchive::new(Cursor::new(artifact.bytes())) {
            Ok(archive) => archive,
            Err(_) => {
                return ArtifactProduction::failed(
                    ProducerDiagnostic {
                        severity: ProducerDiagnosticSeverity::Error,
                        source_entry: None,
                        code: "jdk.archive.invalid".to_owned(),
                        location: None,
                        declaration: None,
                        message: "artifact is not a readable JDK source ZIP".to_owned(),
                    },
                    limits,
                );
            }
        };
        // ZipArchive indexes decoded entries by name and silently collapses
        // duplicates. Verify the bounded raw central-directory span and count
        // before using any entry, including module-info.java, as provenance.
        if !zip_directory_matches(
            artifact.bytes(),
            archive.central_directory_start(),
            archive.len(),
            MAX_JDK_ARCHIVE_ENTRIES,
            MAX_JDK_CENTRAL_DIRECTORY_BYTES,
        ) {
            let mut production = ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "jdk.archive.directory_entries".to_owned(),
                    location: None,
                    declaration: None,
                    message: "JDK ZIP central-directory entry count could not be reconciled with decoded entries".to_owned(),
                },
                limits,
            );
            production.loss_report.losses.push(ProductionLoss::Unscoped);
            return production;
        }
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut loss_report = ProductionLossReport::default();
        // Discovery and returned extraction are separate bounded phases. This
        // lets visible roots survive a loss-budget stop during hidden-header
        // discovery, while the discovery overflow keeps the receipt open.
        let mut discovery_loss_budget = SourceLossBudget::new(loss_limit);
        let mut entries: Vec<JdkSourceEntry> = Vec::new();
        let mut module_markers = HashSet::default();
        let mut snippet_modules = HashSet::default();
        let mut exports_by_module = HashMap::default();
        let mut layout_error = false;
        let mut inventory_complete = true;
        let mut total_bytes = 0u64;
        let mut index_remaining = MAX_JDK_SOURCE_HEADERS;
        let mut index_limit_hit = false;
        let mut graph_budget = SourceGraphBudget::new_with_cancellation(graph_limits, cancellation);
        // The initial flat-entry slots remain allocated while entries are
        // regrouped by module, so both sets of graph-bearing slots overlap.
        let mut flat_graph_slot_bytes = 0usize;
        let mut graph_complete = true;
        let mut module_graphs = Vec::new();
        let entry_limit = archive.len().min(MAX_JDK_ARCHIVE_ENTRIES);
        if archive.len() > MAX_JDK_ARCHIVE_ENTRIES {
            inventory_complete = false;
            let _ = discovery_loss_budget.record(
                &mut loss_report,
                ProductionLoss::Unscoped,
                loss_diagnostic_bytes(""),
            );
            diagnostics.warning(
                "limit.archive_entries",
                None,
                format!("producer inspected at most {MAX_JDK_ARCHIVE_ENTRIES} archive entries"),
            );
        }
        for index in 0..entry_limit {
            if layout_error {
                break;
            }
            if discovery_loss_budget.exhausted {
                inventory_complete = false;
                break;
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                    "artifact.cancelled",
                    "JDK source production was cancelled",
                    limits,
                );
            }
            let Ok(mut entry) = archive.by_index(index) else {
                inventory_complete = false;
                let _ = discovery_loss_budget.record(
                    &mut loss_report,
                    ProductionLoss::Unscoped,
                    loss_diagnostic_bytes(""),
                );
                diagnostics.warning(
                    "jdk.archive.entry",
                    None,
                    format!("could not read archive entry at index {index}"),
                );
                continue;
            };
            let entry_name = match entry.name() {
                Ok(name) => name.into_owned(),
                Err(error) => {
                    diagnostics.error(
                        "jdk.archive.entry_name",
                        None,
                        format!("could not decode archive entry name at index {index}: {error}"),
                    );
                    layout_error = true;
                    continue;
                }
            };
            if !entry_name.ends_with(".java") {
                continue;
            }
            let Some(components) = archive_path_components(&entry_name) else {
                diagnostics.error(
                    "jdk.archive.path",
                    Some(entry_name),
                    "JDK source entry has a non-relative or non-UTF-8 archive path",
                );
                layout_error = true;
                continue;
            };
            let (module, is_module_marker) = match self.layout {
                JdkSourceArchiveLayout::ModulePrefixed => {
                    if components.len() < 2 || !valid_module_name(components[0]) {
                        diagnostics.error(
                            "jdk.layout.module_prefixed",
                            Some(entry_name),
                            "module-prefixed JDK sources require <module>/<source path>.java",
                        );
                        layout_error = true;
                        continue;
                    }
                    let module = components[0].to_owned();
                    let marker = components.len() == 2 && components[1] == "module-info.java";
                    (module, marker)
                }
                JdkSourceArchiveLayout::Flat => {
                    if components.len() == 2 && components[1] == "module-info.java" {
                        diagnostics.error(
                            "jdk.layout.flat",
                            Some(entry_name),
                            "flat JDK sources must not contain module-prefixed module-info.java entries",
                        );
                        layout_error = true;
                        continue;
                    }
                    (
                        "java.base".to_owned(),
                        components.len() == 1 && components[0] == "module-info.java",
                    )
                }
            };
            if !brokk_bifrost_semantic_model::analyzer::semantic_model::validate::is_canonical_relative_path(&entry_name) {
                inventory_complete = false;
                let _ = discovery_loss_budget.record(&mut loss_report, ProductionLoss::Unscoped, loss_diagnostic_bytes(&entry_name));
                diagnostics.warning(
                    "jdk.archive.path", Some(entry_name),
                    "JDK source entry path is not canonical",
                );
                if is_module_marker { layout_error = true; }
                continue;
            }
            if is_module_marker {
                let next_total = total_bytes.saturating_add(entry.size());
                if entry.size() > MAX_SOURCE_ENTRY_BYTES || next_total > MAX_JDK_TOTAL_SOURCE_BYTES
                {
                    diagnostics.error(
                        "jdk.module_info.bytes",
                        Some(entry_name),
                        "module-info.java exceeded the bounded JDK source extraction budget",
                    );
                    layout_error = true;
                    continue;
                }
                total_bytes = next_total;
                let mut source = String::new();
                if entry
                    .by_ref()
                    .take(MAX_SOURCE_ENTRY_BYTES.saturating_add(1))
                    .read_to_string(&mut source)
                    .is_err()
                    || source.len() as u64 > MAX_SOURCE_ENTRY_BYTES
                {
                    diagnostics.error(
                        "jdk.module_info.read",
                        Some(entry_name),
                        "could not read bounded module-info.java source",
                    );
                    layout_error = true;
                    continue;
                }
                let Some(tree) = parse_tree(&source) else {
                    diagnostics.error(
                        "jdk.module_info.parse",
                        Some(entry_name),
                        "module-info.java must contain one structurally valid module declaration",
                    );
                    layout_error = true;
                    continue;
                };
                let Some((declared_module, exports)) =
                    parse_module_descriptor_from_root(tree.root_node(), &source)
                else {
                    diagnostics.error(
                        "jdk.module_info.parse",
                        Some(entry_name),
                        "module-info.java must contain one structurally valid module declaration",
                    );
                    layout_error = true;
                    continue;
                };
                if declared_module != module {
                    diagnostics.error(
                        "jdk.module_info.parse",
                        Some(entry_name),
                        format!("module-info.java declares {declared_module}, but this layout identifies its sources as {module}"),
                    );
                    layout_error = true;
                    continue;
                }
                if !module_markers.insert(module.clone()) {
                    diagnostics.error(
                        "jdk.module_info.duplicate",
                        Some(entry_name),
                        "multiple module descriptors resolve to the same JDK source module",
                    );
                    layout_error = true;
                    continue;
                }
                if graph_complete {
                    let reserved = reserve_graph_slots(
                        &mut module_graphs,
                        std::mem::size_of::<SourceModuleGraph>(),
                        &mut graph_budget,
                    );
                    let graph = reserved
                        .then(|| {
                            source_module_graph_from_root(
                                tree.root_node(),
                                &source,
                                &mut graph_budget,
                            )
                        })
                        .flatten();
                    if let Some(graph) = graph {
                        module_graphs.push(graph);
                    } else {
                        graph_complete = false;
                        module_graphs.clear();
                        for entry in &mut entries {
                            entry.source_graph = None;
                        }
                    }
                }
                exports_by_module.insert(module, exports);
                continue;
            }
            let next_total = total_bytes.saturating_add(entry.size());
            if entry.size() > MAX_SOURCE_ENTRY_BYTES || next_total > MAX_JDK_TOTAL_SOURCE_BYTES {
                inventory_complete = false;
                let _ = discovery_loss_budget.record(
                    &mut loss_report,
                    ProductionLoss::Unscoped,
                    loss_diagnostic_bytes(&entry_name),
                );
                diagnostics.warning(
                    "limit.archive_bytes",
                    Some(entry_name),
                    "archive entry exceeded the bounded JDK source extraction budget",
                );
                continue;
            }
            total_bytes = next_total;
            let mut bytes = Vec::with_capacity(entry.size() as usize);
            let read_result = entry
                .by_ref()
                .take(MAX_SOURCE_ENTRY_BYTES.saturating_add(1))
                .read_to_end(&mut bytes);
            if read_result.is_err() || bytes.len() as u64 > MAX_SOURCE_ENTRY_BYTES {
                inventory_complete = false;
                let _ = discovery_loss_budget.record(
                    &mut loss_report,
                    if bytes.len() as u64 > MAX_SOURCE_ENTRY_BYTES {
                        ProductionLoss::Unscoped
                    } else {
                        ProductionLoss::MissingEntry {
                            source_entry: entry_name.clone(),
                            reason: "source entry could not be read".to_owned(),
                        }
                    },
                    loss_diagnostic_bytes(&entry_name),
                );
                diagnostics.warning(
                    "jdk.archive.entry_read",
                    Some(entry_name),
                    "could not read bounded JDK source entry bytes",
                );
                continue;
            }
            match String::from_utf8(bytes) {
                Ok(source) => {
                    let previous_index_limit = index_limit_hit;
                    let Some((tree, declarations, recovery)) =
                        parse_tree(&source).and_then(|tree| {
                            let recovery = source_body_recovery(tree.root_node(), cancellation);
                            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                                return None;
                            }
                            let declarations = source_declaration_index_from_root(
                                tree.root_node(),
                                &source,
                                &mut index_remaining,
                                &mut index_limit_hit,
                                recovery,
                            )?;
                            Some((tree, declarations, recovery))
                        })
                    else {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production("artifact.cancelled", "JDK source production was cancelled", limits);
                        }
                        inventory_complete = false;
                        let _ = discovery_loss_budget.record(
                            &mut loss_report,
                            ProductionLoss::MissingEntry {
                                source_entry: entry_name.clone(),
                                reason: "source entry could not be indexed".to_owned(),
                            },
                            loss_diagnostic_bytes(&entry_name),
                        );
                        diagnostics.warning(
                            "jdk.source.parse",
                            Some(entry_name),
                            "could not index JDK source package and declared names",
                        );
                        continue;
                    };
                    let body_only_recovery = recovery;
                    if index_limit_hit && !previous_index_limit {
                        let _ = discovery_loss_budget.record(
                            &mut loss_report,
                            ProductionLoss::Unscoped,
                            loss_diagnostic_bytes(&entry_name),
                        );
                        diagnostics.warning(
                            "limit.source_declaration_index",
                            Some(entry_name.clone()),
                            "JDK source declaration index limit reached",
                        );
                    }
                    if declarations.recovered && !index_limit_hit {
                        // The index could not enumerate this source file's
                        // declarations reliably; no owner can be named.
                        let _ = discovery_loss_budget.record(
                            &mut loss_report,
                            ProductionLoss::Unscoped,
                            0,
                        );
                    }
                    inventory_complete &= !declarations.recovered && !index_limit_hit;
                    // Javadoc's package-local snippet-files contain examples,
                    // not named-module compilation units. Require both the
                    // exact conventional path and a clean AST with no package
                    // declaration: a named module cannot contain an unnamed
                    // package. Flat layouts and packaged files stay indexed.
                    let snippet_path = self.layout == JdkSourceArchiveLayout::ModulePrefixed
                        && components.len() >= 4
                        && components[components.len() - 2] == "snippet-files"
                        && components[1..components.len() - 2]
                            .iter()
                            .all(|segment| !segment.contains('.') && valid_module_name(segment));
                    let no_package_declaration = snippet_path
                        && !declarations.recovered
                        && declarations.package_name.is_empty()
                        && !tree.root_node().has_error()
                        && named_children_iter(tree.root_node())
                            .all(|child| child.kind() != "package_declaration");
                    if no_package_declaration {
                        snippet_modules.insert(module);
                        continue;
                    }
                    let source_graph = if graph_complete {
                        let before = graph_budget.bytes;
                        let reserved = reserve_graph_slots(
                            &mut entries,
                            std::mem::size_of::<Option<SourceGraphFile>>(),
                            &mut graph_budget,
                        );
                        if reserved {
                            flat_graph_slot_bytes += graph_budget.bytes - before;
                        }
                        let graph = if reserved {
                            source_graph_file_from_root(
                                tree.root_node(),
                                &source,
                                &mut graph_budget,
                                cancellation,
                                body_only_recovery,
                            )
                        } else {
                            None
                        };
                        match graph.filter(|graph| {
                            source_graph_matches_index(
                                graph,
                                &declarations.type_scopes,
                                &declarations.package_name,
                                &source,
                            )
                        }) {
                            Some(graph) => Some(graph),
                            None => {
                                graph_complete = false;
                                module_graphs.clear();
                                for entry in &mut entries {
                                    entry.source_graph = None;
                                }
                                None
                            }
                        }
                    } else {
                        None
                    };
                    entries.push(JdkSourceEntry {
                        archive_index: index,
                        module,
                        source_path: entry_name,
                        package_name: declarations.package_name,
                        type_names: declarations.type_names,
                        type_scopes: declarations.type_scopes,
                        source_graph,
                    });
                }
                Err(_) => {
                    inventory_complete = false;
                    let _ = discovery_loss_budget.record(
                        &mut loss_report,
                        ProductionLoss::MissingEntry {
                            source_entry: entry_name.clone(),
                            reason: "source entry is not UTF-8".to_owned(),
                        },
                        loss_diagnostic_bytes(&entry_name),
                    );
                    diagnostics.warning(
                        "jdk.source.encoding",
                        Some(entry_name),
                        "JDK source entry is not valid UTF-8",
                    );
                }
            }
        }
        if layout_error {
            return failed_with_diagnostics(artifact.sha256(), diagnostics);
        }
        if self.layout == JdkSourceArchiveLayout::ModulePrefixed {
            let source_modules = entries
                .iter()
                .map(|entry| entry.module.as_str())
                .chain(snippet_modules.iter().map(String::as_str))
                .collect::<HashSet<_>>();
            let missing_markers = source_modules
                .into_iter()
                .filter(|module| !module_markers.contains(*module))
                .collect::<Vec<_>>();
            if !missing_markers.is_empty() {
                diagnostics.error(
                    "jdk.layout.module_marker",
                    None,
                    format!(
                        "module-prefixed JDK sources are missing module-info.java for {missing_markers:?}"
                    ),
                );
                return failed_with_diagnostics(artifact.sha256(), diagnostics);
            }
        }
        entries.sort_unstable_by(|left, right| {
            (&left.module, &left.source_path).cmp(&(&right.module, &right.source_path))
        });
        let known_types = entries
            .iter()
            .flat_map(|entry| entry.type_names.iter().cloned())
            .collect::<HashSet<_>>();
        let mut modules_by_name = HashMap::<String, Vec<SourceHierarchyType>>::default();
        for entry in &entries {
            for scope in &entry.type_scopes {
                modules_by_name
                    .entry(scope.name.clone())
                    .or_default()
                    .push(SourceHierarchyType {
                        type_kind: scope.type_kind,
                        is_static: scope.is_static,
                        module: entry.module.clone(),
                        package: entry.package_name.clone(),
                        enclosing: scope.enclosing.clone(),
                        visibility: scope.visibility,
                    });
            }
        }
        let mut path_counts: HashMap<&str, usize> = HashMap::default();
        for entry in &entries {
            *path_counts.entry(&entry.source_path).or_default() += 1;
        }
        let unique_paths = path_counts.values().all(|count| *count == 1);
        // Wildcard imports can certify a qualified type only when the
        // archive structurally establishes the imported package namespace.
        let indexed_packages = entries
            .iter()
            .map(|entry| entry.package_name.clone())
            .collect::<HashSet<_>>();
        let module_by_path = entries
            .iter()
            .map(|entry| (entry.source_path.clone(), entry.module.clone()))
            .collect::<HashMap<_, _>>();
        let mut by_module = HashMap::<String, Vec<JdkSourceEntry>>::default();
        for mut entry in entries {
            let bucket = by_module.entry(entry.module.clone()).or_default();
            if !graph_complete {
                entry.source_graph = None;
                bucket.push(entry);
                continue;
            }
            if reserve_graph_slots(
                bucket,
                std::mem::size_of::<Option<SourceGraphFile>>(),
                &mut graph_budget,
            ) {
                bucket.push(entry);
                continue;
            }
            graph_complete = false;
            module_graphs.clear();
            for prior in by_module
                .values_mut()
                .flat_map(|entries| entries.iter_mut())
            {
                prior.source_graph = None;
            }
            entry.source_graph = None;
            by_module
                .get_mut(&entry.module)
                .expect("source module bucket exists")
                .push(entry);
        }
        // The consumed flat vector has been dropped; its graph-specific slot
        // allocation no longer overlaps the per-module vectors.
        if graph_complete {
            graph_budget.release_scratch(flat_graph_slot_bytes);
        }
        let mut modules = by_module.into_iter().collect::<Vec<_>>();
        modules.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        // The structural census supplies an exact archive entry for each
        // owner only when the archive-wide uniqueness checks below succeed.
        let indexed_owner_sources: HashMap<&str, (&str, &str)> = modules
            .iter()
            .flat_map(|(module, entries)| {
                entries.iter().flat_map(move |entry| {
                    entry.type_scopes.iter().map(move |scope| {
                        (
                            scope.name.as_str(),
                            (module.as_str(), entry.source_path.as_str()),
                        )
                    })
                })
            })
            .collect();
        let mut root_names: HashMap<String, HashSet<String>> = HashMap::default();
        for (module, entries) in &modules {
            for entry in entries {
                for scope in &entry.type_scopes {
                    let exported = self.layout == JdkSourceArchiveLayout::Flat
                        || exports_by_module
                            .get(module)
                            .is_some_and(|exports| exports.contains(&entry.package_name));
                    if exported
                        && matches!(scope.visibility, Visibility::Public | Visibility::Protected)
                    {
                        root_names
                            .entry(entry.source_path.clone())
                            .or_default()
                            .insert(scope.name.clone());
                    }
                }
            }
        }
        let hidden_universe: HashSet<String> = modules
            .iter()
            .flat_map(|(_, entries)| entries.iter())
            .flat_map(|entry| {
                entry
                    .type_scopes
                    .iter()
                    .filter(|scope| {
                        !root_names
                            .get(&entry.source_path)
                            .is_some_and(|names| names.contains(&scope.name))
                    })
                    .map(|scope| scope.name.clone())
            })
            .collect();
        let hidden_ids: HashSet<String> = hidden_universe
            .iter()
            .map(|name| {
                type_declaration_id(TypeIdentity {
                    ecosystem: "jvm",
                    name,
                })
            })
            .collect();
        // Resolve only declaration headers first. Members are parsed later for
        // exported roots and their certified hidden ancestors, in that order.
        let mut header_candidates = Vec::new();
        let mut header_uncertainties = Vec::new();
        let mut header_remaining = MAX_JDK_SOURCE_HEADERS;
        let mut header_limit_hit = false;
        let mut header_diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut header_losses = ProductionLossReport::default();
        let mut provisional_header_losses = Vec::new();
        let mut header_record_remaining = usize::MAX;
        let mut header_record_hit = false;
        let unique_index = modules_by_name.values().all(|entries| entries.len() == 1);
        if !unique_index || !unique_paths {
            // A source locator must name one archive entry as well as one
            // declaration; duplicate paths cannot certify provenance.
            let _ = discovery_loss_budget.record(&mut loss_report, ProductionLoss::Unscoped, 0);
        }
        let mut initially_certifiable =
            inventory_complete && loss_report.losses.is_empty() && unique_index && unique_paths;
        let source_graph = if initially_certifiable && graph_complete {
            build_source_hierarchy_graph(
                &modules,
                module_graphs,
                self.layout,
                graph_budget,
                cancellation,
            )
        } else {
            None
        };
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                "artifact.cancelled", "JDK source production was cancelled", limits,
            );
        }
        let mut protected_proof_inconsistent = false;
        let source_graph = source_graph.and_then(|mut graph| {
            let stats = match graph.certify_source_edges(&indexed_packages) {
                Ok(stats) => stats,
                Err(()) => {
                    protected_proof_inconsistent = graph.protected_proof_inconsistent.get();
                    return None;
                }
            };
            debug_assert_eq!(stats.certified + stats.pending, graph.targets.len());
            debug_assert!(stats.evaluations >= stats.certified);
            debug_assert!(stats.worklist_actual_bytes <= stats.worklist_admitted_bytes);
            debug_assert!(stats.work_visits <= graph.budget.borrow().visits);
            debug_assert!(graph.budget.borrow().peak_bytes >= graph.budget.borrow().bytes);
            Some(graph)
        });
        if protected_proof_inconsistent {
            diagnostics.warning(
                "jdk.source.protected_proof_inconsistent",
                None,
                "protected access proof intersects a cycle-affected owner",
            );
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                "artifact.cancelled", "JDK source production was cancelled", limits,
            );
        }
        if let Some(graph) = &source_graph {
            let affected = graph
                .cycle_affected
                .as_ref()
                .expect("certification freezes cycle set");
            for &id in &graph.by_name {
                if affected[id as usize] != 0 {
                    diagnostics.warning_for_declaration(
                        "jdk.source.cycle_affected",
                        None,
                        graph.nodes[id as usize].name,
                        "source hierarchy closure reaches a cycle",
                    );
                }
            }
        }
        if initially_certifiable && source_graph.is_none() {
            let _ = discovery_loss_budget.record(&mut loss_report, ProductionLoss::Unscoped, 0);
            diagnostics.warning(
                "jdk.source.graph_open",
                None,
                "JDK source hierarchy graph could not be completed within its bounds",
            );
            initially_certifiable = false;
        }
        'header_modules: for (module, entries) in &modules {
            let inventory = SourceHierarchyInventory {
                modules_by_name: &modules_by_name,
                indexed_packages: &indexed_packages,
                graph: source_graph.as_ref(),
                graph_required: true,
                complete: initially_certifiable,
                names_complete: initially_certifiable,
                current_module: module.clone(),
            };
            for entry in entries {
                if discovery_loss_budget.exhausted {
                    initially_certifiable = false;
                    break 'header_modules;
                }
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                        "artifact.cancelled", "JDK source production was cancelled", limits,
                    );
                }
                let Ok(mut archive_entry) = archive.by_index(entry.archive_index) else {
                    let _ = discovery_loss_budget.record(
                        &mut header_losses,
                        ProductionLoss::MissingEntry {
                            source_entry: entry.source_path.clone(),
                            reason: "source entry could not be reread for hierarchy".to_owned(),
                        },
                        loss_diagnostic_bytes(&entry.source_path),
                    );
                    header_diagnostics.warning(
                        "jdk.archive.entry",
                        Some(entry.source_path.clone()),
                        "could not reread JDK source entry for hierarchy",
                    );
                    initially_certifiable = false;
                    break 'header_modules;
                };
                let mut source = String::new();
                let read_result = archive_entry
                    .by_ref()
                    .take(MAX_SOURCE_ENTRY_BYTES.saturating_add(1))
                    .read_to_string(&mut source);
                if read_result.is_err() || source.len() as u64 > MAX_SOURCE_ENTRY_BYTES {
                    let _ = discovery_loss_budget.record(
                        &mut header_losses,
                        ProductionLoss::Unscoped,
                        loss_diagnostic_bytes(&entry.source_path),
                    );
                    header_diagnostics.warning(
                        "jdk.archive.entry_read",
                        Some(entry.source_path.clone()),
                        "could not reread bounded JDK source entry for hierarchy",
                    );
                    initially_certifiable = false;
                    break 'header_modules;
                }
                // The bounded source pass limits the events in one entry.
                // Header diagnostics are provisional: selected declarations
                // emit them again, while global failures retain their display
                // diagnostics through the outer bounded collector.
                let mut entry_header_diagnostics = BoundedProducerDiagnostics::unbounded(limits);
                let mut entry_header_losses = ProductionLossReport::default();
                let mut entry_header_witnesses = Vec::new();
                let headers = source_api_types_in_mode_with_budget(
                    &entry.source_path,
                    &source,
                    &known_types,
                    limits.max_signature_depth,
                    &mut header_record_remaining,
                    &mut header_record_hit,
                    &mut entry_header_diagnostics,
                    true,
                    Some(&inventory),
                    Some(&mut entry_header_losses),
                    SourceEmissionMode::HierarchyOnly {
                        remaining: &mut header_remaining,
                        limit_hit: &mut header_limit_hit,
                    },
                    Some(&mut entry_header_witnesses),
                    Some(&mut discovery_loss_budget),
                    cancellation,
                );
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production("artifact.cancelled", "JDK source production was cancelled", limits);
                }
                if discovery_loss_budget.exhausted {
                    // Keep the actual overflow sentinel before discarding the
                    // partial header/witness set; no hidden proof survives.
                    header_losses.losses.extend(entry_header_losses.losses);
                    header_diagnostics.absorb(entry_header_diagnostics.finish().0);
                    initially_certifiable = false;
                    break 'header_modules;
                }
                for mut declaration in headers {
                    let ordinary = root_names
                        .get(&entry.source_path)
                        .is_some_and(|names| names.contains(&declaration.name));
                    let package = declaration.package_name.clone();
                    let enclosing = declaration.enclosing.clone();
                    let hidden_inventory = declaration.hidden_jvm_inventory.take();
                    let unknown_candidates =
                        std::mem::take(&mut declaration.hierarchy_unknown_candidates);
                    let unknown_unbounded = declaration.hierarchy_unknown_unbounded;
                    let unknown_truncated = declaration.hierarchy_unknown_truncated;
                    let (mut types, members) = jdk_curated_java_api_facts_with_loss_budget(
                        vec![declaration],
                        usize::MAX,
                        &mut entry_header_diagnostics,
                        Some(&mut entry_header_losses),
                        Some(&mut discovery_loss_budget),
                    );
                    if let Some(mut fact) = types.pop() {
                        if !ordinary {
                            fact.jvm_inventory = hidden_inventory.map(|inventory| *inventory);
                        }
                        let hidden = (!ordinary).then(|| JvmHierarchyOnly {
                            module: Some(module.clone()),
                            package,
                            enclosing,
                            declaration: fact.id.clone(),
                        });
                        header_candidates.push((fact, members, hidden));
                        header_uncertainties.push((
                            unknown_candidates,
                            unknown_unbounded,
                            unknown_truncated,
                            module.clone(),
                        ));
                    }
                }
                let (entry_diags, _) = entry_header_diagnostics.finish();
                let mut witness_by_index = HashMap::default();
                let mut invalid_witness = false;
                for witness in &entry_header_witnesses {
                    if witness.loss_index >= entry_header_losses.losses.len()
                        || witness_by_index
                            .insert(witness.loss_index, witness)
                            .is_some()
                    {
                        invalid_witness = true;
                    }
                }
                let old_loss_count = header_losses.losses.len();
                for (index, loss) in entry_header_losses.losses.into_iter().enumerate() {
                    match loss {
                        ProductionLoss::VerifiedDeclaration { key, reason } => {
                            let verified = witness_by_index.get(&index).is_some_and(|witness| {
                                witness.method_name.is_none()
                                    && witness.expected_key == key.as_str()
                                    && witness.owner_fqn == key.as_str()
                                    && witness.source_path == entry.source_path
                                    && witness.module == *module
                                    && witness.owner_id
                                        == type_declaration_id(TypeIdentity {
                                            ecosystem: "jvm",
                                            name: &witness.owner_fqn,
                                        })
                                    && indexed_owner_sources.get(key.as_str()).is_some_and(
                                        |(owner_module, owner_path)| {
                                            *owner_module == module.as_str()
                                                && *owner_path == entry.source_path.as_str()
                                        },
                                    )
                            });
                            if verified {
                                provisional_header_losses.push((
                                    entry.source_path.clone(),
                                    key.as_str().to_owned(),
                                    reason,
                                ));
                            } else {
                                header_losses.losses.push(ProductionLoss::Unscoped);
                            }
                        }
                        other => {
                            if witness_by_index.contains_key(&index) {
                                invalid_witness = true;
                            }
                            header_losses.losses.push(other);
                        }
                    }
                }
                if invalid_witness {
                    let _ = discovery_loss_budget.record(
                        &mut header_losses,
                        ProductionLoss::Unscoped,
                        0,
                    );
                }
                if header_losses.losses.len() != old_loss_count {
                    header_diagnostics.absorb(entry_diags);
                }
                if header_limit_hit {
                    initially_certifiable = false;
                    break 'header_modules;
                }
            }
        }
        if source_graph
            .as_ref()
            .is_some_and(|graph| graph.budget.borrow().exhausted)
        {
            let _ = discovery_loss_budget.record(&mut header_losses, ProductionLoss::Unscoped, 0);
            initially_certifiable = false;
        }
        let mut hidden_names: HashMap<String, HashSet<String>> = HashMap::default();
        let mut selected_headers = HashSet::default();
        // These gaps become scoped only after the full pass returns the same
        // uniquely indexed declaration and the final closure retains it.
        let mut pending_edge_gaps = Vec::new();
        if initially_certifiable {
            for index in selected_hidden_ancestor_indices(&header_candidates) {
                if discovery_loss_budget.exhausted {
                    initially_certifiable = false;
                    break;
                }
                let (fact, _, hidden) = &header_candidates[index];
                if let Locator::Source { path, .. } = &fact.locator {
                    selected_headers.insert((path.clone(), fact.name.clone()));
                }
                let (unknown_candidates, unknown_unbounded, unknown_truncated, module) =
                    &header_uncertainties[index];
                if *unknown_truncated {
                    let _ = discovery_loss_budget.record(
                        &mut header_losses,
                        ProductionLoss::Unscoped,
                        0,
                    );
                } else if (*unknown_unbounded && !hidden_universe.is_empty())
                    || unknown_candidates
                        .iter()
                        .any(|name| hidden_universe.contains(name))
                {
                    // Only an explicit unresolved edge on a uniquely indexed
                    // owner is a candidate for a declaration-local gap.
                    let locator = match &fact.locator {
                        Locator::Source {
                            path,
                            symbol: Some(symbol),
                        } if symbol == &fact.name => Some(path),
                        _ => None,
                    };
                    let unique_owner = modules_by_name.get(&fact.name).is_some_and(
                        |entries| matches!(entries.as_slice(), [entry] if &entry.module == module),
                    );
                    // The uncertainty metadata is emitted only while
                    // visiting an explicit uncertified source edge, including
                    // one whose type could not be represented as a fact.
                    if unique_owner {
                        if let Some(path) = locator {
                            let bytes = std::mem::size_of::<(String, String, String)>()
                                .saturating_add(fact.id.len())
                                .saturating_add(path.len())
                                .saturating_add(fact.name.len());
                            if discovery_loss_budget.reserve(&mut header_losses, bytes) {
                                pending_edge_gaps.push((
                                    fact.id.clone(),
                                    path.clone(),
                                    fact.name.clone(),
                                ));
                            }
                        } else {
                            let _ = discovery_loss_budget.record(
                                &mut header_losses,
                                ProductionLoss::Unscoped,
                                0,
                            );
                        }
                    } else {
                        let _ = discovery_loss_budget.record(
                            &mut header_losses,
                            ProductionLoss::Unscoped,
                            0,
                        );
                    }
                }
                if hidden.is_some() {
                    let Locator::Source { path, .. } = &fact.locator else {
                        unreachable!("source hierarchy has source locator")
                    };
                    hidden_names
                        .entry(path.clone())
                        .or_default()
                        .insert(fact.name.clone());
                }
            }
        }
        let (header_diags, _) = header_diagnostics.finish();
        // This buffer contains only header diagnostics that could not be
        // matched to a provisional typed loss. Preserve them verbatim.
        diagnostics.absorb(header_diags);
        for loss in header_losses.losses {
            if !matches!(loss, ProductionLoss::VerifiedDeclaration { .. }) {
                loss_report.losses.push(loss);
                initially_certifiable = false;
            }
        }
        if !initially_certifiable {
            hidden_names.clear();
        }
        let mut candidates = Vec::new();
        let mut evidence_candidates: HashMap<
            (String, String),
            Vec<(super::external::JvmMergeTypeIdentity, bool)>,
        > = HashMap::default();
        let mut record_limit_hit = false;
        let mut retry_diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut retry_loss_report = ProductionLossReport::default();
        let mut retried = false;
        let mut earlier_loss_overflow = false;
        // Only indices into the already bounded header census are retained;
        // no first-attempt declaration or member snapshots are duplicated.
        let mut overflow_header_indices: Vec<usize> = Vec::new();
        let mut restored_header_keys = HashSet::default();
        let mut verified_hierarchy_omissions: HashMap<String, String> = HashMap::default();
        let mut verified_method_losses: HashMap<String, String> = HashMap::default();
        for attempt in 0..2 {
            verified_hierarchy_omissions.clear();
            verified_method_losses.clear();
            retried = attempt != 0;
            let mut extraction_loss_budget = SourceLossBudget::new(loss_limit);
            let mut remaining_records = limits.max_records;
            let mut sanitized_owners = Vec::new();
            let mut source_loss_witnesses = Vec::new();
            record_limit_hit = false;
            candidates.clear();
            evidence_candidates.clear();
            let current_diagnostics = if attempt == 0 {
                &mut diagnostics
            } else {
                &mut retry_diagnostics
            };
            let current_loss_report = if attempt == 0 {
                &mut loss_report
            } else {
                &mut retry_loss_report
            };
            if earlier_loss_overflow {
                let _ =
                    extraction_loss_budget.record(current_loss_report, ProductionLoss::Unscoped, 0);
            }
            'selection_pass: for selected_by_path in [&root_names, &hidden_names] {
                for (module, entries) in &modules {
                    let inventory = SourceHierarchyInventory {
                        modules_by_name: &modules_by_name,
                        indexed_packages: &indexed_packages,
                        graph: source_graph.as_ref(),
                        graph_required: true,
                        complete: initially_certifiable && attempt == 0,
                        names_complete: initially_certifiable && attempt == 0,
                        current_module: module.clone(),
                    };
                    let mut declarations = Vec::new();
                    for entry in entries {
                        if extraction_loss_budget.exhausted {
                            break;
                        }
                        let Some(selected_names) = selected_by_path.get(&entry.source_path) else {
                            continue;
                        };
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                        "artifact.cancelled",
                        "JDK source production was cancelled",
                        limits,
                    );
                        }
                        let Ok(mut archive_entry) = archive.by_index(entry.archive_index) else {
                            let _ = extraction_loss_budget.record(
                                current_loss_report,
                                ProductionLoss::MissingEntry {
                                    source_entry: entry.source_path.clone(),
                                    reason: "source entry could not be reread".to_owned(),
                                },
                                loss_diagnostic_bytes(&entry.source_path),
                            );
                            current_diagnostics.warning(
                                "jdk.archive.entry",
                                Some(entry.source_path.clone()),
                                "could not reread JDK source entry for structured production",
                            );
                            continue;
                        };
                        let mut source = String::new();
                        let read_result = archive_entry
                            .by_ref()
                            .take(MAX_SOURCE_ENTRY_BYTES.saturating_add(1))
                            .read_to_string(&mut source);
                        if read_result.is_err() || source.len() as u64 > MAX_SOURCE_ENTRY_BYTES {
                            let _ = extraction_loss_budget.record(
                                current_loss_report,
                                if source.len() as u64 > MAX_SOURCE_ENTRY_BYTES {
                                    ProductionLoss::Unscoped
                                } else {
                                    ProductionLoss::MissingEntry {
                                        source_entry: entry.source_path.clone(),
                                        reason: "source entry could not be reread".to_owned(),
                                    }
                                },
                                loss_diagnostic_bytes(&entry.source_path),
                            );
                            current_diagnostics.warning(
                                "jdk.archive.entry_read",
                                Some(entry.source_path.clone()),
                                "could not reread bounded JDK source entry bytes",
                            );
                            continue;
                        }
                        declarations.extend(source_api_types_in_mode_with_budget(
                            &entry.source_path,
                            &source,
                            &known_types,
                            limits.max_signature_depth,
                            &mut remaining_records,
                            &mut record_limit_hit,
                            current_diagnostics,
                            true,
                            Some(&inventory),
                            Some(&mut *current_loss_report),
                            SourceEmissionMode::Selected(selected_names),
                            Some(&mut source_loss_witnesses),
                            Some(&mut extraction_loss_budget),
                            cancellation,
                        ));
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production("artifact.cancelled", "JDK source production was cancelled", limits);
                        }
                    }
                    declarations.sort_unstable_by(|left, right| left.name.cmp(&right.name));
                    for mut declaration in declarations {
                        let ordinary = matches!(
                            declaration.visibility,
                            Visibility::Public | Visibility::Protected
                        ) && (self.layout == JdkSourceArchiveLayout::Flat
                            || exports_by_module.get(module).is_some_and(|exports| {
                                exports.contains(&declaration.package_name)
                            }));
                        let (sanitized, sanitize_truncated) = if ordinary {
                            sanitize_source_hierarchy(
                                &mut declaration,
                                &hidden_universe,
                                &hidden_ids,
                            )
                        } else {
                            (false, false)
                        };
                        if sanitize_truncated {
                            let _ = extraction_loss_budget.record(
                                current_loss_report,
                                ProductionLoss::Unscoped,
                                0,
                            );
                        }
                        let package = declaration.package_name.clone();
                        let enclosing = declaration.enclosing.clone();
                        let declared_visibility = declaration.declared_visibility;
                        let certified_hierarchy = declaration.source_hierarchy_complete
                            && !sanitized
                            && !sanitize_truncated;
                        let hidden_inventory = declaration.hidden_jvm_inventory.take();
                        let (mut types, members) = jdk_curated_java_api_facts_with_loss_budget(
                            vec![declaration],
                            limits.max_records,
                            current_diagnostics,
                            Some(&mut *current_loss_report),
                            Some(&mut extraction_loss_budget),
                        );
                        if let Some(mut fact) = types.pop() {
                            let Locator::Source { path, .. } = &fact.locator else {
                                unreachable!("source declaration has source locator");
                            };
                            if sanitized {
                                if initially_certifiable && !sanitize_truncated {
                                    let bytes = std::mem::size_of::<(String, String, String)>()
                                        .saturating_add(fact.id.len())
                                        .saturating_add(path.len())
                                        .saturating_add(fact.name.len());
                                    if extraction_loss_budget.reserve(current_loss_report, bytes) {
                                        sanitized_owners.push((
                                            fact.id.clone(),
                                            path.clone(),
                                            fact.name.clone(),
                                        ));
                                    }
                                } else {
                                    let _ = extraction_loss_budget.record(
                                        current_loss_report,
                                        ProductionLoss::Unscoped,
                                        0,
                                    );
                                }
                            }
                            evidence_candidates
                                .entry((path.clone(), fact.id.clone()))
                                .or_default()
                                .push((
                                    super::external::JvmMergeTypeIdentity {
                                        record_id: fact.id.clone(),
                                        module: Some(module.clone()),
                                        package: package.clone(),
                                        enclosing: enclosing.clone(),
                                        declaration: fact.name.clone(),
                                    },
                                    certified_hierarchy,
                                ));
                            if !ordinary {
                                fact.visibility = declared_visibility;
                                fact.jvm_inventory = hidden_inventory.map(|inventory| *inventory);
                            }
                            let hidden = (!ordinary).then(|| JvmHierarchyOnly {
                                module: Some(module.clone()),
                                package,
                                enclosing,
                                declaration: fact.id.clone(),
                            });
                            candidates.push((fact, members, hidden));
                        }
                    }
                    if extraction_loss_budget.exhausted {
                        break 'selection_pass;
                    }
                }
            }
            if attempt != 0 && earlier_loss_overflow && remaining_records != 0 {
                let mut existing: HashSet<(String, String)> = candidates
                    .iter()
                    .filter_map(|(fact, _, _)| {
                        let Locator::Source { path, .. } = &fact.locator else {
                            return None;
                        };
                        Some((path.clone(), fact.id.clone()))
                    })
                    .collect();
                for &index in &overflow_header_indices {
                    if remaining_records == 0 {
                        break;
                    }
                    let (header, _, hidden) = &header_candidates[index];
                    let Locator::Source {
                        path,
                        symbol: Some(symbol),
                    } = &header.locator
                    else {
                        continue;
                    };
                    let key = (path.clone(), header.id.clone());
                    // A header-only fallback cannot represent omitted generic
                    // bounds without appearing to weaken the declaration.
                    if hidden.is_some()
                        || !header.type_parameters.is_empty()
                        || symbol != &header.name
                        || !existing.insert(key.clone())
                    {
                        continue;
                    }
                    // A fallback carries only an independently indexed public
                    // declaration header. It has no hierarchy, member,
                    // signature, inventory, or source/binary merge authority.
                    let mut fact = header.clone();
                    fact.hierarchy.clear();
                    fact.type_parameter_constraints.clear();
                    fact.jvm_inventory = None;
                    fact.jvm_hierarchy_only = None;
                    fact.callable_surface_complete = false;
                    restored_header_keys.insert(key);
                    candidates.push((fact, Vec::new(), None));
                    remaining_records -= 1;
                }
            }
            // A limited second pass can retain an inner declaration after an
            // enclosing declaration has become unavailable. Never publish a
            // binder scope that this very pack cannot validate.
            let retained = selected_hidden_ancestor_indices(&candidates);
            let mut retained_counts = HashMap::<String, usize>::default();
            for &index in &retained {
                *retained_counts
                    .entry(candidates[index].0.id.clone())
                    .or_default() += 1;
            }
            let mut binder_scope_gaps = Vec::new();
            for index in retained {
                let (fact, members, _) = &mut candidates[index];
                if fact.enclosing_type_parameters.is_empty() {
                    continue;
                }
                let chain_present = modules_by_name.get(&fact.name).is_some_and(|entries| {
                    let [entry] = entries.as_slice() else {
                        return false;
                    };
                    if entry.enclosing.is_empty() {
                        return false;
                    }
                    let mut outer = entry.package.clone();
                    entry.enclosing.iter().all(|part| {
                        if !outer.is_empty() {
                            outer.push('.');
                        }
                        outer.push_str(part);
                        let id = type_declaration_id(TypeIdentity {
                            ecosystem: "jvm",
                            name: &outer,
                        });
                        retained_counts.get(&id) == Some(&1)
                            && modules_by_name.get(&outer).is_some_and(|owners| {
                                matches!(owners.as_slice(), [owner] if owner.module == entry.module)
                            })
                    })
                });
                if chain_present {
                    continue;
                }
                super::java_artifact::withhold_enclosing_scope(fact, members);
                let Locator::Source { path, .. } = &fact.locator else {
                    unreachable!("source declaration has a source locator");
                };
                binder_scope_gaps.push((fact.id.clone(), path.clone(), fact.name.clone()));
            }
            // A selected header's provisional typed event must reappear in
            // the returned full attempt. Compare event multiplicities without
            // relying on bounded display diagnostics.
            let mut selected_losses = HashMap::default();
            for witness in &source_loss_witnesses {
                if let Some(ProductionLoss::VerifiedDeclaration { reason, .. }) =
                    current_loss_report.losses.get(witness.loss_index)
                {
                    *selected_losses
                        .entry((
                            witness.source_path.clone(),
                            witness.owner_fqn.clone(),
                            reason.clone(),
                        ))
                        .or_insert(0usize) += 1;
                }
            }
            for (path, owner, reason) in &provisional_header_losses {
                if selected_headers.contains(&(path.clone(), owner.clone())) {
                    let Some(count) =
                        selected_losses.get_mut(&(path.clone(), owner.clone(), reason.clone()))
                    else {
                        let _ = extraction_loss_budget.record(
                            current_loss_report,
                            ProductionLoss::Unscoped,
                            0,
                        );
                        continue;
                    };
                    if *count == 0 {
                        let _ = extraction_loss_budget.record(
                            current_loss_report,
                            ProductionLoss::Unscoped,
                            0,
                        );
                    } else {
                        *count -= 1;
                    }
                }
            }
            if !pending_edge_gaps.is_empty()
                || !sanitized_owners.is_empty()
                || !binder_scope_gaps.is_empty()
                || !source_loss_witnesses.is_empty()
                || current_loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { .. }))
            {
                let retained = selected_hidden_ancestor_indices(&candidates);
                let mut returned: HashMap<(&str, &str, &str), usize> = HashMap::default();
                for index in retained {
                    let (fact, _, _) = &candidates[index];
                    if let Locator::Source {
                        path,
                        symbol: Some(symbol),
                    } = &fact.locator
                        && symbol == &fact.name
                    {
                        *returned
                            .entry((fact.id.as_str(), path.as_str(), symbol.as_str()))
                            .or_default() += 1;
                    }
                }
                let mut recorded_owners: HashSet<String> = current_loss_report
                    .losses
                    .iter()
                    .filter_map(|loss| match loss {
                        ProductionLoss::VerifiedDeclaration { key, .. } => {
                            Some(key.as_str().to_owned())
                        }
                        _ => None,
                    })
                    .collect();
                // Gaps produced here have an owner witness from the header and
                // retained-fact check. Helper losses use their separate typed
                // sidecar; never infer an owner by splitting a dotted key.
                let mut producer_gap_indices = HashSet::default();
                for (expected_id, expected_path, owner) in pending_edge_gaps
                    .iter()
                    .chain(&sanitized_owners)
                    .chain(&binder_scope_gaps)
                {
                    if returned.get(&(expected_id.as_str(), expected_path.as_str(), owner.as_str()))
                        == Some(&1)
                    {
                        if recorded_owners.insert(owner.clone())
                            && let Some(index) = extraction_loss_budget.record(current_loss_report, ProductionLoss::VerifiedDeclaration {
                                key: VerifiedDeclarationLossKey::new(owner.clone()),
                                reason: if binder_scope_gaps.iter().any(|(_, _, name)| name == owner) {
                                    "enclosing type-parameter scope was withheld because its declaring chain was unavailable".to_owned()
                                } else {
                                    "source hierarchy was withheld or remains uncertified for a possible hidden declaration".to_owned()
                                },
                            }, 0)
                        {
                            producer_gap_indices.insert(index);
                        }
                    } else {
                        // An omitted or ambiguous owner cannot fence this loss.
                        let _ = extraction_loss_budget.record(
                            current_loss_report,
                            ProductionLoss::Unscoped,
                            0,
                        );
                    }
                }
                // Each helper loss is accompanied at insertion time by a
                // typed owner/family witness. The selected owner must still be
                // unique and returned by this very attempt.
                let may_scope = initially_certifiable
                    && attempt == 0
                    && !record_limit_hit
                    && !extraction_loss_budget.exhausted;
                let mut witness_by_index = HashMap::default();
                let mut invalid_sidecar = false;
                let mut verified_auxiliary_indices = Vec::new();
                for witness in &source_loss_witnesses {
                    if witness.loss_index >= current_loss_report.losses.len()
                        || witness_by_index
                            .insert(witness.loss_index, witness)
                            .is_some()
                    {
                        invalid_sidecar = true;
                    }
                }
                for (index, loss) in current_loss_report.losses.iter_mut().enumerate() {
                    let ProductionLoss::VerifiedDeclaration { key, .. } = loss else {
                        if witness_by_index.contains_key(&index) {
                            invalid_sidecar = true;
                        }
                        continue;
                    };
                    let verified = if let Some(witness) = witness_by_index.get(&index) {
                        let expected_key = witness.method_name.as_ref().map_or_else(
                            || witness.owner_fqn.clone(),
                            |method| format!("{}.{}", witness.owner_fqn, method),
                        );
                        let canonical_id = type_declaration_id(TypeIdentity {
                            ecosystem: "jvm",
                            name: &witness.owner_fqn,
                        });
                        may_scope
                            && witness.expected_key == expected_key
                            && key.as_str() == expected_key
                            && witness.owner_id == canonical_id
                            && witness
                                .method_name
                                .as_ref()
                                .is_none_or(|name| !name.is_empty() && !name.contains('.'))
                            && indexed_owner_sources
                                .get(witness.owner_fqn.as_str())
                                .is_some_and(|(module, path)| {
                                    *module == witness.module
                                        && *path == witness.source_path
                                        && module_by_path
                                            .get(*path)
                                            .is_some_and(|actual| actual.as_str() == *module)
                                        && returned.get(&(
                                            witness.owner_id.as_str(),
                                            *path,
                                            witness.owner_fqn.as_str(),
                                        )) == Some(&1)
                                })
                    } else if producer_gap_indices.contains(&index) {
                        let owner = key.as_str();
                        may_scope
                            && indexed_owner_sources
                                .get(owner)
                                .is_some_and(|(module, path)| {
                                    let id = type_declaration_id(TypeIdentity {
                                        ecosystem: "jvm",
                                        name: owner,
                                    });
                                    module_by_path
                                        .get(*path)
                                        .is_some_and(|actual| actual.as_str() == *module)
                                        && returned.get(&(id.as_str(), *path, owner)) == Some(&1)
                                })
                    } else {
                        false
                    };
                    if !verified {
                        *loss = ProductionLoss::Unscoped;
                    } else if let Some(witness) = witness_by_index.get(&index)
                        && witness.method_name.is_some()
                    {
                        verified_auxiliary_indices.push(index);
                    } else if let Some(witness) = witness_by_index.get(&index)
                        && witness.hierarchy_omission.is_some()
                        && witness.method_name.is_none()
                    {
                        verified_auxiliary_indices.push(index);
                    }
                }
                for index in verified_auxiliary_indices {
                    let witness = witness_by_index[&index];
                    if witness.method_name.is_none()
                        && let Some(written) = &witness.hierarchy_omission
                    {
                        retain_hierarchy_omission(
                            &mut verified_hierarchy_omissions,
                            &mut extraction_loss_budget,
                            current_loss_report,
                            &witness.owner_id,
                            written,
                        );
                    } else if witness.method_name.is_some()
                        && !verified_method_losses.contains_key(&witness.owner_id)
                    {
                        let bytes = std::mem::size_of::<(String, String)>()
                            .saturating_add(witness.owner_id.len())
                            .saturating_add(witness.expected_key.len());
                        if extraction_loss_budget.reserve(current_loss_report, bytes) {
                            verified_method_losses
                                .insert(witness.owner_id.clone(), witness.expected_key.clone());
                        }
                    }
                }
                if invalid_sidecar {
                    let _ = extraction_loss_budget.record(
                        current_loss_report,
                        ProductionLoss::Unscoped,
                        0,
                    );
                }
            }
            let graph_exhausted = source_graph
                .as_ref()
                .is_some_and(|graph| graph.budget.borrow().exhausted);
            if graph_exhausted
                && !current_loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            {
                let _ =
                    extraction_loss_budget.record(current_loss_report, ProductionLoss::Unscoped, 0);
            }
            if record_limit_hit
                && !current_loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            {
                let _ =
                    extraction_loss_budget.record(current_loss_report, ProductionLoss::Unscoped, 0);
            }
            if attempt == 0 && initially_certifiable && extraction_loss_budget.exhausted {
                let prior_roots: HashSet<(&str, &str, &str)> = candidates
                    .iter()
                    .filter_map(|(fact, _, hidden)| {
                        let Locator::Source {
                            path,
                            symbol: Some(symbol),
                        } = &fact.locator
                        else {
                            return None;
                        };
                        (hidden.is_none() && symbol == &fact.name).then_some((
                            fact.id.as_str(),
                            path.as_str(),
                            symbol.as_str(),
                        ))
                    })
                    .collect();
                overflow_header_indices = header_candidates
                    .iter()
                    .enumerate()
                    .filter_map(|(index, (fact, _, hidden))| {
                        let Locator::Source {
                            path,
                            symbol: Some(symbol),
                        } = &fact.locator
                        else {
                            return None;
                        };
                        (hidden.is_none()
                            && symbol == &fact.name
                            && prior_roots.contains(&(
                                fact.id.as_str(),
                                path.as_str(),
                                symbol.as_str(),
                            )))
                        .then_some(index)
                    })
                    .collect();
            }
            // Certification is based on structured loss events. Diagnostic
            // display limits do not change the facts or the typed ledger;
            // unknown and semantic-budget losses leave the archive open.
            let accounted = attempt == 0
                && initially_certifiable
                && !record_limit_hit
                && !extraction_loss_budget.exhausted
                && current_loss_report
                    .losses
                    .iter()
                    .all(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { .. }));
            current_loss_report.exhaustive = accounted;
            earlier_loss_overflow = extraction_loss_budget.exhausted || graph_exhausted;
            if attempt != 0 || !initially_certifiable || accounted {
                break;
            }
        }
        if retried {
            // Retried extraction starts only after a clean archive scan. Its
            // diagnostics and loss ledger describe the facts returned below.
            diagnostics = retry_diagnostics;
            loss_report = retry_loss_report;
        }
        select_hidden_ancestors(&mut candidates);
        let mut facts_by_module = HashMap::default();
        for (fact, members, _) in candidates {
            let Locator::Source { path, .. } = &fact.locator else {
                unreachable!("source declarations have source locators");
            };
            let identity = evidence_candidates
                .get_mut(&(path.clone(), fact.id.clone()))
                .and_then(Vec::pop);
            if let Some((identity, certified_hierarchy)) = identity {
                if certified_hierarchy
                    && let Some((owner, key)) = verified_method_losses.remove_entry(&fact.id)
                {
                    evidence.source_method_losses.insert(owner, key);
                }
                evidence.types.push(identity);
            } else {
                assert!(
                    restored_header_keys.remove(&(path.clone(), fact.id.clone())),
                    "selected fact has source merge identity or a header-only fallback"
                );
            }
            let module = module_by_path
                .get(path)
                .expect("source locator belongs to indexed entry");
            let (types, all_members): &mut (Vec<_>, Vec<_>) =
                facts_by_module.entry(module.clone()).or_default();
            types.push(fact);
            all_members.extend(members);
        }
        let mut modules = facts_by_module.into_iter().collect::<Vec<_>>();
        modules.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let mut shards = Vec::new();
        for (module, (types, members)) in modules {
            shards.push(AuthoredShard {
                id: format!("declarations.jdk.{module}"),
                activation: request.activation.clone(),
                payload: AuthoredPayload::DeclarationFacts {
                    assembly_identity: None,
                    type_forwards: Vec::new(),
                    types,
                    members,
                    relations: Vec::new(),
                },
                runtime_values: None,
                runtime_contracts: None,
                collection_flows: None,
                deferred_yields: None,
                conditional_type_refinements: None,
                callable_values: None,
                macro_effects: None,
            });
        }
        if record_limit_hit {
            diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "producer stopped after {} declaration records",
                    limits.max_records
                ),
            );
        }
        if shards.is_empty() {
            diagnostics.error(
                "jdk.archive.no_external_declarations",
                None,
                "JDK ZIP contains no externally visible Java declarations",
            );
            return failed_with_diagnostics(artifact.sha256(), diagnostics);
        }
        // Discovery and extraction use separate bounded phases. Bound their
        // combined retained receipt too; if it cannot fit, one Unscoped loss
        // truthfully prevents the incomplete accounting from being trusted.
        let mut final_budget = SourceLossBudget::new(loss_limit);
        let mut final_report = ProductionLossReport::default();
        for loss in std::mem::take(&mut loss_report.losses) {
            let _ = final_budget.record(&mut final_report, loss, 0);
            if final_budget.exhausted {
                break;
            }
        }
        if final_budget.exhausted {
            loss_report.losses = vec![ProductionLoss::Unscoped];
            loss_report.exhaustive = false;
        } else {
            loss_report.losses = final_report.losses;
        }
        // Publish only witnesses that survived the final loss budget and whose
        // exact owner remains in the selected output after retry/closure.
        if loss_report.exhaustive {
            let final_keys: HashSet<&str> = loss_report
                .losses
                .iter()
                .filter_map(|loss| match loss {
                    ProductionLoss::VerifiedDeclaration { key, .. } => Some(key.as_str()),
                    _ => None,
                })
                .collect();
            evidence
                .source_method_losses
                .retain(|_, key| final_keys.contains(key.as_str()));
            let mut owners = HashMap::<&str, usize>::default();
            for identity in &evidence.types {
                *owners.entry(identity.record_id.as_str()).or_default() += 1;
            }
            for identity in &evidence.types {
                if owners.get(identity.record_id.as_str()) == Some(&1)
                    && final_keys.contains(identity.declaration.as_str())
                    && let Some((id, written)) =
                        verified_hierarchy_omissions.remove_entry(&identity.record_id)
                    && !written.is_empty()
                {
                    evidence.hierarchy_omissions.insert(id, written);
                }
            }
        }
        if !loss_report.exhaustive {
            evidence.source_method_losses.clear();
        }
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let completeness = if loss_report.exhaustive
            && initially_certifiable
            && !retried
            && loss_report.losses.is_empty()
        {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        ArtifactProduction {
            loss_report,
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: Some(AuthoredSemanticModelPack {
                extraction: Some(<brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_artifact(request.artifact_kind, artifact)),
schema_version: brokk_bifrost_semantic_model::analyzer::semantic_model::producer::required_schema_version(
                    brokk_bifrost_semantic_model::analyzer::semantic_model::model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION,
                    &shards,
                ),
                pack_id: request.pack_id.clone(),
                version: request.pack_version.clone(),
                producer: Producer {
                    name: "bifrost-jdk-source-zip".to_owned(),
                    version: super::jvm_pack_producer_version().to_owned(),
                },
                language: "java".to_owned(),
                ecosystem: request.ecosystem.clone(),
                compatibility: request.compatibility.clone(),
                provenance: request.provenance.clone(),
                license: request.license.clone(),
                completeness,
                safety: request.safety.clone(),
                // Every Source locator in these shards names a src.zip entry
                // this producer parsed, so the pack carries them all.
                carried_sources: carried_source_paths(&shards),
                cpp_portability: None,
                python_correspondence: None,
                rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
                shards,
            }),
            completeness,
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

pub fn detect_jdk_source_archive_layout(
    artifact: &brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact,
) -> Result<JdkSourceArchiveLayout, ProducerDiagnostic> {
    let directory_status = zip_directory_status_with_limits(
        artifact.bytes(),
        MAX_JDK_ARCHIVE_ENTRIES,
        MAX_JDK_CENTRAL_DIRECTORY_BYTES,
    );
    if directory_status != ZipDirectoryStatus::Valid {
        let exceeded = directory_status == ZipDirectoryStatus::Exceeded;
        return Err(ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            source_entry: None,
            code: if exceeded {
                "limit.archive_directory"
            } else {
                "jdk.archive.invalid"
            }
            .to_owned(),
            location: Some(artifact.path().to_string_lossy().into_owned()),
            declaration: None,
            message: if exceeded {
                "JDK ZIP central directory exceeds bounded entry or byte limits"
            } else {
                "artifact is not a readable JDK source ZIP"
            }
            .to_owned(),
        });
    }
    let mut archive =
        ZipArchive::new(Cursor::new(artifact.bytes())).map_err(|_| ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            source_entry: None,
            code: "jdk.archive.invalid".to_owned(),
            location: Some(artifact.path().to_string_lossy().into_owned()),
            declaration: None,
            message: "artifact is not a readable JDK source ZIP".to_owned(),
        })?;
    if !zip_directory_matches(
        artifact.bytes(),
        archive.central_directory_start(),
        archive.len(),
        MAX_JDK_ARCHIVE_ENTRIES,
        MAX_JDK_CENTRAL_DIRECTORY_BYTES,
    ) {
        return Err(ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            source_entry: None,
            code: "jdk.archive.directory_entries".to_owned(),
            location: Some(artifact.path().to_string_lossy().into_owned()),
            declaration: None,
            message:
                "JDK ZIP central-directory entry count could not be reconciled with decoded entries"
                    .to_owned(),
        });
    }
    let mut module_prefixed = false;
    let mut flat = false;
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let Ok(name) = entry.name() else {
            continue;
        };
        let Some(components) = archive_path_components(name.as_ref()) else {
            continue;
        };
        if components.len() == 1 && components[0] == "module-info.java" {
            flat = true;
        } else if components.len() == 2
            && components[1] == "module-info.java"
            && valid_module_name(components[0])
        {
            module_prefixed = true;
        }
    }
    if module_prefixed && flat {
        return Err(ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            source_entry: None,
            code: "jdk.layout.ambiguous".to_owned(),
            location: Some(artifact.path().to_string_lossy().into_owned()),
            declaration: None,
            message: "JDK source ZIP mixes flat and module-prefixed module descriptors".to_owned(),
        });
    }
    Ok(if module_prefixed {
        JdkSourceArchiveLayout::ModulePrefixed
    } else {
        JdkSourceArchiveLayout::Flat
    })
}

brokk_bifrost_semantic_model::implement_external_artifact_pack_producer!(
    JdkSourceArchivePackProducer,
    produce
);

struct JdkSourceEntry {
    archive_index: usize,
    module: String,
    source_path: String,
    package_name: String,
    type_names: Vec<String>,
    type_scopes: Vec<JavaSourceTypeScope>,
    source_graph: Option<SourceGraphFile>,
}

fn archive_path_components(entry_name: &str) -> Option<Vec<&str>> {
    let mut result = Vec::new();
    for component in Path::new(entry_name).components() {
        match component {
            Component::Normal(value) => result.push(value.to_str()?),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!result.is_empty()).then_some(result)
}

// Byte spans refer to the exact, pinned archive entry. Syntax is flattened in
// preorder so no tree-sitter nodes or source text survive the census.
struct SourceGraphFile {
    imports: Vec<SourceGraphImport>,
    declarations: Vec<SourceGraphDeclaration>,
    edges: Vec<SourceGraphEdge>,
    syntax: Vec<SourceGraphSyntax>,
    parameters: Vec<String>,
}

struct SourceHierarchyFile<'a> {
    syntax: &'a SourceGraphFile,
    node_base: u32,
    edge_base: u32,
}

struct SourceGraphImport {
    qualified: String,
    simple: String,
    qualifier_len: usize,
    is_static: bool,
    on_demand: bool,
}

struct SourceGraphDeclaration {
    name: (u32, u32),
    parent: Option<u32>,
    declared_visibility: Visibility,
    kind: SourceGraphDeclarationKind,
    has_written_superclass: bool,
    is_final: bool,
    type_parameters: std::ops::Range<u32>,
    type_parameters_complete: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceGraphDeclarationKind {
    Class,
    Interface,
    Enum,
    Record,
    Annotation,
}

struct SourceGraphEdge {
    owner: u32,
    syntax_root: u32,
    superclass: bool,
}

struct SourceGraphSyntax {
    span: (u32, u32),
    kind: &'static str,
    parent: Option<u32>,
    subtree_end: u32,
    wildcard_variance: u8,
    array_dimensions: u32,
    leaf_text: Option<String>,
}

/// A source occurrence and its file-local structural census coordinates.
struct SourceHierarchyNode<'a> {
    name: &'a str,
    module: &'a str,
    package: &'a str,
    file: u32,
    local: u32,
    parent: Option<u32>,
    is_static: bool,
    member_range: std::ops::Range<u32>,
    edge_range: std::ops::Range<u32>,
    implicit_parent: Option<u32>,
    implicit_complete: bool,
}

#[derive(Clone, Copy)]
enum SourceGraphEdgeTarget {
    Pending,
    Certified(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceConstructionOpen {
    None,
    Cycle,
    Other,
    CycleAndOther,
}

type SourceMemberCache = HashMap<(u32, u32, bool, bool), HashMap<String, SourceMemberLookup>>;

pub(super) struct SourceHierarchyGraph<'a> {
    modules: Vec<SourceModuleGraph>,
    readability: Vec<u8>,
    files: Vec<SourceHierarchyFile<'a>>,
    nodes: Vec<SourceHierarchyNode<'a>>,
    by_name: Vec<u32>,
    members: Vec<u32>,
    targets: Vec<SourceGraphEdgeTarget>,
    lookup_scratch_bytes: usize,
    member_cache: std::cell::RefCell<SourceMemberCache>,
    header_owner: std::cell::Cell<Option<u32>>,
    import_context: std::cell::Cell<bool>,
    protected_proofs: std::cell::RefCell<Vec<Vec<u32>>>,
    protected_pending: std::cell::RefCell<Vec<u32>>,
    protected_proof_inconsistent: std::cell::Cell<bool>,
    // None during the monotone construction; Some is the frozen cycle closure.
    cycle_affected: Option<Vec<u8>>,
    construction_open: std::cell::Cell<SourceConstructionOpen>,
    budget: std::cell::RefCell<SourceGraphBudget>,
    cancellation: Option<&'a CancellationToken>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SourceAccessibleType {
    declaration: u32,
    requester: u32,
}

pub(super) struct SourceHeaderGuard<'a> {
    slot: &'a std::cell::Cell<Option<u32>>,
    previous: Option<u32>,
}

struct SourceImportGuard<'a> {
    slot: &'a std::cell::Cell<bool>,
    previous: bool,
}

impl Drop for SourceImportGuard<'_> {
    fn drop(&mut self) {
        self.slot.set(self.previous);
    }
}

impl Drop for SourceHeaderGuard<'_> {
    fn drop(&mut self) {
        self.slot.set(self.previous);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SourceMemberLookup {
    Present(SourceAccessibleType),
    Absent,
    Ambiguous,
    Open,
}

pub(super) struct SourceMemberSearch {
    pub(super) lookup: SourceMemberLookup,
    pending: Vec<u32>,
    dependencies_complete: bool,
}

#[derive(Clone, Copy)]
struct SourceMemberWalkNode {
    owner: u32,
    package_path_intact: bool,
    depth: usize,
}

// Rust's hash table stores at most seven entries per eight buckets; reserve
// the next bucket allocation and its control bytes before inserting.
fn source_hash_growth_bytes<T>(len: usize) -> Option<usize> {
    let entries = len.checked_add(1)?;
    let buckets = entries
        .checked_mul(8)?
        .checked_add(6)?
        .checked_div(7)?
        .max(4)
        .checked_next_power_of_two()?;
    buckets
        .checked_mul(std::mem::size_of::<T>().checked_add(1)?)?
        .checked_add(16 + std::mem::align_of::<T>())
}

struct SourceMemberWalk<'g, 'a> {
    graph: &'g SourceHierarchyGraph<'a>,
    scope: SourceAccessibleType,
    name: &'g str,
    pending: std::cell::RefCell<Vec<u32>>,
    dependencies_complete: std::cell::Cell<bool>,
    issued: std::cell::Cell<usize>,
}

struct ProtectedClosureWalk<'g, 'a> {
    walk: SourceMemberWalk<'g, 'a>,
    target: u32,
    found: std::cell::Cell<bool>,
    closure: std::cell::RefCell<Vec<u32>>,
}

#[cfg(test)]
thread_local! { static FORCE_PROTECTED_PROOF_INCONSISTENCY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

impl SourceHierarchyGraph<'_> {
    pub(super) fn begin_source_lookup(&self) {
        self.budget.borrow_mut().begin_lookup();
    }

    pub(super) fn end_source_lookup(&self) -> bool {
        self.budget.borrow_mut().end_lookup()
    }

    pub(super) fn visit_source_lookup(&self) -> bool {
        self.budget.borrow_mut().visit()
    }

    pub(super) fn reserve_source_lookup_scratch(&self, requested: usize) -> bool {
        let mut budget = self.budget.borrow_mut();
        if budget.exhausted || budget.lookup_limited {
            return false;
        }
        let needed = requested.saturating_sub(self.lookup_scratch_bytes);
        if needed <= budget.lookup_scratch_extra {
            return true;
        }
        let growth = needed - budget.lookup_scratch_extra;
        if !budget.charge(growth, 0, 0, 0) {
            return false;
        }
        budget.lookup_scratch_extra = needed;
        true
    }

    pub(super) fn declaration_id(&self, name: &str) -> Result<Option<u32>, ()> {
        if !self.budget.borrow_mut().index_lookup() {
            return Err(());
        }
        Ok(self
            .by_name
            .binary_search_by(|id| self.nodes[*id as usize].name.cmp(name))
            .ok()
            .map(|index| self.by_name[index]))
    }

    pub(super) fn certified_implicit_parent(&self, owner: &str) -> Option<&str> {
        let id = self.declaration_id(owner).ok()??;
        let node = &self.nodes[id as usize];
        if !node.implicit_complete || self.is_cycle_affected(id) {
            return None;
        }
        Some(self.nodes[node.implicit_parent? as usize].name)
    }

    pub(super) fn certified_header_target(
        &self,
        owner: &str,
        start: usize,
        end: usize,
    ) -> Option<&str> {
        let owner = self.declaration_id(owner).ok()??;
        let node = &self.nodes[owner as usize];
        let file = &self.files[node.file as usize];
        let span = (u32::try_from(start).ok()?, u32::try_from(end).ok()?);
        // The census emits each owner's header edges in source order. Search
        // their syntax spans directly instead of rescanning from the first
        // edge for every supertype emitted by the source projection.
        let mut low = node.edge_range.start;
        let mut high = node.edge_range.end;
        while low < high {
            if !self.budget.borrow_mut().visit() {
                return None;
            }
            let edge = low + (high - low) / 2;
            let local = edge.checked_sub(file.edge_base)?;
            let root = file.syntax.edges[local as usize].syntax_root;
            match file.syntax.syntax[root as usize].span.cmp(&span) {
                std::cmp::Ordering::Less => low = edge + 1,
                std::cmp::Ordering::Greater => high = edge,
                std::cmp::Ordering::Equal => {
                    return match self.targets[edge as usize] {
                        SourceGraphEdgeTarget::Certified(target) => {
                            Some(self.nodes[target as usize].name)
                        }
                        SourceGraphEdgeTarget::Pending => None,
                    };
                }
            }
        }
        None
    }

    pub(super) fn type_parameters(&self, id: u32) -> Option<&[String]> {
        let declaration = self.declaration(id);
        if !declaration.type_parameters_complete {
            return None;
        }
        let node = &self.nodes[id as usize];
        let parameters = &self.files[node.file as usize].syntax.parameters;
        Some(
            &parameters[declaration.type_parameters.start as usize
                ..declaration.type_parameters.end as usize],
        )
    }

    pub(super) fn is_static(&self, id: u32) -> bool {
        self.nodes[id as usize].is_static
    }

    pub(super) fn enter_source_header(&self, owner: Option<u32>) -> SourceHeaderGuard<'_> {
        SourceHeaderGuard {
            slot: &self.header_owner,
            previous: self.header_owner.replace(owner),
        }
    }

    fn enter_source_import(&self) -> SourceImportGuard<'_> {
        SourceImportGuard {
            slot: &self.import_context,
            previous: self.import_context.replace(true),
        }
    }

    pub(super) fn name_of_type(&self, ty: SourceAccessibleType) -> &str {
        self.nodes[ty.declaration as usize].name
    }

    pub(super) fn named_type(&self, name: &str, requester: u32) -> SourceMemberLookup {
        let id = match self.declaration_id(name) {
            Ok(Some(id)) => id,
            Ok(None) => return SourceMemberLookup::Absent,
            Err(()) => return SourceMemberLookup::Open,
        };
        match self.canonical_accessible_type(id, requester) {
            Some(ty) => SourceMemberLookup::Present(ty),
            None => SourceMemberLookup::Open,
        }
    }

    fn declaration(&self, id: u32) -> &SourceGraphDeclaration {
        let node = &self.nodes[id as usize];
        &self.files[node.file as usize].syntax.declarations[node.local as usize]
    }

    fn direct_member_id(&self, owner: u32, name: &str) -> Result<Option<u32>, ()> {
        let owner_node = &self.nodes[owner as usize];
        let members = &self.members
            [owner_node.member_range.start as usize..owner_node.member_range.end as usize];
        if !self.budget.borrow_mut().index_lookup() {
            return Err(());
        }
        let candidate = members.binary_search_by(|id| {
            let nested = self.nodes[*id as usize]
                .name
                .strip_prefix(owner_node.name)
                .and_then(|suffix| suffix.strip_prefix('.'))
                .expect("direct member has its owner's structural prefix");
            nested.cmp(name)
        });
        Ok(candidate.ok().map(|index| members[index]))
    }

    fn same_package(&self, left: u32, right: u32) -> bool {
        let left = &self.nodes[left as usize];
        let right = &self.nodes[right as usize];
        left.module == right.module && left.package == right.package
    }

    fn protected_access(&self, member: u32, requester: u32) -> Result<bool, ()> {
        if self.same_package(member, requester) {
            return Ok(true);
        }
        if self.import_context.get() {
            return Ok(false);
        }
        let declaring = self.nodes[member as usize].parent.ok_or(())?;
        let mut candidate = if self.header_owner.get() == Some(requester) {
            self.nodes[requester as usize].parent
        } else {
            Some(requester)
        };
        let mut open = false;
        while let Some(owner) = candidate {
            let walk = ProtectedClosureWalk {
                walk: SourceMemberWalk {
                    graph: self,
                    scope: SourceAccessibleType {
                        declaration: owner,
                        requester,
                    },
                    name: "",
                    pending: std::cell::RefCell::new(Vec::new()),
                    dependencies_complete: std::cell::Cell::new(true),
                    issued: std::cell::Cell::new(0),
                },
                target: declaring,
                found: std::cell::Cell::new(false),
                closure: std::cell::RefCell::new(Vec::new()),
            };
            // A fully certified direct-supertype closure cannot gain edges later,
            // so subsequent certification cannot introduce a cycle in it.
            let limit = self.budget.borrow().limits.visits_per_lookup;
            let policy = if self.cycle_affected.is_some() {
                MemberTypeCyclePolicy::Ignore
            } else {
                MemberTypeCyclePolicy::Open
            };
            let result = inherited_member_types(&walk, vec![(owner, 0)], limit, policy);
            let found = walk.found.get();
            let closure = walk.closure.into_inner();
            if result.is_err() {
                if self.cycle_affected.is_none() {
                    let mut pending = self.protected_pending.borrow_mut();
                    for edge in walk.walk.pending.into_inner() {
                        if !reserve_graph_slots(
                            &mut pending,
                            std::mem::size_of::<u32>(),
                            &mut self.budget.borrow_mut(),
                        ) {
                            return Err(());
                        }
                        pending.push(edge);
                    }
                }
                self.budget
                    .borrow_mut()
                    .release_scratch(closure.capacity() * std::mem::size_of::<u32>() * 2);
                open = true;
                candidate = self.nodes[owner as usize].parent;
                continue;
            }
            if found && self.cycle_affected.is_none() {
                let mut proofs = self.protected_proofs.borrow_mut();
                if !reserve_graph_slots(
                    &mut proofs,
                    std::mem::size_of::<Vec<u32>>(),
                    &mut self.budget.borrow_mut(),
                ) {
                    return Err(());
                }
                proofs.push(closure);
            } else {
                self.budget
                    .borrow_mut()
                    .release_scratch(closure.capacity() * std::mem::size_of::<u32>() * 2);
            }
            if found {
                return Ok(true);
            }
            candidate = self.nodes[owner as usize].parent;
        }
        if open { Err(()) } else { Ok(false) }
    }

    fn enclosing_type(&self, inner: u32, outer: u32) -> Result<bool, ()> {
        let mut current = Some(inner);
        let depth_limit = self.budget.borrow().limits.depth;
        for _ in 0..=depth_limit {
            let Some(id) = current else {
                return Ok(false);
            };
            if !self.budget.borrow_mut().visit() {
                return Err(());
            }
            if id == outer {
                return Ok(true);
            }
            current = self.nodes[id as usize].parent;
        }
        Err(())
    }

    fn top_level(&self, mut id: u32) -> Result<u32, ()> {
        let depth_limit = self.budget.borrow().limits.depth;
        for _ in 0..=depth_limit {
            if !self.budget.borrow_mut().visit() {
                return Err(());
            }
            match self.nodes[id as usize].parent {
                Some(parent) => id = parent,
                None => return Ok(id),
            }
        }
        Err(())
    }

    /// The initial lexical scope must really enclose the requesting type.
    pub(super) fn lexical_scope(&self, requester: u32, scope: u32) -> Option<SourceAccessibleType> {
        self.enclosing_type(requester, scope)
            .ok()?
            .then_some(SourceAccessibleType {
                declaration: scope,
                requester,
            })
    }

    /// Prove a canonical spelling's access, including its enclosing chain.
    /// Members reached through inheritance receive their witness from the
    /// lookup itself and must not be rechecked through their hidden owner.
    fn canonical_accessible_type(
        &self,
        declaration: u32,
        requester: u32,
    ) -> Option<SourceAccessibleType> {
        let same_nest = self.top_level(declaration).ok()? == self.top_level(requester).ok()?;
        let request = &self.nodes[requester as usize];
        let mut current = Some(declaration);
        let depth_limit = self.budget.borrow().limits.depth;
        for _ in 0..=depth_limit {
            let Some(id) = current else {
                return Some(SourceAccessibleType {
                    declaration,
                    requester,
                });
            };
            if !self.budget.borrow_mut().visit() {
                return None;
            }
            let node = &self.nodes[id as usize];
            match self.declaration(id).declared_visibility {
                Visibility::Public => {}
                Visibility::Protected
                    if same_nest || self.protected_access(id, requester).ok()? => {}
                Visibility::Package if self.same_package(id, requester) => {}
                Visibility::Private if same_nest => {}
                _ => return None,
            }
            let visible = source_module_exports_to(
                &self.modules,
                &self.readability,
                request.module,
                node.module,
                node.package,
                &mut self.budget.borrow_mut(),
            )?;
            if !visible {
                return None;
            }
            current = node.parent;
        }
        None
    }

    pub(super) fn declared_member(
        &self,
        scope: SourceAccessibleType,
        name: &str,
    ) -> SourceMemberLookup {
        let member = match self.direct_member_id(scope.declaration, name) {
            Ok(Some(member)) => member,
            Ok(None) => return SourceMemberLookup::Absent,
            Err(()) => return SourceMemberLookup::Open,
        };
        let same_nest = match (
            self.top_level(scope.declaration),
            self.top_level(scope.requester),
        ) {
            (Ok(left), Ok(right)) => left == right,
            _ => return SourceMemberLookup::Open,
        };
        let accessible = match self.declaration(member).declared_visibility {
            Visibility::Public => true,
            Visibility::Protected => {
                same_nest
                    || self
                        .protected_access(member, scope.requester)
                        .unwrap_or(false)
            }
            Visibility::Package => self.same_package(member, scope.requester),
            Visibility::Private => same_nest,
            _ => false,
        };
        if accessible {
            SourceMemberLookup::Present(SourceAccessibleType {
                declaration: member,
                requester: scope.requester,
            })
        } else {
            SourceMemberLookup::Open
        }
    }

    pub(super) fn is_cycle_affected(&self, owner: u32) -> bool {
        self.cycle_affected
            .as_ref()
            .is_some_and(|affected| affected[owner as usize] != 0)
    }

    pub(super) fn inherited_member(
        &self,
        scope: SourceAccessibleType,
        name: &str,
    ) -> SourceMemberSearch {
        let key = (
            scope.declaration,
            scope.requester,
            self.header_owner.get() == Some(scope.requester),
            self.import_context.get(),
        );
        if self.is_cycle_affected(scope.declaration) {
            return SourceMemberSearch {
                lookup: SourceMemberLookup::Open,
                pending: Vec::new(),
                dependencies_complete: false,
            };
        }
        if !self.budget.borrow_mut().visit() {
            return SourceMemberSearch {
                lookup: SourceMemberLookup::Open,
                pending: Vec::new(),
                dependencies_complete: false,
            };
        }
        if let Some(lookup) = self
            .member_cache
            .borrow()
            .get(&key)
            .and_then(|entries| entries.get(name))
            .copied()
        {
            return SourceMemberSearch {
                lookup,
                pending: Vec::new(),
                dependencies_complete: true,
            };
        }
        let walk = SourceMemberWalk {
            graph: self,
            scope,
            name,
            pending: std::cell::RefCell::new(Vec::new()),
            dependencies_complete: std::cell::Cell::new(true),
            issued: std::cell::Cell::new(0),
        };
        let start = SourceMemberWalkNode {
            owner: scope.declaration,
            package_path_intact: true,
            depth: 0,
        };
        let mut roots = Vec::new();
        let visit_limit = self.budget.borrow().limits.visits_per_lookup;
        let result = walk
            .parents(start.owner, &mut |parent| {
                let from = &self.nodes[start.owner as usize];
                let to = &self.nodes[parent as usize];
                roots.push(SourceMemberWalkNode {
                    owner: parent,
                    package_path_intact: from.module == to.module && from.package == to.package,
                    depth: 1,
                });
            })
            .and_then(|()| {
                inherited_member_types(
                    &walk,
                    roots,
                    visit_limit,
                    if self.cycle_affected.is_some() {
                        MemberTypeCyclePolicy::Ignore
                    } else {
                        MemberTypeCyclePolicy::Open
                    },
                )
            });
        let lookup = match result {
            Ok(found) if found.is_empty() => SourceMemberLookup::Absent,
            Ok(found) if found.len() == 1 => SourceMemberLookup::Present(SourceAccessibleType {
                declaration: found[0],
                requester: scope.requester,
            }),
            Ok(_) => SourceMemberLookup::Ambiguous,
            Err(()) => SourceMemberLookup::Open,
        };
        let mut answer = SourceMemberSearch {
            lookup,
            pending: walk.pending.into_inner(),
            dependencies_complete: walk.dependencies_complete.get(),
        };
        if !matches!(lookup, SourceMemberLookup::Open) {
            // Closed results are monotone: all traversed edges are certified,
            // so resolving a different pending edge cannot change this search.
            let mut cache = self.member_cache.borrow_mut();
            let new_group = !cache.contains_key(&key);
            let outer_bytes = if new_group && cache.len() == cache.capacity() {
                source_hash_growth_bytes::<(
                    (u32, u32, bool, bool),
                    HashMap<String, SourceMemberLookup>,
                )>(cache.len())
            } else {
                Some(0)
            };
            let inner = cache.get(&key);
            let inner_bytes = if inner.is_none_or(|inner| inner.len() == inner.capacity()) {
                source_hash_growth_bytes::<(String, SourceMemberLookup)>(
                    inner.map_or(0, HashMap::len),
                )
            } else {
                Some(0)
            };
            let bytes = outer_bytes
                .and_then(|outer| inner_bytes.and_then(|inner| outer.checked_add(inner)))
                .and_then(|n| n.checked_add(name.len()));
            if bytes.is_none_or(|bytes| !self.budget.borrow_mut().charge(bytes, 0, 0, 0)) {
                answer.lookup = SourceMemberLookup::Open;
                answer.dependencies_complete = false;
                return answer;
            }
            cache
                .entry(key)
                .or_default()
                .insert(name.to_owned(), lookup);
        }
        answer
    }

    /// Complete member-type lookup for a scope whose accessibility is proven.
    pub(super) fn lookup_member(
        &self,
        scope: SourceAccessibleType,
        name: &str,
    ) -> SourceMemberLookup {
        if self.is_cycle_affected(scope.declaration) {
            return SourceMemberLookup::Open;
        }
        match self.declared_member(scope, name) {
            SourceMemberLookup::Absent => self.inherited_member(scope, name).lookup,
            other => other,
        }
    }
}

impl SourceMemberWalk<'_, '_> {
    fn issue(&self) -> Result<(), ()> {
        let next = self.issued.get().checked_add(1).ok_or(())?;
        let visit_limit = self.graph.budget.borrow().limits.visits_per_lookup;
        if next > visit_limit || !self.graph.budget.borrow_mut().visit() {
            self.dependencies_complete.set(false);
            return Err(());
        }
        self.issued.set(next);
        Ok(())
    }

    fn parents(&self, owner: u32, push: &mut dyn FnMut(u32)) -> Result<(), ()> {
        if self.graph.is_cycle_affected(owner) {
            self.dependencies_complete.set(false);
            return Err(());
        }
        let node = &self.graph.nodes[owner as usize];
        if !node.implicit_complete {
            self.dependencies_complete.set(false);
            return Err(());
        }
        let mut open = false;
        for edge in node.edge_range.clone() {
            self.issue()?;
            if matches!(
                self.graph.targets[edge as usize],
                SourceGraphEdgeTarget::Pending
            ) {
                self.pending.borrow_mut().push(edge);
                open = true;
            }
        }
        if open {
            return Err(());
        }
        for edge in node.edge_range.clone() {
            if let SourceGraphEdgeTarget::Certified(parent) = self.graph.targets[edge as usize] {
                push(parent);
            }
        }
        if let Some(parent) = node.implicit_parent {
            self.issue()?;
            push(parent);
        }
        Ok(())
    }
}

impl MemberTypeGraph for ProtectedClosureWalk<'_, '_> {
    type Node = (u32, usize);
    type VisitKey = u32;
    type ActiveKey = u32;
    type Member = u32;
    fn visit_key(&self, node: &Self::Node) -> u32 {
        node.0
    }
    fn active_key(&self, node: &Self::Node) -> u32 {
        node.0
    }
    fn direct_member(&self, node: &Self::Node) -> Result<DirectMemberType<u32>, ()> {
        if node.1 > self.walk.graph.budget.borrow().limits.depth {
            return Err(());
        }
        self.walk.issue()?;
        let mut closure = self.closure.borrow_mut();
        if !reserve_graph_slots(
            &mut closure,
            std::mem::size_of::<u32>(),
            &mut self.walk.graph.budget.borrow_mut(),
        ) {
            return Err(());
        }
        closure.push(node.0);
        if node.0 == self.target {
            self.found.set(true);
        }
        Ok(DirectMemberType::Absent)
    }
    fn push_direct_supertypes(
        &self,
        node: &Self::Node,
        push: &mut dyn FnMut(Self::Node),
    ) -> Result<(), ()> {
        self.walk.parents(node.0, &mut |parent| {
            push((parent, node.1.saturating_add(1)))
        })
    }
    fn push_cycle_supertypes(&self, node: &u32, push: &mut dyn FnMut(u32)) -> Result<(), ()> {
        self.walk.parents(*node, push)
    }
    fn same_member(&self, a: &u32, b: &u32) -> bool {
        a == b
    }
    fn charge_open_visit(&self) -> bool {
        self.walk.issue().is_ok()
    }
    fn open_depth_limit(&self) -> usize {
        self.walk.graph.budget.borrow().limits.depth
    }
    fn cancelled(&self) -> bool {
        self.walk.cancelled()
    }
    fn record_open(&self, reason: MemberTypeWalkOpen) {
        self.walk.record_open(reason);
    }
}

impl MemberTypeGraph for SourceMemberWalk<'_, '_> {
    type Node = SourceMemberWalkNode;
    type VisitKey = (u32, bool);
    type ActiveKey = u32;
    type Member = u32;

    fn visit_key(&self, node: &Self::Node) -> Self::VisitKey {
        (node.owner, node.package_path_intact)
    }
    fn active_key(&self, node: &Self::Node) -> Self::ActiveKey {
        node.owner
    }
    fn direct_member(&self, node: &Self::Node) -> Result<DirectMemberType<Self::Member>, ()> {
        if self.graph.cycle_affected.is_some() {
            if node.depth > self.graph.budget.borrow().limits.depth {
                return Err(());
            }
            self.issue()?;
        }
        let Some(member) = self.graph.direct_member_id(node.owner, self.name)? else {
            return Ok(DirectMemberType::Absent);
        };
        let visibility = self.graph.declaration(member).declared_visibility;
        let inherited = match visibility {
            Visibility::Private => false,
            Visibility::Package => {
                node.package_path_intact && self.graph.same_package(member, self.scope.requester)
            }
            Visibility::Public => true,
            Visibility::Protected
                if self.graph.protected_access(member, self.scope.requester)? =>
            {
                true
            }
            Visibility::Protected => {
                self.dependencies_complete.set(false);
                return Err(());
            }
            _ => {
                self.dependencies_complete.set(false);
                return Err(());
            }
        };
        Ok(DirectMemberType::Declared(inherited.then_some(member)))
    }
    fn push_direct_supertypes(
        &self,
        node: &Self::Node,
        push: &mut dyn FnMut(Self::Node),
    ) -> Result<(), ()> {
        self.parents(node.owner, &mut |parent| {
            let from = &self.graph.nodes[node.owner as usize];
            let to = &self.graph.nodes[parent as usize];
            push(SourceMemberWalkNode {
                owner: parent,
                package_path_intact: node.package_path_intact
                    && from.module == to.module
                    && from.package == to.package,
                depth: node.depth.saturating_add(1),
            });
        })
    }
    fn push_cycle_supertypes(&self, owner: &u32, push: &mut dyn FnMut(u32)) -> Result<(), ()> {
        if self.graph.direct_member_id(*owner, self.name)?.is_some() {
            return Ok(());
        }
        self.parents(*owner, push)
    }
    fn same_member(&self, left: &u32, right: &u32) -> bool {
        left == right
    }
    fn cancelled(&self) -> bool {
        self.graph
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
    }
    fn charge_open_visit(&self) -> bool {
        self.issue().is_ok()
    }
    fn open_depth_limit(&self) -> usize {
        self.graph.budget.borrow().limits.depth
    }
    fn record_open(&self, reason: MemberTypeWalkOpen) {
        let old = self.graph.construction_open.get();
        let cycle = reason == MemberTypeWalkOpen::Cycle;
        let next = match (old, cycle) {
            (SourceConstructionOpen::None, true) | (SourceConstructionOpen::Cycle, true) => {
                SourceConstructionOpen::Cycle
            }
            (SourceConstructionOpen::None, false) | (SourceConstructionOpen::Other, false) => {
                SourceConstructionOpen::Other
            }
            _ => SourceConstructionOpen::CycleAndOther,
        };
        self.graph.construction_open.set(next);
    }
}

enum SourceGraphEvent<'a> {
    Import(tree_sitter::Node<'a>),
    Declaration(tree_sitter::Node<'a>, Option<u32>, bool),
    Edge(u32, u32, bool),
    Syntax(tree_sitter::Node<'a>, Option<u32>),
    SyntaxEnd(u32),
    ChildVisit,
}

fn walk_source_graph<'a>(
    root: tree_sitter::Node<'a>,
    depth_limit: usize,
    cancellation: Option<&CancellationToken>,
    body_only_recovery: bool,
    mut emit: impl FnMut(SourceGraphEvent<'a>) -> Option<()>,
) -> Option<()> {
    if declaration_has_recovered_syntax(root, body_only_recovery) {
        return None;
    }
    for child in named_children_iter(root) {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if child.kind() == "import_declaration" {
            emit(SourceGraphEvent::Import(child))?;
        }
    }
    let mut declarations = named_children_iter(root)
        .filter(|node| source_type_kind(node.kind()).is_some())
        .map(|node| (node, None, false, 0usize))
        .collect::<Vec<_>>();
    declarations.reverse();
    let mut next_declaration = 0u32;
    let mut next_syntax = 0u32;
    while let Some((node, parent, parent_interface, depth)) = declarations.pop() {
        if depth > depth_limit || cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let owner = next_declaration;
        next_declaration = next_declaration.checked_add(1)?;
        emit(SourceGraphEvent::Declaration(
            node,
            parent,
            parent_interface,
        ))?;
        let mut containers = Vec::new();
        for field in ["superclass", "interfaces"] {
            if let Some(container) = node.child_by_field_name(field) {
                containers.push((container, field == "superclass"));
            }
        }
        containers.extend(
            named_children_iter(node)
                .filter(|child| child.kind() == "extends_interfaces")
                .map(|node| (node, false)),
        );
        for (container, superclass) in containers {
            for candidate in hierarchy_type_nodes(container)? {
                emit(SourceGraphEvent::Edge(owner, next_syntax, superclass))?;
                enum SyntaxFrame<'a> {
                    Enter(tree_sitter::Node<'a>, Option<u32>, usize),
                    Exit(u32),
                    Children(
                        brokk_bifrost_core::analyzer::tree_walk::NamedChildren<'a>,
                        u32,
                        usize,
                    ),
                }
                let mut pending = vec![SyntaxFrame::Enter(candidate, None, 0)];
                while let Some(frame) = pending.pop() {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return None;
                    }
                    let (part, parent_syntax, syntax_depth) = match frame {
                        SyntaxFrame::Exit(id) => {
                            emit(SourceGraphEvent::SyntaxEnd(id))?;
                            continue;
                        }
                        SyntaxFrame::Children(mut children, parent, depth) => {
                            if let Some(child) = children.next() {
                                emit(SourceGraphEvent::ChildVisit)?;
                                pending.push(SyntaxFrame::Children(children, parent, depth));
                                pending.push(SyntaxFrame::Enter(child, Some(parent), depth));
                            }
                            continue;
                        }
                        SyntaxFrame::Enter(part, parent, depth) => (part, parent, depth),
                    };
                    if syntax_depth > depth_limit {
                        return None;
                    }
                    let syntax_id = next_syntax;
                    next_syntax = next_syntax.checked_add(1)?;
                    emit(SourceGraphEvent::Syntax(part, parent_syntax))?;
                    pending.push(SyntaxFrame::Exit(syntax_id));
                    pending.push(SyntaxFrame::Children(
                        named_children_iter(part),
                        syntax_id,
                        syntax_depth.saturating_add(1),
                    ));
                }
            }
        }
        let is_interface = matches!(
            node.kind(),
            "interface_declaration" | "annotation_type_declaration"
        );
        let body = node.child_by_field_name("body")?;
        for child in class_like_body_children_rev(body) {
            if source_type_kind(child.kind()).is_some() {
                declarations.push((child, Some(owner), is_interface, depth.saturating_add(1)));
            }
        }
    }
    Some(())
}

#[cfg(test)]
fn source_graph_file(
    source: &str,
    budget: &mut SourceGraphBudget,
    cancellation: Option<&CancellationToken>,
) -> Option<SourceGraphFile> {
    let tree = parse_tree(source)?;
    let recovery = source_body_recovery(tree.root_node(), cancellation);
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    source_graph_file_from_root(tree.root_node(), source, budget, cancellation, recovery)
}

fn source_graph_file_from_root(
    root: tree_sitter::Node<'_>,
    source: &str,
    budget: &mut SourceGraphBudget,
    cancellation: Option<&CancellationToken>,
    body_only_recovery: bool,
) -> Option<SourceGraphFile> {
    let mut counts = [0usize; 5];
    let mut text_bytes = 0usize;
    let mut max_parameters = 0usize;
    walk_source_graph(
        root,
        budget.limits.depth,
        cancellation,
        body_only_recovery,
        |event| {
            if !budget.construction_visit() {
                return None;
            }
            let index = match event {
                SourceGraphEvent::Import(node) => {
                    let name = named_children_iter(node)
                        .find(|child| matches!(child.kind(), "identifier" | "scoped_identifier"))?;
                    let parts = java_type_name_components(name, source)?;
                    let qualified = parts
                        .iter()
                        .try_fold(parts.len().saturating_sub(1), |length, part| {
                            length.checked_add(part.len())
                        })?;
                    let simple = parts.last()?.len();
                    text_bytes = text_bytes.checked_add(qualified)?.checked_add(simple)?;
                    0
                }
                SourceGraphEvent::Declaration(node, ..) => {
                    let parameters = source_type_parameters(node, source);
                    max_parameters = max_parameters.max(parameters.len());
                    for parameter in parameters {
                        counts[4] = counts[4].checked_add(1)?;
                        text_bytes = text_bytes.checked_add(parameter.len())?;
                    }
                    1
                }
                SourceGraphEvent::Edge(..) => 2,
                SourceGraphEvent::SyntaxEnd(_) | SourceGraphEvent::ChildVisit => return Some(()),
                SourceGraphEvent::Syntax(node, ..) => {
                    if source_graph_syntax_has_leaf_text(node) {
                        text_bytes = text_bytes
                            .checked_add(node.end_byte().checked_sub(node.start_byte())?)?;
                    }
                    3
                }
            };
            counts[index] = counts[index].checked_add(1)?;
            Some(())
        },
    )?;
    let [imports, declarations, edges, syntax, parameters] = counts;
    let parameter_scratch = max_parameters.checked_mul(4 * (std::mem::size_of::<&str>() + 1))?;
    let bytes = imports
        .checked_mul(std::mem::size_of::<SourceGraphImport>())?
        .checked_add(declarations.checked_mul(std::mem::size_of::<SourceGraphDeclaration>())?)?
        .checked_add(edges.checked_mul(std::mem::size_of::<SourceGraphEdge>())?)?
        .checked_add(syntax.checked_mul(std::mem::size_of::<SourceGraphSyntax>())?)?
        .checked_add(parameters.checked_mul(std::mem::size_of::<String>())?)?
        .checked_add(max_parameters.checked_mul(2 * (std::mem::size_of::<&str>() + 1))?)?
        .checked_add(text_bytes)?
        .checked_mul(2)?;
    if !budget.charge(bytes, declarations, edges, imports) {
        return None;
    }
    let mut result = SourceGraphFile {
        imports: Vec::with_capacity(imports),
        declarations: Vec::with_capacity(declarations),
        edges: Vec::with_capacity(edges),
        syntax: Vec::with_capacity(syntax),
        parameters: Vec::with_capacity(parameters),
    };
    let span = |node: tree_sitter::Node<'_>| {
        Some((
            u32::try_from(node.start_byte()).ok()?,
            u32::try_from(node.end_byte()).ok()?,
        ))
    };
    walk_source_graph(
        root,
        budget.limits.depth,
        cancellation,
        body_only_recovery,
        |event| {
            if !budget.construction_visit() {
                return None;
            }
            match event {
                SourceGraphEvent::ChildVisit => {}
                SourceGraphEvent::Import(node) => {
                    let name = named_children_iter(node)
                        .find(|child| matches!(child.kind(), "identifier" | "scoped_identifier"))?;
                    let is_static = (0..node.child_count())
                        .filter_map(|i| node.child(i))
                        .any(|child| child.kind() == "static");
                    let on_demand =
                        named_children_iter(node).any(|child| child.kind() == "asterisk");
                    let parts = java_type_name_components(name, source)?;
                    let simple = parts.last()?.clone();
                    let qualifier_len = parts
                        .iter()
                        .take(parts.len().saturating_sub(1))
                        .try_fold(0usize, |length, part| length.checked_add(part.len() + 1))?
                        .saturating_sub(1);
                    result.imports.push(SourceGraphImport {
                        qualifier_len,
                        qualified: parts.join("."),
                        simple,
                        is_static,
                        on_demand,
                    });
                }
                SourceGraphEvent::Declaration(node, parent, parent_interface) => {
                    let default = if parent_interface {
                        Visibility::Public
                    } else {
                        Visibility::Package
                    };
                    let parameter_start = u32::try_from(result.parameters.len()).ok()?;
                    let parameters = source_type_parameters(node, source);
                    if !budget.charge_construction_work(parameters.len()) {
                        return None;
                    }
                    let mut unique =
                        HashSet::with_capacity_and_hasher(parameters.len(), Default::default());
                    let parameters_complete = source_type_parameters_complete(node, source)
                        && parameters
                            .iter()
                            .all(|parameter| unique.insert(parameter.as_str()));
                    result.parameters.extend(parameters);
                    let parameter_end = u32::try_from(result.parameters.len()).ok()?;
                    result.declarations.push(SourceGraphDeclaration {
                        name: span(node.child_by_field_name("name")?)?,
                        parent,
                        declared_visibility: source_visibility(node, default),
                        kind: match node.kind() {
                            "class_declaration" => SourceGraphDeclarationKind::Class,
                            "interface_declaration" => SourceGraphDeclarationKind::Interface,
                            "enum_declaration" => SourceGraphDeclarationKind::Enum,
                            "record_declaration" => SourceGraphDeclarationKind::Record,
                            "annotation_type_declaration" => SourceGraphDeclarationKind::Annotation,
                            _ => unreachable!("source graph declaration kind"),
                        },
                        has_written_superclass: node.child_by_field_name("superclass").is_some(),
                        is_final: brokk_bifrost_jvm::java::declarations::java_modifier_keywords(
                            node,
                        )
                        .any(|modifier| modifier == "final"),
                        type_parameters: parameter_start..parameter_end,
                        type_parameters_complete: parameters_complete,
                    });
                }
                SourceGraphEvent::Edge(owner, syntax_root, superclass) => {
                    result.edges.push(SourceGraphEdge {
                        owner,
                        syntax_root,
                        superclass,
                    })
                }
                SourceGraphEvent::SyntaxEnd(id) => {
                    let end = u32::try_from(result.syntax.len()).ok()?;
                    result.syntax.get_mut(id as usize)?.subtree_end = end;
                }
                SourceGraphEvent::Syntax(node, parent) => {
                    let wildcard_variance = if node.kind() == "wildcard" {
                        (0..node.child_count())
                            .filter_map(|i| node.child(i))
                            .find_map(|child| match child.kind() {
                                "extends" => Some(1),
                                "super" => Some(2),
                                _ => None,
                            })
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    result.syntax.push(SourceGraphSyntax {
                        span: span(node)?,
                        kind: node.kind(),
                        parent,
                        subtree_end: 0,
                        wildcard_variance,
                        array_dimensions: if node.kind() == "dimensions" {
                            u32::try_from(super::java_array_dimension_count(node)).ok()?
                        } else {
                            0
                        },
                        leaf_text: if source_graph_syntax_has_leaf_text(node) {
                            Some(source.get(node.start_byte()..node.end_byte())?.to_owned())
                        } else {
                            None
                        },
                    });
                }
            }
            Some(())
        },
    )?;
    budget.release_scratch(parameter_scratch);
    Some(result)
}

fn source_graph_syntax_has_leaf_text(node: tree_sitter::Node<'_>) -> bool {
    node.named_child_count() == 0
        && matches!(
            node.kind(),
            "type_identifier"
                | "identifier"
                | "integral_type"
                | "floating_point_type"
                | "boolean_type"
                | "primitive_type"
        )
}

fn source_graph_matches_index(
    graph: &SourceGraphFile,
    scopes: &[JavaSourceTypeScope],
    package: &str,
    source: &str,
) -> bool {
    if graph.declarations.len() != scopes.len() {
        return false;
    }
    graph
        .declarations
        .iter()
        .zip(scopes)
        .all(|(declaration, scope)| {
            let Some(simple) = source.get(declaration.name.0 as usize..declaration.name.1 as usize)
            else {
                return false;
            };
            let mut expected = package.to_owned();
            for segment in scope
                .enclosing
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(simple))
            {
                if !expected.is_empty() {
                    expected.push('.');
                }
                expected.push_str(segment);
            }
            expected == scope.name
        })
}

/// Module evidence retained by the source graph. Empty export targets mean an
/// unqualified export; qualified exports retain every named target.
struct SourceModuleGraph {
    name: String,
    requires: Vec<SourceModuleRequirement>,
    exports: Vec<(String, Vec<String>)>,
}

#[derive(Debug, PartialEq, Eq)]
struct SourceModuleRequirement {
    name: String,
    transitive: bool,
}

#[derive(Clone, Copy)]
enum SourceBindingKind {
    Type(SourceAccessibleType),
    Parameter,
    Absent,
    Ambiguous,
    Open,
}

struct SourceBinding {
    kind: SourceBindingKind,
    dependencies: Vec<u32>,
    dependencies_complete: bool,
}

impl SourceBinding {
    fn closed(kind: SourceBindingKind) -> Self {
        Self {
            kind,
            dependencies: Vec::new(),
            dependencies_complete: true,
        }
    }
    fn open() -> Self {
        Self {
            kind: SourceBindingKind::Open,
            dependencies: Vec::new(),
            dependencies_complete: false,
        }
    }
}

struct SourceSyntaxChildren<'a> {
    syntax: &'a [SourceGraphSyntax],
    parent: u32,
    next: u32,
    end: u32,
}
impl Iterator for SourceSyntaxChildren<'_> {
    type Item = u32;
    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.end {
            return None;
        }
        let child = self.next;
        debug_assert_eq!(self.syntax[child as usize].parent, Some(self.parent));
        self.next = self.syntax[child as usize].subtree_end;
        Some(child)
    }
}

fn source_syntax_children(file: &SourceGraphFile, root: u32) -> SourceSyntaxChildren<'_> {
    let node = &file.syntax[root as usize];
    SourceSyntaxChildren {
        syntax: &file.syntax,
        parent: root,
        next: root + 1,
        end: node.subtree_end,
    }
}

impl SourceHierarchyGraph<'_> {
    fn binding_from_member(&self, result: SourceMemberLookup) -> SourceBinding {
        match result {
            SourceMemberLookup::Present(ty) => SourceBinding::closed(SourceBindingKind::Type(ty)),
            SourceMemberLookup::Absent => SourceBinding::closed(SourceBindingKind::Absent),
            SourceMemberLookup::Ambiguous => SourceBinding::closed(SourceBindingKind::Ambiguous),
            SourceMemberLookup::Open => SourceBinding::open(),
        }
    }

    /// Search header scopes from the immediately enclosing declaration out.
    /// The nested declaration's own parameters precede those member scopes.
    fn header_simple_binding(
        &self,
        owner: u32,
        name: &str,
        packages: &HashSet<String>,
    ) -> SourceBinding {
        let Some(parameters) = self.type_parameters(owner) else {
            return SourceBinding::open();
        };
        if parameters.iter().any(|parameter| parameter == name) {
            return SourceBinding::closed(SourceBindingKind::Parameter);
        }
        let mut crossing_static = self.nodes[owner as usize].is_static;
        let mut current = self.nodes[owner as usize].parent;
        while let Some(scope_id) = current {
            if !self.budget.borrow_mut().visit() {
                return SourceBinding::open();
            }
            let Some(scope) = self.lexical_scope(owner, scope_id) else {
                return SourceBinding::open();
            };
            match self.declared_member(scope, name) {
                SourceMemberLookup::Absent => {}
                other => return self.binding_from_member(other),
            }
            let inherited = self.inherited_member(scope, name);
            match inherited.lookup {
                SourceMemberLookup::Absent => {}
                SourceMemberLookup::Open => {
                    return SourceBinding {
                        kind: SourceBindingKind::Open,
                        dependencies: inherited.pending,
                        dependencies_complete: inherited.dependencies_complete,
                    };
                }
                other => return self.binding_from_member(other),
            }
            // In a nested type's header, member types of the enclosing type,
            // including inherited ones, precede its type parameters.
            let Some(parameters) = self.type_parameters(scope_id) else {
                return SourceBinding::open();
            };
            if parameters.iter().any(|parameter| parameter == name) {
                return if crossing_static {
                    SourceBinding::open()
                } else {
                    SourceBinding::closed(SourceBindingKind::Parameter)
                };
            }
            crossing_static |= self.nodes[scope_id as usize].is_static;
            current = self.nodes[scope_id as usize].parent;
        }
        self.import_simple_binding(owner, name, packages)
    }

    fn import_simple_binding(
        &self,
        owner: u32,
        name: &str,
        packages: &HashSet<String>,
    ) -> SourceBinding {
        let node = &self.nodes[owner as usize];
        let file = self.files[node.file as usize].syntax;
        let mut regular: Option<&str> = None;
        let mut static_name: Option<&SourceGraphImport> = None;
        for import in &file.imports {
            if !self.budget.borrow_mut().visit() {
                return SourceBinding::open();
            }
            if import.on_demand || import.simple != name {
                continue;
            }
            if import.is_static {
                if static_name.is_some_and(|old| old.qualified != import.qualified) {
                    return SourceBinding::open();
                }
                static_name = Some(import);
            } else if regular.is_some_and(|old| old != import.qualified) {
                return SourceBinding::closed(SourceBindingKind::Ambiguous);
            } else {
                regular = Some(&import.qualified);
            }
        }
        let same_package = if node.package.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", node.package)
        };
        let local = match self.declaration_id(&same_package) {
            Ok(id) => id,
            Err(()) => return SourceBinding::open(),
        };
        let same_unit_conflict = |import: &str| {
            local.is_some_and(|id| {
                self.nodes[id as usize].file == node.file && same_package != import
            })
        };
        if let Some(import) = static_name {
            let _import_context = self.enter_source_import();
            if regular.is_some_and(|other| other != import.qualified)
                || same_unit_conflict(&import.qualified)
            {
                return SourceBinding::open();
            }
            let Some(qualifier) = import.qualified.get(..import.qualifier_len) else {
                return SourceBinding::open();
            };
            let scope = match self.named_type(qualifier, owner) {
                SourceMemberLookup::Present(scope) => scope,
                _ => return SourceBinding::open(),
            };
            let binding = match self.declared_member(scope, name) {
                SourceMemberLookup::Absent => {
                    let inherited = self.inherited_member(scope, name);
                    if matches!(inherited.lookup, SourceMemberLookup::Open) {
                        return SourceBinding {
                            kind: SourceBindingKind::Open,
                            dependencies: inherited.pending,
                            dependencies_complete: inherited.dependencies_complete,
                        };
                    }
                    self.binding_from_member(inherited.lookup)
                }
                other => self.binding_from_member(other),
            };
            return match binding.kind {
                SourceBindingKind::Type(ty) if self.nodes[ty.declaration as usize].is_static => {
                    binding
                }
                _ => SourceBinding::open(),
            };
        }
        if let Some(import) = regular {
            let _import_context = self.enter_source_import();
            if same_unit_conflict(import) {
                return SourceBinding::open();
            }
            return match self.named_type(import, owner) {
                SourceMemberLookup::Absent => SourceBinding::open(),
                other => self.binding_from_member(other),
            };
        }
        if local.is_some() {
            return self.binding_from_member(self.named_type(&same_package, owner));
        }
        let mut candidate: Option<SourceAccessibleType> = None;
        // All on-demand forms, including java.lang, occupy one precedence tier.
        for import in std::iter::once(("java.lang", false)).chain(
            file.imports
                .iter()
                .filter(|import| import.on_demand)
                .map(|import| (import.qualified.as_str(), import.is_static)),
        ) {
            let _import_context = self.enter_source_import();
            if !self.budget.borrow_mut().visit() {
                return SourceBinding::open();
            }
            let (scope, static_only) = import;
            let declaration = match self.declaration_id(scope) {
                Ok(id) => id,
                Err(()) => return SourceBinding::open(),
            };
            let binding = if !static_only && packages.contains(scope) && declaration.is_none() {
                self.binding_from_member(self.named_type(&format!("{scope}.{name}"), owner))
            } else if declaration.is_some() && !(packages.contains(scope) && !static_only) {
                let target = match self.named_type(scope, owner) {
                    SourceMemberLookup::Present(target) => target,
                    _ => return SourceBinding::open(),
                };
                // Consult the frozen closure result before even a direct-member
                // miss or a non-static candidate can become an absence proof.
                if self.is_cycle_affected(target.declaration) {
                    return SourceBinding::open();
                }
                match self.declared_member(target, name) {
                    SourceMemberLookup::Absent => {
                        let result = self.inherited_member(target, name);
                        if matches!(result.lookup, SourceMemberLookup::Open) {
                            return SourceBinding {
                                kind: SourceBindingKind::Open,
                                dependencies: result.pending,
                                dependencies_complete: result.dependencies_complete,
                            };
                        }
                        match result.lookup {
                            SourceMemberLookup::Present(_) if !static_only => SourceBinding::open(),
                            other => self.binding_from_member(other),
                        }
                    }
                    other => self.binding_from_member(other),
                }
            } else {
                return SourceBinding::open();
            };
            match binding.kind {
                SourceBindingKind::Absent => {}
                SourceBindingKind::Type(ty) => {
                    if static_only && !self.nodes[ty.declaration as usize].is_static {
                        continue;
                    }
                    if candidate.is_some_and(|previous| previous.declaration != ty.declaration) {
                        return SourceBinding::closed(SourceBindingKind::Ambiguous);
                    }
                    candidate = Some(ty);
                }
                SourceBindingKind::Ambiguous => {
                    return SourceBinding::closed(SourceBindingKind::Ambiguous);
                }
                _ => return binding,
            }
        }
        match candidate {
            Some(ty) => SourceBinding::closed(SourceBindingKind::Type(ty)),
            None => SourceBinding::closed(SourceBindingKind::Absent),
        }
    }

    fn syntax_name_parts<'a>(&self, file: &'a SourceGraphFile, root: u32) -> Option<Vec<&'a str>> {
        let mut pending = vec![root];
        let mut parts = Vec::new();
        while let Some(id) = pending.pop() {
            if !self.budget.borrow_mut().visit() {
                return None;
            }
            let node = &file.syntax[id as usize];
            match node.kind {
                "identifier" | "type_identifier" => parts.push(node.leaf_text.as_deref()?),
                "scoped_identifier" | "scoped_type_identifier" => {
                    let children = source_syntax_children(file, id).collect::<Vec<_>>();
                    if children.is_empty() {
                        return None;
                    }
                    pending.extend(children.into_iter().rev());
                }
                _ => return None,
            }
        }
        (!parts.is_empty()).then_some(parts)
    }

    fn follow_qualified_members(
        &self,
        mut scope: SourceAccessibleType,
        parts: &[&str],
    ) -> SourceBinding {
        for part in parts {
            let binding = match self.declared_member(scope, part) {
                SourceMemberLookup::Absent => {
                    let inherited = self.inherited_member(scope, part);
                    match inherited.lookup {
                        SourceMemberLookup::Open => SourceBinding {
                            kind: SourceBindingKind::Open,
                            dependencies: inherited.pending,
                            dependencies_complete: inherited.dependencies_complete,
                        },
                        other => self.binding_from_member(other),
                    }
                }
                other => self.binding_from_member(other),
            };
            match binding.kind {
                SourceBindingKind::Type(next) => scope = next,
                SourceBindingKind::Ambiguous | SourceBindingKind::Open => return binding,
                _ => return SourceBinding::open(),
            }
        }
        SourceBinding::closed(SourceBindingKind::Type(scope))
    }

    // After the first segment is proven not to name a type, locate the first
    // accessible type prefix; remaining segments may be inherited members.
    fn package_qualified_binding(&self, owner: u32, parts: &[&str]) -> SourceBinding {
        for end in 2..=parts.len() {
            let prefix = parts[..end].join(".");
            match self.named_type(&prefix, owner) {
                SourceMemberLookup::Present(scope) => {
                    return self.follow_qualified_members(scope, &parts[end..]);
                }
                SourceMemberLookup::Absent => {}
                other => return self.binding_from_member(other),
            }
        }
        SourceBinding::closed(SourceBindingKind::Absent)
    }

    pub(super) fn single_import_type(
        &self,
        owner: u32,
        name: &str,
        packages: &HashSet<String>,
    ) -> SourceMemberLookup {
        match self.import_simple_binding(owner, name, packages).kind {
            SourceBindingKind::Type(ty) => SourceMemberLookup::Present(ty),
            SourceBindingKind::Absent => SourceMemberLookup::Absent,
            SourceBindingKind::Ambiguous => SourceMemberLookup::Ambiguous,
            SourceBindingKind::Parameter | SourceBindingKind::Open => SourceMemberLookup::Open,
        }
    }

    pub(super) fn qualified_import_or_package_type(
        &self,
        owner: u32,
        parts: &[&str],
        packages: &HashSet<String>,
    ) -> SourceMemberLookup {
        if parts.len() < 2 {
            return SourceMemberLookup::Open;
        }
        let first = self.import_simple_binding(owner, parts[0], packages);
        let result = match first.kind {
            SourceBindingKind::Type(scope) => self.follow_qualified_members(scope, &parts[1..]),
            SourceBindingKind::Absent => self.package_qualified_binding(owner, parts),
            _ => first,
        };
        match result.kind {
            SourceBindingKind::Type(ty) => SourceMemberLookup::Present(ty),
            SourceBindingKind::Absent => SourceMemberLookup::Absent,
            SourceBindingKind::Ambiguous => SourceMemberLookup::Ambiguous,
            SourceBindingKind::Parameter | SourceBindingKind::Open => SourceMemberLookup::Open,
        }
    }

    fn header_nominal_binding(
        &self,
        owner: u32,
        file: &SourceGraphFile,
        root: u32,
        packages: &HashSet<String>,
    ) -> SourceBinding {
        let Some(parts) = self.syntax_name_parts(file, root) else {
            return SourceBinding::open();
        };
        let first = self.header_simple_binding(owner, parts[0], packages);
        if parts.len() == 1 {
            return first;
        }
        match first.kind {
            SourceBindingKind::Type(scope) => self.follow_qualified_members(scope, &parts[1..]),
            SourceBindingKind::Absent => match self.package_qualified_binding(owner, &parts) {
                binding if matches!(binding.kind, SourceBindingKind::Absent) => {
                    SourceBinding::open()
                }
                binding => binding,
            },
            SourceBindingKind::Open => first,
            SourceBindingKind::Parameter | SourceBindingKind::Ambiguous => SourceBinding::open(),
        }
    }
}

enum SourceEdgeResolution {
    Certified(u32),
    Open {
        dependencies: Vec<u32>,
        dependencies_complete: bool,
    },
}

fn source_syntax_is_type(kind: &str) -> bool {
    matches!(
        kind,
        "type_identifier"
            | "identifier"
            | "scoped_type_identifier"
            | "scoped_identifier"
            | "generic_type"
            | "array_type"
            | "annotated_type"
            | "wildcard"
            | "integral_type"
            | "floating_point_type"
            | "boolean_type"
            | "primitive_type"
    )
}

impl SourceHierarchyGraph<'_> {
    fn resolve_source_edge(
        &self,
        owner: u32,
        file: &SourceGraphFile,
        root: u32,
        packages: &HashSet<String>,
    ) -> SourceEdgeResolution {
        let mut pending = vec![(root, true, false)];
        let mut target = None;
        let mut dependencies = Vec::new();
        let mut complete = true;
        let mut failed = false;
        while let Some((id, root_type, primitive_allowed)) = pending.pop() {
            if !self.budget.borrow_mut().visit() {
                return SourceEdgeResolution::Open {
                    dependencies,
                    dependencies_complete: false,
                };
            }
            let node = &file.syntax[id as usize];
            match node.kind {
                "type_identifier"
                | "identifier"
                | "scoped_type_identifier"
                | "scoped_identifier" => {
                    let binding = self.header_nominal_binding(owner, file, id, packages);
                    match binding.kind {
                        SourceBindingKind::Type(ty) => {
                            if root_type {
                                target = Some(ty.declaration);
                            }
                        }
                        SourceBindingKind::Parameter if !root_type => {}
                        SourceBindingKind::Open => {
                            failed = true;
                            complete &= binding.dependencies_complete;
                            dependencies.extend(binding.dependencies);
                        }
                        _ => {
                            failed = true;
                            complete = false;
                        }
                    }
                }
                "generic_type" => {
                    let mut base = None;
                    let mut saw_arguments = false;
                    for child in source_syntax_children(file, id) {
                        if file.syntax[child as usize].kind == "type_arguments" {
                            if saw_arguments {
                                failed = true;
                                complete = false;
                            }
                            saw_arguments = true;
                            let mut any = false;
                            for argument in source_syntax_children(file, child) {
                                any = true;
                                pending.push((argument, false, false));
                            }
                            if !any {
                                failed = true;
                                complete = false;
                            }
                        } else if source_syntax_is_type(file.syntax[child as usize].kind)
                            && base.replace(child).is_some()
                        {
                            failed = true;
                            complete = false;
                        }
                    }
                    if !saw_arguments {
                        failed = true;
                        complete = false;
                    }
                    if let Some(base) = base {
                        pending.push((base, root_type, false));
                    } else {
                        failed = true;
                        complete = false;
                    }
                }
                "array_type" if !root_type => {
                    let mut element = None;
                    let mut dimensions = None;
                    for child in source_syntax_children(file, id) {
                        let syntax = &file.syntax[child as usize];
                        if syntax.kind == "dimensions" {
                            if dimensions.replace(syntax.array_dimensions).is_some() {
                                failed = true;
                                complete = false;
                            }
                        } else if source_syntax_is_type(syntax.kind)
                            && element.replace(child).is_some()
                        {
                            failed = true;
                            complete = false;
                        }
                    }
                    if let Some(child) =
                        element.filter(|_| dimensions.is_some_and(|count| count > 0))
                    {
                        pending.push((child, false, true));
                    } else {
                        failed = true;
                        complete = false;
                    }
                }
                "annotated_type" => {
                    let child = source_syntax_children(file, id)
                        .find(|child| source_syntax_is_type(file.syntax[*child as usize].kind));
                    if let Some(child) = child {
                        pending.push((child, root_type, primitive_allowed));
                    } else {
                        failed = true;
                        complete = false;
                    }
                }
                "wildcard" if !root_type => {
                    let bound = source_syntax_children(file, id)
                        .find(|child| source_syntax_is_type(file.syntax[*child as usize].kind));
                    if let Some(bound) = bound {
                        if node.wildcard_variance == 0 {
                            failed = true;
                            complete = false;
                        }
                        pending.push((bound, false, false));
                    } else if node.wildcard_variance != 0 {
                        failed = true;
                        complete = false;
                    }
                }
                "integral_type" | "floating_point_type" | "boolean_type" | "primitive_type"
                    if primitive_allowed && !root_type => {}
                _ => {
                    failed = true;
                    complete = false;
                }
            }
        }
        match (failed, target) {
            (false, Some(target)) => SourceEdgeResolution::Certified(target),
            _ => SourceEdgeResolution::Open {
                dependencies,
                dependencies_complete: complete,
            },
        }
    }
}

struct SourceGraphWaiter {
    dependent: u32,
    generation: u32,
    next: Option<u32>,
}

struct SourceGraphCertificationStats {
    evaluations: usize,
    certified: usize,
    pending: usize,
    worklist_actual_bytes: usize,
    worklist_admitted_bytes: usize,
    work_visits: usize,
}

impl SourceHierarchyGraph<'_> {
    // Check declaration identities independently of path-sensitive lookup
    // state. An invalid reachable cycle cannot certify any archive graph.
    fn freeze_cycle_affected(&mut self, mut blocked: Vec<u8>) -> Result<(), ()> {
        let n = self.nodes.len();
        let mut edge_count = 0usize;
        for node in &self.nodes {
            edge_count = edge_count
                .checked_add(node.edge_range.len())
                .and_then(|v| v.checked_add(usize::from(node.implicit_parent.is_some())))
                .ok_or(())?;
        }
        let bytes = n
            .checked_mul(std::mem::size_of::<u32>() * 2 + std::mem::size_of::<Option<u32>>())
            .and_then(|n| {
                edge_count
                    .checked_mul(std::mem::size_of::<(u32, Option<u32>)>())
                    .and_then(|edges| n.checked_add(edges))
            })
            .and_then(|n| n.checked_mul(2))
            .ok_or(())?;
        if !self.budget.borrow_mut().charge(bytes, 0, 0, 0) {
            return Err(());
        }
        let mut counts = blocked
            .iter()
            .map(|&value| u32::from(value != 0))
            .collect::<Vec<_>>();
        let mut heads = vec![None::<u32>; n];
        let mut queue = std::collections::VecDeque::with_capacity(n);
        let mut links = Vec::<(u32, Option<u32>)>::with_capacity(edge_count);
        for (owner, node) in self.nodes.iter().enumerate() {
            let owner = u32::try_from(owner).map_err(|_| ())?;
            for target in node
                .edge_range
                .clone()
                .filter_map(|edge| match self.targets[edge as usize] {
                    SourceGraphEdgeTarget::Certified(id) => Some(id),
                    SourceGraphEdgeTarget::Pending => None,
                })
                .chain(node.implicit_parent)
            {
                if !self.budget.borrow_mut().visit() {
                    return Err(());
                }
                let link = u32::try_from(links.len()).map_err(|_| ())?;
                links.push((owner, heads[target as usize]));
                heads[target as usize] = Some(link);
                counts[owner as usize] = counts[owner as usize].checked_add(1).ok_or(())?;
            }
        }
        queue.extend(
            counts
                .iter()
                .enumerate()
                .filter_map(|(id, n)| (*n == 0).then_some(id as u32)),
        );
        let mut finished = 0usize;
        while let Some(node) = queue.pop_front() {
            if !self.budget.borrow_mut().visit() {
                return Err(());
            }
            finished += 1;
            let mut next = heads[node as usize];
            while let Some(link) = next {
                if !self.budget.borrow_mut().visit() {
                    return Err(());
                }
                let (owner, following) = links[link as usize];
                next = following;
                counts[owner as usize] -= 1;
                if counts[owner as usize] == 0 {
                    queue.push_back(owner);
                }
            }
        }
        for (affected, remaining) in blocked.iter_mut().zip(&counts) {
            *affected = u8::from(*remaining != 0);
        }
        debug_assert_eq!(
            finished + blocked.iter().filter(|&&item| item != 0).count(),
            n
        );
        drop((counts, heads, queue, links));
        self.budget.borrow_mut().release_scratch(bytes);
        // Construction-time closed answers were made before the frozen set.
        self.member_cache.borrow_mut().clear();
        self.cycle_affected = Some(blocked);
        Ok(())
    }

    fn certify_source_edges(
        &mut self,
        packages: &HashSet<String>,
    ) -> Result<SourceGraphCertificationStats, ()> {
        let count = self.targets.len();
        let per_edge = std::mem::size_of::<u32>() * 5
            + std::mem::size_of::<Option<u32>>()
            + std::mem::size_of::<bool>();
        let bytes = count
            .checked_mul(per_edge)
            .and_then(|bytes| bytes.checked_mul(2))
            .ok_or(())?;
        let before_visits = {
            let mut budget = self.budget.borrow_mut();
            let before = budget.visits;
            if !budget.charge(bytes, 0, 0, 0) {
                return Err(());
            }
            before
        };
        let affected_bytes = self.nodes.len().checked_mul(2).ok_or(())?;
        if !self.budget.borrow_mut().charge(affected_bytes, 0, 0, 0) {
            return Err(());
        }
        let mut cycle_blocked = vec![0u8; self.nodes.len()];
        let mut owners = vec![u32::MAX; count];
        for (owner, node) in self.nodes.iter().enumerate() {
            for edge in node.edge_range.clone() {
                owners[edge as usize] = u32::try_from(owner).map_err(|_| ())?;
            }
        }
        assert!(
            owners.iter().all(|owner| *owner != u32::MAX),
            "every source edge has one owner"
        );
        let mut heads = vec![None::<u32>; count];
        let mut remaining = vec![0u32; count];
        let mut generations = vec![0u32; count];
        let mut seen = vec![0u32; count];
        let mut queued = vec![true; count];
        let mut queue = std::collections::VecDeque::with_capacity(count);
        queue.extend(0..u32::try_from(count).map_err(|_| ())?);
        let mut waiters = Vec::<SourceGraphWaiter>::new();
        let mut worklist_admitted = bytes;
        let mut evaluations = 0usize;
        let mut certified = 0usize;
        while let Some(edge) = queue.pop_front() {
            if self
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
                || !self.budget.borrow_mut().visit()
            {
                return Err(());
            }
            queued[edge as usize] = false;
            if !matches!(self.targets[edge as usize], SourceGraphEdgeTarget::Pending) {
                continue;
            }
            evaluations = evaluations.checked_add(1).ok_or(())?;
            let generation = generations[edge as usize].checked_add(1).ok_or(())?;
            generations[edge as usize] = generation;
            remaining[edge as usize] = 0;
            let owner = owners[edge as usize];
            let node = &self.nodes[owner as usize];
            let file = &self.files[node.file as usize];
            let local = edge.checked_sub(file.edge_base).ok_or(())?;
            let syntax_edge = &file.syntax.edges[local as usize];
            let root = syntax_edge.syntax_root;
            self.construction_open.set(SourceConstructionOpen::None);
            self.protected_pending.borrow_mut().clear();
            self.budget.borrow_mut().begin_lookup();
            let previous_header = self.header_owner.replace(Some(owner));
            let resolution = self.resolve_source_edge(owner, file.syntax, root, packages);
            self.header_owner.set(previous_header);
            let lookup_complete = self.budget.borrow_mut().end_lookup();
            if !lookup_complete {
                continue;
            }
            match resolution {
                SourceEdgeResolution::Certified(target) => {
                    let target_declaration = self.declaration(target);
                    let kind = target_declaration.kind;
                    let valid_kind = if syntax_edge.superclass {
                        kind == SourceGraphDeclarationKind::Class && !target_declaration.is_final
                    } else {
                        matches!(
                            kind,
                            SourceGraphDeclarationKind::Interface
                                | SourceGraphDeclarationKind::Annotation
                        )
                    };
                    if !valid_kind {
                        continue;
                    }
                    self.targets[edge as usize] = SourceGraphEdgeTarget::Certified(target);
                    certified += 1;
                    let mut next = heads[edge as usize].take();
                    while let Some(index) = next {
                        if !self.budget.borrow_mut().visit() {
                            return Err(());
                        }
                        let waiter = &waiters[index as usize];
                        next = waiter.next;
                        let dependent = waiter.dependent as usize;
                        if generations[dependent] != waiter.generation
                            || !matches!(self.targets[dependent], SourceGraphEdgeTarget::Pending)
                        {
                            continue;
                        }
                        assert!(
                            remaining[dependent] > 0,
                            "a live source dependency is pending"
                        );
                        remaining[dependent] -= 1;
                        if remaining[dependent] == 0 && !queued[dependent] {
                            queued[dependent] = true;
                            queue.push_back(waiter.dependent);
                        }
                    }
                }
                SourceEdgeResolution::Open {
                    mut dependencies,
                    dependencies_complete,
                } => {
                    if self.construction_open.get() == SourceConstructionOpen::Cycle
                        && dependencies_complete
                        && dependencies.is_empty()
                    {
                        cycle_blocked[owner as usize] = 1;
                        continue;
                    }
                    let protected_pending = self.protected_pending.borrow();
                    if !dependencies_complete && protected_pending.is_empty() {
                        continue;
                    }
                    dependencies.extend_from_slice(&protected_pending);
                    drop(protected_pending);
                    // The current generation is unique per edge, not globally;
                    // use a globally unique evaluation stamp for deduplication.
                    let stamp = u32::try_from(evaluations).map_err(|_| ())?;
                    let mut unique = Vec::new();
                    for dependency in dependencies {
                        if !self.budget.borrow_mut().visit() {
                            return Err(());
                        }
                        if dependency == edge {
                            unique.clear();
                            break;
                        }
                        let dep = dependency as usize;
                        assert!(dep < count, "source dependency refers to an edge");
                        if seen[dep] == stamp
                            || !matches!(self.targets[dep], SourceGraphEdgeTarget::Pending)
                        {
                            continue;
                        }
                        seen[dep] = stamp;
                        unique.push(dependency);
                    }
                    for dependency in unique {
                        let before = self.budget.borrow().bytes;
                        if !reserve_graph_slots(
                            &mut waiters,
                            std::mem::size_of::<SourceGraphWaiter>(),
                            &mut self.budget.borrow_mut(),
                        ) {
                            return Err(());
                        }
                        worklist_admitted = worklist_admitted
                            .checked_add(self.budget.borrow().bytes.checked_sub(before).ok_or(())?)
                            .ok_or(())?;
                        let index = u32::try_from(waiters.len()).map_err(|_| ())?;
                        waiters.push(SourceGraphWaiter {
                            dependent: edge,
                            generation,
                            next: heads[dependency as usize],
                        });
                        heads[dependency as usize] = Some(index);
                        remaining[edge as usize] =
                            remaining[edge as usize].checked_add(1).ok_or(())?;
                    }
                }
            }
        }
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
            || self.budget.borrow().exhausted
        {
            return Err(());
        }
        self.freeze_cycle_affected(cycle_blocked)?;
        let proof_inconsistent = self
            .protected_proofs
            .borrow()
            .iter()
            .flatten()
            .any(|&owner| self.is_cycle_affected(owner));
        #[cfg(test)]
        let proof_inconsistent = proof_inconsistent
            || FORCE_PROTECTED_PROOF_INCONSISTENCY
                .with(|force| force.replace(false) && !self.protected_proofs.borrow().is_empty());
        let proofs = std::mem::take(&mut *self.protected_proofs.borrow_mut());
        let pending = std::mem::take(&mut *self.protected_pending.borrow_mut());
        let proof_bytes = proofs.capacity() * std::mem::size_of::<Vec<u32>>() * 2
            + proofs
                .iter()
                .map(|closure| closure.capacity() * std::mem::size_of::<u32>() * 2)
                .sum::<usize>()
            + pending.capacity() * std::mem::size_of::<u32>() * 2;
        drop((proofs, pending));
        self.budget.borrow_mut().release_scratch(proof_bytes);
        if proof_inconsistent {
            self.protected_proof_inconsistent.set(true);
            return Err(());
        }
        let worklist_actual_bytes = owners.capacity() * std::mem::size_of::<u32>()
            + heads.capacity() * std::mem::size_of::<Option<u32>>()
            + (remaining.capacity() + generations.capacity() + seen.capacity())
                * std::mem::size_of::<u32>()
            + queued.capacity() * std::mem::size_of::<bool>()
            + queue.capacity() * std::mem::size_of::<u32>()
            + waiters.capacity() * std::mem::size_of::<SourceGraphWaiter>();
        drop((
            owners,
            heads,
            remaining,
            generations,
            seen,
            queued,
            queue,
            waiters,
        ));
        let mut budget = self.budget.borrow_mut();
        budget.release_scratch(worklist_admitted);
        Ok(SourceGraphCertificationStats {
            evaluations,
            certified,
            pending: count - certified,
            worklist_actual_bytes,
            worklist_admitted_bytes: worklist_admitted,
            work_visits: budget.visits.saturating_sub(before_visits),
        })
    }
}

#[cfg(test)]
fn source_module_graph(source: &str, budget: &mut SourceGraphBudget) -> Option<SourceModuleGraph> {
    let tree = parse_tree(source)?;
    source_module_graph_from_root(tree.root_node(), source, budget)
}

fn source_module_graph_from_root(
    root: tree_sitter::Node<'_>,
    source: &str,
    budget: &mut SourceGraphBudget,
) -> Option<SourceModuleGraph> {
    if root.has_error() {
        return None;
    }
    let mut modules = named_children_iter(root).filter(|node| node.kind() == "module_declaration");
    let module = modules.next()?;
    if modules.next().is_some() {
        return None;
    }
    let body = module.child_by_field_name("body")?;
    let mut string_bytes = 0usize;
    let mut add_name = |node| -> Option<()> {
        let parts = java_type_name_components(node, source)?;
        let length = parts
            .iter()
            .try_fold(parts.len().saturating_sub(1), |sum, part| {
                sum.checked_add(part.len())
            })?;
        string_bytes = string_bytes.checked_add(length)?;
        Some(())
    };
    add_name(module.child_by_field_name("name")?)?;
    let mut requires_count = 0usize;
    let mut exports_count = 0usize;
    let mut target_count = 0usize;
    for directive in named_children_iter(body) {
        if !budget.construction_visit() {
            return None;
        }
        match directive.kind() {
            "requires_module_directive" => {
                requires_count = requires_count.checked_add(1)?;
                add_name(directive.child_by_field_name("module")?)?;
            }
            "exports_module_directive" => {
                exports_count = exports_count.checked_add(1)?;
                add_name(directive.child_by_field_name("package")?)?;
                let mut cursor = directive.walk();
                for target in directive.children_by_field_name("modules", &mut cursor) {
                    if !budget.construction_visit() {
                        return None;
                    }
                    target_count = target_count.checked_add(1)?;
                    add_name(target)?;
                }
            }
            _ => {}
        }
    }
    // Reserve for the actual vectors and string contents. Two times their
    // requested capacity leaves allocator headroom without charging comments.
    // The containing module vector is reserved by the graph builder.
    let bytes = string_bytes
        .checked_add(requires_count.checked_mul(std::mem::size_of::<SourceModuleRequirement>())?)?
        .checked_add(exports_count.checked_mul(std::mem::size_of::<(String, Vec<String>)>())?)?
        .checked_add(target_count.checked_mul(std::mem::size_of::<String>())?)?
        .checked_mul(2)?;
    if !budget.charge(bytes, 0, requires_count, 0) {
        return None;
    }
    let name = java_type_name_components(module.child_by_field_name("name")?, source)?.join(".");
    let mut requires = Vec::with_capacity(requires_count);
    let mut exports = Vec::with_capacity(exports_count);
    for directive in named_children_iter(body) {
        if !budget.construction_visit() {
            return None;
        }
        match directive.kind() {
            "requires_module_directive" => {
                let target =
                    java_type_name_components(directive.child_by_field_name("module")?, source)?
                        .join(".");
                let mut transitive = false;
                let mut is_static = false;
                for modifier in named_children_iter(directive)
                    .filter(|child| child.kind() == "requires_modifier")
                {
                    match &source[modifier.byte_range()] {
                        "transitive" if !transitive => transitive = true,
                        "static" if !is_static => is_static = true,
                        _ => return None,
                    }
                }
                requires.push(SourceModuleRequirement {
                    name: target,
                    transitive,
                });
            }
            "exports_module_directive" => {
                let package =
                    java_type_name_components(directive.child_by_field_name("package")?, source)?
                        .join(".");
                let mut cursor = directive.walk();
                let target_count = directive
                    .children_by_field_name("modules", &mut cursor)
                    .count();
                let mut targets = Vec::with_capacity(target_count);
                let mut cursor = directive.walk();
                for target in directive.children_by_field_name("modules", &mut cursor) {
                    if !budget.construction_visit() {
                        return None;
                    }
                    targets.push(java_type_name_components(target, source)?.join("."));
                }
                exports.push((package, targets));
            }
            _ => {}
        }
    }
    // A syntactically parsed but semantically duplicate directive is not a
    // valid module descriptor and cannot certify readability or exports.
    for (index, requirement) in requires.iter().enumerate() {
        for prior in &requires[..index] {
            if !budget.construction_visit() || prior.name == requirement.name {
                return None;
            }
        }
    }
    for (index, (package, targets)) in exports.iter().enumerate() {
        for (prior, _) in &exports[..index] {
            if !budget.construction_visit() || prior == package {
                return None;
            }
        }
        for (target_index, target) in targets.iter().enumerate() {
            for prior in &targets[..target_index] {
                if !budget.construction_visit() || prior == target {
                    return None;
                }
            }
        }
    }
    Some(SourceModuleGraph {
        name,
        requires,
        exports,
    })
}

/// Compute readability in lexical module order. Missing or duplicate module
/// descriptors leave the proof open; never infer absence from a partial set.
fn source_module_readability(
    modules: &[SourceModuleGraph],
    budget: &mut SourceGraphBudget,
) -> Option<Vec<u8>> {
    if !budget.charge_construction_work(modules.len()) {
        return None;
    }
    if !modules.windows(2).all(|pair| pair[0].name < pair[1].name) {
        return None;
    }
    let count = modules.len();
    let cells = count.checked_mul(count)?;
    let scratch_per_module = std::mem::size_of::<usize>()
        .checked_add(std::mem::size_of::<(usize, usize)>())?
        .checked_add(1)?;
    let scratch = count.checked_mul(scratch_per_module)?.checked_mul(2)?;
    let bytes = cells.checked_mul(2)?.checked_add(scratch)?;
    if !budget.charge(bytes, 0, 0, 0) {
        return None;
    }
    let module_index = |name: &str| {
        modules
            .binary_search_by(|module| module.name.as_str().cmp(name))
            .ok()
    };
    let base = module_index("java.base")?;
    // A cyclic `requires` graph is not a valid Java module configuration.
    // This is independent of the later transitive-readability worklist.
    let mut colours = vec![0u8; count];
    let mut stack = Vec::<(usize, usize)>::with_capacity(count);
    for root in 0..count {
        if colours[root] != 0 {
            continue;
        }
        colours[root] = 1;
        stack.push((root, 0));
        while let Some(&(current, next)) = stack.last() {
            let Some(requirement) = modules[current].requires.get(next) else {
                colours[current] = 2;
                stack.pop();
                continue;
            };
            stack.last_mut().expect("module DFS frame").1 += 1;
            if !budget.construction_visit() {
                return None;
            }
            let target = module_index(&requirement.name)?;
            match colours[target] {
                0 => {
                    colours[target] = 1;
                    stack.push((target, 0));
                }
                1 => return None,
                2 => {}
                _ => unreachable!("module DFS colours"),
            }
        }
    }
    let mut result = vec![0; cells];
    let mut pending = Vec::with_capacity(count);
    for source in 0..count {
        let row = &mut result[source * count..(source + 1) * count];
        for target in [source, base] {
            if row[target] == 0 {
                row[target] = 1;
                pending.push(target);
            }
        }
        for requirement in &modules[source].requires {
            if !budget.construction_visit() {
                return None;
            }
            let target = module_index(&requirement.name)?;
            if row[target] == 0 {
                row[target] = 1;
                pending.push(target);
            }
        }
        while let Some(current) = pending.pop() {
            for requirement in &modules[current].requires {
                if !budget.construction_visit() {
                    return None;
                }
                if !requirement.transitive {
                    continue;
                }
                let target = module_index(&requirement.name)?;
                if row[target] == 0 {
                    row[target] = 1;
                    pending.push(target);
                }
            }
        }
    }
    drop((colours, stack, pending));
    budget.release_scratch(scratch);
    Some(result)
}

fn source_module_exports_to(
    modules: &[SourceModuleGraph],
    readability: &[u8],
    from: &str,
    target: &str,
    package: &str,
    budget: &mut SourceGraphBudget,
) -> Option<bool> {
    let index = |name: &str| {
        modules
            .binary_search_by(|module| module.name.as_str().cmp(name))
            .ok()
    };
    let from_index = index(from)?;
    let target_index = index(target)?;
    let row_offset = from_index.checked_mul(modules.len())?;
    if readability
        .get(row_offset.checked_add(target_index)?)
        .copied()?
        == 0
    {
        return Some(false);
    }
    if from_index == target_index {
        return Some(true);
    }
    for (exported, targets) in &modules[target_index].exports {
        if !budget.visit() {
            return None;
        }
        if exported == package {
            if targets.is_empty() {
                return Some(true);
            }
            for name in targets {
                if !budget.visit() {
                    return None;
                }
                if name == from {
                    return Some(true);
                }
            }
        }
    }
    Some(false)
}

fn build_source_hierarchy_graph<'a>(
    entries: &'a [(String, Vec<JdkSourceEntry>)],
    mut modules: Vec<SourceModuleGraph>,
    layout: JdkSourceArchiveLayout,
    mut budget: SourceGraphBudget,
    cancellation: Option<&'a CancellationToken>,
) -> Option<SourceHierarchyGraph<'a>> {
    if modules.is_empty() && layout == JdkSourceArchiveLayout::Flat {
        if !reserve_graph_slots(
            &mut modules,
            std::mem::size_of::<SourceModuleGraph>(),
            &mut budget,
        ) || !budget.charge("java.base".len() * 2, 0, 0, 0)
        {
            return None;
        }
        modules.push(SourceModuleGraph {
            name: "java.base".to_owned(),
            requires: Vec::new(),
            exports: Vec::new(),
        });
    }
    sort_graph_values(&mut modules, &mut budget, cancellation, |left, right| {
        left.name.cmp(&right.name)
    })?;
    let readability = source_module_readability(&modules, &mut budget)?;
    // Reserve transient lookup and certification scratch once, before any
    // lookup allocates it. The bound uses this archive's largest retained
    // syntax file and the approved per-lookup visit limit.
    let mut maximum_syntax_scratch = 0usize;
    let mut maximum_qualified_name = 0usize;
    for (_, entries) in entries {
        for entry in entries {
            let file = entry.source_graph.as_ref()?;
            let text = file.syntax.iter().try_fold(0usize, |sum, node| {
                sum.checked_add(node.leaf_text.as_ref().map_or(0, String::capacity))
            })?;
            let syntax = file
                .syntax
                .len()
                .checked_mul(32)?
                .checked_add(text.checked_mul(2)?)?;
            maximum_syntax_scratch = maximum_syntax_scratch.max(syntax);
            for scope in &entry.type_scopes {
                maximum_qualified_name = maximum_qualified_name.max(scope.name.len());
            }
        }
    }
    let scratch_bytes = budget
        .limits
        .visits_per_lookup
        .checked_mul(256)?
        .checked_add(maximum_syntax_scratch)?
        .checked_add(maximum_qualified_name.checked_mul(4)?)?;
    if !budget.charge(scratch_bytes, 0, 0, 0) {
        return None;
    }
    let file_count = entries
        .iter()
        .try_fold(0usize, |sum, (_, files)| sum.checked_add(files.len()))?;
    let node_count = entries
        .iter()
        .flat_map(|(_, files)| files)
        .try_fold(0usize, |sum, file| sum.checked_add(file.type_scopes.len()))?;
    if node_count > budget.limits.declarations {
        return None;
    }
    let member_count = entries
        .iter()
        .flat_map(|(_, files)| files)
        .flat_map(|file| &file.type_scopes)
        .filter(|scope| !scope.enclosing.is_empty())
        .count();
    let index_bytes = file_count
        .checked_mul(std::mem::size_of::<SourceHierarchyFile<'_>>())?
        .checked_add(node_count.checked_mul(
            std::mem::size_of::<SourceHierarchyNode<'_>>() + std::mem::size_of::<u32>(),
        )?)?
        .checked_add(member_count.checked_mul(std::mem::size_of::<u32>())?)?
        .checked_mul(2)?;
    if !budget.charge(index_bytes, 0, 0, 0) {
        return None;
    }
    let mut files = Vec::with_capacity(file_count);
    let mut nodes = Vec::with_capacity(node_count);
    for (module, entries) in entries {
        for entry in entries {
            if cancellation.is_some_and(CancellationToken::is_cancelled)
                || !budget.construction_visit()
            {
                return None;
            }
            let file = entry.source_graph.as_ref()?;
            if file.declarations.len() != entry.type_scopes.len() {
                return None;
            }
            let file_index = u32::try_from(files.len()).ok()?;
            let node_base = u32::try_from(nodes.len()).ok()?;
            for (local, (declaration, scope)) in
                file.declarations.iter().zip(&entry.type_scopes).enumerate()
            {
                if !budget.construction_visit() {
                    return None;
                }
                let parent = match declaration.parent {
                    Some(parent) => Some(node_base.checked_add(parent)?),
                    None => None,
                };
                nodes.push(SourceHierarchyNode {
                    name: &scope.name,
                    module,
                    package: &entry.package_name,
                    file: file_index,
                    local: u32::try_from(local).ok()?,
                    parent,
                    is_static: scope.is_static,
                    member_range: 0..0,
                    edge_range: 0..0,
                    implicit_parent: None,
                    implicit_complete: true,
                });
            }
            files.push(SourceHierarchyFile {
                syntax: file,
                node_base,
                edge_base: 0,
            });
        }
    }
    let mut by_name = (0..u32::try_from(nodes.len()).ok()?).collect::<Vec<_>>();
    sort_graph_values(&mut by_name, &mut budget, cancellation, |left, right| {
        nodes[*left as usize].name.cmp(nodes[*right as usize].name)
    })?;
    if by_name
        .windows(2)
        .any(|pair| nodes[pair[0] as usize].name == nodes[pair[1] as usize].name)
    {
        return None;
    }
    // Implicit hierarchy is internal lookup evidence; it does not add source
    // facts or weaken source/binary reconciliation.
    let implicit_names = [
        "java.lang.Object",
        "java.lang.Enum",
        "java.lang.Record",
        "java.lang.annotation.Annotation",
    ];
    let mut implicit_targets = [None; 4];
    for (slot, name) in implicit_names.iter().enumerate() {
        if let Ok(index) = by_name.binary_search_by(|id| nodes[*id as usize].name.cmp(name)) {
            let id = by_name[index];
            let candidate = &nodes[id as usize];
            let declaration =
                &files[candidate.file as usize].syntax.declarations[candidate.local as usize];
            let expected_kind = if slot == 3 {
                SourceGraphDeclarationKind::Interface
            } else {
                SourceGraphDeclarationKind::Class
            };
            if candidate.module == "java.base"
                && candidate.parent.is_none()
                && declaration.declared_visibility == Visibility::Public
                && declaration.kind == expected_kind
            {
                implicit_targets[slot] = Some(id);
            }
        }
    }
    let access_len = modules.len().checked_mul(implicit_targets.len())?;
    if !budget.charge(access_len.checked_mul(2)?, 0, 0, 0) {
        return None;
    }
    let mut access = vec![false; access_len];
    for (module_id, module) in modules.iter().enumerate() {
        for (slot, target) in implicit_targets.iter().enumerate() {
            if let Some(target) = target {
                let target = &nodes[*target as usize];
                access[module_id * implicit_targets.len() + slot] = source_module_exports_to(
                    &modules,
                    &readability,
                    &module.name,
                    target.module,
                    target.package,
                    &mut budget,
                )?;
            }
        }
    }
    for node in &mut nodes {
        if !budget.construction_visit() {
            return None;
        }
        let declaration = &files[node.file as usize].syntax.declarations[node.local as usize];
        let implicit = match declaration.kind {
            SourceGraphDeclarationKind::Class if node.name == "java.lang.Object" => {
                if node.module != "java.base" || declaration.has_written_superclass {
                    node.implicit_complete = false;
                }
                None
            }
            SourceGraphDeclarationKind::Class if !declaration.has_written_superclass => Some(0),
            SourceGraphDeclarationKind::Enum => Some(1),
            SourceGraphDeclarationKind::Record => Some(2),
            SourceGraphDeclarationKind::Annotation => Some(3),
            _ => None,
        };
        if let Some(slot) = implicit {
            let module = modules
                .binary_search_by(|module| module.name.as_str().cmp(node.module))
                .ok()?;
            if access[module * implicit_targets.len() + slot] {
                node.implicit_parent = implicit_targets[slot];
            } else {
                node.implicit_complete = false;
            }
        }
    }
    drop(access);
    budget.release_scratch(access_len.checked_mul(2)?);
    let mut members = Vec::with_capacity(member_count);
    members.extend(
        (0..u32::try_from(nodes.len()).ok()?).filter(|id| nodes[*id as usize].parent.is_some()),
    );
    assert_eq!(
        members.len(),
        member_count,
        "structured source member count"
    );
    sort_graph_values(&mut members, &mut budget, cancellation, |left, right| {
        let left = &nodes[*left as usize];
        let right = &nodes[*right as usize];
        (left.parent, left.name).cmp(&(right.parent, right.name))
    })?;
    let mut first = 0usize;
    while first < members.len() {
        let parent = nodes[members[first] as usize].parent?;
        let mut end = first + 1;
        while end < members.len() && nodes[members[end] as usize].parent == Some(parent) {
            end += 1;
        }
        nodes[parent as usize].member_range =
            u32::try_from(first).ok()?..u32::try_from(end).ok()?;
        first = end;
    }
    let edge_count = files
        .iter()
        .try_fold(0usize, |sum, file| sum.checked_add(file.syntax.edges.len()))?;
    if !budget.charge(
        edge_count
            .checked_mul(std::mem::size_of::<SourceGraphEdgeTarget>())?
            .checked_mul(2)?,
        0,
        0,
        0,
    ) {
        return None;
    }
    let mut targets = Vec::with_capacity(edge_count);
    for file in &mut files {
        if cancellation.is_some_and(CancellationToken::is_cancelled)
            || !budget.charge_construction_work(file.syntax.edges.len())
        {
            return None;
        }
        file.edge_base = u32::try_from(targets.len()).ok()?;
        let mut first = 0usize;
        while first < file.syntax.edges.len() {
            let owner = file.syntax.edges[first].owner;
            let mut end = first + 1;
            while end < file.syntax.edges.len() && file.syntax.edges[end].owner == owner {
                end += 1;
            }
            let global = file.node_base.checked_add(owner)?;
            nodes[global as usize].edge_range =
                file.edge_base.checked_add(u32::try_from(first).ok()?)?
                    ..file.edge_base.checked_add(u32::try_from(end).ok()?)?;
            first = end;
        }
        targets.extend(std::iter::repeat_n(
            SourceGraphEdgeTarget::Pending,
            file.syntax.edges.len(),
        ));
    }
    Some(SourceHierarchyGraph {
        modules,
        readability,
        files,
        nodes,
        by_name,
        members,
        targets,
        lookup_scratch_bytes: scratch_bytes,
        member_cache: std::cell::RefCell::new(HashMap::default()),
        header_owner: std::cell::Cell::new(None),
        import_context: std::cell::Cell::new(false),
        protected_proofs: std::cell::RefCell::new(Vec::new()),
        protected_pending: std::cell::RefCell::new(Vec::new()),
        protected_proof_inconsistent: std::cell::Cell::new(false),
        cycle_affected: None,
        construction_open: std::cell::Cell::new(SourceConstructionOpen::None),
        budget: std::cell::RefCell::new(budget),
        cancellation,
    })
}

#[cfg(test)]
fn parse_module_descriptor(source: &str) -> Option<(String, HashSet<String>)> {
    let tree = parse_tree(source)?;
    parse_module_descriptor_from_root(tree.root_node(), source)
}

fn parse_module_descriptor_from_root(
    root: tree_sitter::Node<'_>,
    source: &str,
) -> Option<(String, HashSet<String>)> {
    if root.has_error() {
        return None;
    }
    let mut module = None;
    for child in named_children_iter(root) {
        match child.kind() {
            "module_declaration" => {
                if module.replace(child).is_some() {
                    return None;
                }
            }
            "import_declaration" | "line_comment" | "block_comment" => {}
            _ => return None,
        }
    }
    let module = module?;
    let name = module.child_by_field_name("name")?;
    let declared_module = java_type_name_components(name, source)?.join(".");
    let body = module.child_by_field_name("body")?;
    if body.kind() != "module_body" || body.has_error() {
        return None;
    }
    let mut exports = HashSet::default();
    for directive in named_children_iter(body) {
        if directive.kind() == "exports_module_directive"
            && directive.child_by_field_name("modules").is_none()
        {
            let package = directive.child_by_field_name("package")?;
            exports.insert(java_type_name_components(package, source)?.join("."));
        }
    }
    Some((declared_module, exports))
}

#[cfg(test)]
fn exported_module_packages(source: &str, expected_module: &str) -> Option<HashSet<String>> {
    let (module, exports) = parse_module_descriptor(source)?;
    (module == expected_module).then_some(exports)
}

#[cfg(test)]
mod tests {
    #[test]
    #[hardwon("#18437: b7677dda357 emitted an unbound enclosing type parameter")]
    fn source_jdk_nested_generic_signature_keeps_pack_valid() {
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports p; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/p/Outer.java",
                    "package p; public class Outer<T> { public class Inner { public T get() { return null; } } }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(!production.loss_report.losses.iter().any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "p.Outer.Inner.get")));
        let pack = production.pack.expect("source producer ran");
        compile_pack(&pack, &CompilerOptions::default()).expect("source pack validates");
        assert!(pack.shards.iter().any(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { members, .. } => members.iter().any(|member| {
                member.name == "get" && member.signature.as_ref().is_some_and(|signature| {
                    matches!(&signature.returns, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::TypeParameter { name }) if name == "T")
                })
            }),
            _ => false,
        }));

        let mut static_method = pack.clone();
        for shard in &mut static_method.shards {
            if let AuthoredPayload::DeclarationFacts { members, .. } = &mut shard.payload {
                for member in members.iter_mut().filter(|member| member.name == "get") {
                    member.is_static = true;
                }
            }
        }
        let errors = compile_pack(&static_method, &CompilerOptions::default())
            .expect_err("static methods cannot use an enclosing binder at schema 51");
        assert!(
            errors
                .iter()
                .any(|diagnostic| diagnostic.code == "type.unknown_parameter"),
            "{errors:#?}"
        );

        let mut shadowed = pack.clone();
        for shard in &mut shadowed.shards {
            if let AuthoredPayload::DeclarationFacts { types, .. } = &mut shard.payload {
                for fact in types.iter_mut().filter(|fact| fact.name == "p.Outer.Inner") {
                    fact.type_parameters.push("T".to_owned());
                }
            }
        }
        let errors = compile_pack(&shadowed, &CompilerOptions::default())
            .expect_err("owner binder shadows enclosing scope");
        assert!(
            errors
                .iter()
                .any(|diagnostic| diagnostic.code == "type.invalid_enclosing_parameter"),
            "{errors:#?}"
        );
    }

    #[test]
    fn source_nested_binders_respect_static_boundaries_and_shadowing() {
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports p; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/p/Outer.java",
                    "package p; public class Outer<T> { public class Inner { public T get() { return null; } public static T bad() { return null; } public <T> T echo(T x) { return x; } } public static class StaticInner { public T bad() { return null; } } }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        compile_pack(&pack, &CompilerOptions::default())
            .expect("retained source signatures validate");
        let members: Vec<_> = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                _ => &[],
            })
            .collect();
        assert!(
            members
                .iter()
                .any(|member| member.name == "get" && member.signature.is_some())
        );
        assert!(members.iter().any(|member| {
            member.name == "echo"
                && member
                    .signature
                    .as_ref()
                    .is_some_and(|s| s.type_parameters == ["T"])
        }));
        assert!(!members.iter().any(|member| member.name == "bad"));
        assert!(
            production.loss_report.losses.len() >= 2,
            "{:?}",
            production.loss_report
        );
    }

    #[test]
    #[hardwon(
        "#18437: projecting many source supertype edges must not exhaust the graph budget quadratically"
    )]
    fn source_graph_header_projection_searches_spans_logarithmically() {
        let interfaces = (0..128)
            .map(|i| format!("interface I{i} {{}} "))
            .collect::<String>();
        let names = (0..128).map(|i| format!("I{i}")).collect::<Vec<_>>();
        let source = format!(
            "package p; {interfaces} class Wide implements {} {{}}",
            names.join(", ")
        );
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let census =
            crate::analyzer::jvm::java_artifact::source_declaration_index(&source).unwrap();
        let entry = JdkSourceEntry {
            archive_index: 0,
            module: "java.base".to_owned(),
            source_path: "java.base/p/Wide.java".to_owned(),
            package_name: census.package_name,
            type_names: census.type_names,
            type_scopes: census.type_scopes,
            source_graph: Some(source_graph_file(&source, &mut budget, None).unwrap()),
        };
        let module = source_module_graph("module java.base { exports p; }", &mut budget).unwrap();
        let entries = vec![("java.base".to_owned(), vec![entry])];
        let mut graph = build_source_hierarchy_graph(
            &entries,
            vec![module],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        let owner = graph.declaration_id("p.Wide").unwrap().unwrap();
        let range = graph.nodes[owner as usize].edge_range.clone();
        assert_eq!(range.len(), names.len());
        for (edge, name) in range.clone().zip(&names) {
            let target = graph.declaration_id(&format!("p.{name}")).unwrap().unwrap();
            graph.targets[edge as usize] = SourceGraphEdgeTarget::Certified(target);
        }
        let before = graph.budget.borrow().visits;
        for (edge, name) in range.zip(&names) {
            let node = &graph.nodes[owner as usize];
            let file = &graph.files[node.file as usize];
            let local = edge - file.edge_base;
            let span =
                file.syntax.syntax[file.syntax.edges[local as usize].syntax_root as usize].span;
            assert_eq!(
                graph.certified_header_target("p.Wide", span.0 as usize, span.1 as usize),
                Some(format!("p.{name}").as_str())
            );
        }
        let visits = graph.budget.borrow().visits - before;
        assert!(
            visits <= names.len() * 8,
            "{visits} visits for {} edges",
            names.len()
        );
    }

    use crate::analyzer::jvm::jdk_artifact::*;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::compile_pack;

    use brokk_bifrost_analysis::test_support::write_zip;
    use brokk_bifrost_test_macros::hardwon;
    use tempfile::tempdir;

    #[test]
    fn source_graph_budget_exhaustion_is_sticky() {
        let limits = SourceGraphLimits {
            bytes: 8,
            declarations: 1,
            edges: 1,
            binders: 1,
            visits_per_lookup: 2,
            depth: 2,
            visits_total: 1,
        };
        let mut budget = SourceGraphBudget::new(limits);
        assert!(budget.charge(8, 1, 1, 1));
        assert!(!budget.charge(1, 0, 0, 0));
        assert!(!budget.charge(0, 0, 0, 0));
        assert!(!budget.visit());

        let mut work = SourceGraphBudget::new(limits);
        assert!(work.visit());
        assert!(!work.visit());
        assert!(!work.charge(0, 0, 0, 0));
        let mut per_lookup = SourceGraphBudget::new(SourceGraphLimits {
            visits_per_lookup: 2,
            ..SourceGraphLimits::default()
        });
        per_lookup.begin_lookup();
        assert!(per_lookup.visit());
        assert!(per_lookup.visit());
        assert!(!per_lookup.visit());
        assert!(!per_lookup.end_lookup());
        assert!(
            !per_lookup.exhausted,
            "one open lookup must not exhaust the graph"
        );
        per_lookup.begin_lookup();
        assert!(per_lookup.visit());
        assert!(per_lookup.end_lookup());
    }

    #[test]
    fn source_graph_sort_charges_independent_of_input_order() {
        let mut first = vec![4, 1, 3, 2, 3];
        let mut second = vec![3, 2, 4, 3, 1];
        let mut a = SourceGraphBudget::new(SourceGraphLimits::default());
        let mut b = SourceGraphBudget::new(SourceGraphLimits::default());
        sort_graph_values(&mut first, &mut a, None, Ord::cmp).unwrap();
        sort_graph_values(&mut second, &mut b, None, Ord::cmp).unwrap();
        assert_eq!(first, vec![1, 2, 3, 3, 4]);
        assert_eq!(first, second);
        assert_eq!(a.construction_work, b.construction_work);
        assert!(a.construction_work > 0);
        let mut small = SourceGraphBudget::new(SourceGraphLimits {
            visits_total: 1,
            ..SourceGraphLimits::default()
        });
        assert!(sort_graph_values(&mut second, &mut small, None, Ord::cmp).is_none());
        assert!(small.exhausted);
    }

    #[test]
    fn source_graph_file_keeps_nested_headers_and_import_binders() {
        let source = "package p; import java.util.List; import static java.util.Map.*; \
            interface Marker {} class Parent<X> {} \
            class Outer<T> extends Parent<List<T[]>> implements Marker { \
                private interface Member {} class Inner extends Outer<T> {} \
                void m() { class Local {} } }";
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let graph = source_graph_file(source, &mut budget, None).unwrap();
        let text = |span: (u32, u32)| &source[span.0 as usize..span.1 as usize];
        assert_eq!(graph.imports.len(), 2);
        assert_eq!(graph.imports[0].qualified, "java.util.List");
        assert_eq!(graph.imports[0].simple, "List");
        assert!(!graph.imports[0].is_static && !graph.imports[0].on_demand);
        assert_eq!(graph.imports[1].qualified, "java.util.Map");
        assert!(graph.imports[1].is_static && graph.imports[1].on_demand);
        assert_eq!(
            graph
                .declarations
                .iter()
                .map(|decl| text(decl.name))
                .collect::<Vec<_>>(),
            vec!["Marker", "Parent", "Outer", "Member", "Inner"]
        );
        assert_eq!(graph.declarations[3].parent, Some(2));
        assert_eq!(
            graph.declarations[3].declared_visibility,
            Visibility::Private
        );
        assert_eq!(graph.declarations[4].parent, Some(2));
        let parameters = graph.declarations[2].type_parameters.clone();
        assert_eq!(
            &graph.parameters[parameters.start as usize..parameters.end as usize],
            &["T"]
        );
        assert_eq!(
            graph
                .edges
                .iter()
                .map(|edge| edge.owner)
                .collect::<Vec<_>>(),
            vec![2, 2, 4]
        );
        assert!(
            graph
                .edges
                .iter()
                .all(|edge| graph.syntax[edge.syntax_root as usize].parent.is_none())
        );
        assert!(graph.syntax.iter().any(|part| text(part.span) == "T[]"));
        let duplicate = source_graph_file("class Bad<T, T> {}", &mut budget, None).unwrap();
        assert!(!duplicate.declarations[0].type_parameters_complete);
        assert!(graph.syntax.iter().any(|part| part.array_dimensions == 1));
        assert!(
            graph
                .syntax
                .iter()
                .any(|part| part.leaf_text.as_deref() == Some("T"))
        );
        for (index, part) in graph.syntax.iter().enumerate() {
            assert!(part.subtree_end as usize > index);
            assert!(part.subtree_end as usize <= graph.syntax.len());
            if let Some(parent) = part.parent {
                assert!(index < graph.syntax[parent as usize].subtree_end as usize);
            }
        }
        let mut limited = SourceGraphBudget::new(SourceGraphLimits {
            declarations: 1,
            ..SourceGraphLimits::default()
        });
        assert!(source_graph_file(source, &mut limited, None).is_none());
        assert!(limited.exhausted);
    }

    #[test]
    #[hardwon("#17669: wide hierarchy syntax must charge work while enumerating children")]
    fn source_graph_wide_type_arguments_charge_bounded_construction_work() {
        let source = format!(
            "class Wide extends Base<{}> {{}}",
            (0..1000)
                .map(|i| format!("T{i}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut budget = SourceGraphBudget::new(SourceGraphLimits {
            visits_total: 64,
            ..SourceGraphLimits::default()
        });
        assert!(source_graph_file(&source, &mut budget, None).is_none());
        assert!(budget.exhausted);
        assert_eq!(budget.construction_work, 64);
    }

    #[test]
    fn source_hierarchy_graph_indexes_scopes_before_certifying_edges() {
        let a = "package p; public class A { public class Inner extends B {} }";
        let b = "package p; public class B {}";
        let descriptor = "module java.base { exports p; }";
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let module = source_module_graph(descriptor, &mut budget).unwrap();
        let mut make_entry = |index, path: &str, source| {
            let census =
                crate::analyzer::jvm::java_artifact::source_declaration_index(source).unwrap();
            let graph = source_graph_file(source, &mut budget, None).unwrap();
            assert!(source_graph_matches_index(
                &graph,
                &census.type_scopes,
                &census.package_name,
                source
            ));
            JdkSourceEntry {
                archive_index: index,
                module: "java.base".to_owned(),
                source_path: path.to_owned(),
                package_name: census.package_name,
                type_names: census.type_names,
                type_scopes: census.type_scopes,
                source_graph: Some(graph),
            }
        };
        let entries = vec![(
            "java.base".to_owned(),
            vec![
                make_entry(1, "java.base/p/A.java", a),
                make_entry(2, "java.base/p/B.java", b),
            ],
        )];
        let graph = build_source_hierarchy_graph(
            &entries,
            vec![module],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        assert_eq!(
            graph.nodes.iter().map(|node| node.name).collect::<Vec<_>>(),
            vec!["p.A", "p.A.Inner", "p.B"]
        );
        assert_eq!(graph.nodes[1].parent, Some(0));
        assert_eq!(
            graph.members[graph.nodes[0].member_range.start as usize
                ..graph.nodes[0].member_range.end as usize],
            [1]
        );
        assert!(matches!(
            graph.targets[graph.nodes[1].edge_range.start as usize],
            SourceGraphEdgeTarget::Pending
        ));
        let original_bytes = graph.budget.borrow().bytes;
        graph.begin_source_lookup();
        assert!(graph.reserve_source_lookup_scratch(graph.lookup_scratch_bytes + 37));
        assert_eq!(graph.budget.borrow().bytes, original_bytes + 37);
        assert!(graph.end_source_lookup());
        assert_eq!(
            graph.budget.borrow().bytes,
            original_bytes,
            "lookup scratch must be released"
        );
        graph.begin_source_lookup();
        let beyond_limit = graph.lookup_scratch_bytes + graph.budget.borrow().limits.bytes;
        assert!(!graph.reserve_source_lookup_scratch(beyond_limit));
        assert!(!graph.end_source_lookup());
        assert!(graph.budget.borrow().exhausted);
        let module = || SourceModuleGraph {
            name: "java.base".to_owned(),
            requires: Vec::new(),
            exports: Vec::new(),
        };
        let small = SourceGraphLimits {
            bytes: 1,
            ..SourceGraphLimits::default()
        };
        assert!(
            build_source_hierarchy_graph(
                &entries,
                vec![module()],
                JdkSourceArchiveLayout::ModulePrefixed,
                SourceGraphBudget::new(small),
                None
            )
            .is_none()
        );
        let work = SourceGraphLimits {
            visits_total: 1,
            ..SourceGraphLimits::default()
        };
        assert!(
            build_source_hierarchy_graph(
                &entries,
                vec![module()],
                JdkSourceArchiveLayout::ModulePrefixed,
                SourceGraphBudget::new(work),
                None
            )
            .is_none()
        );
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        assert!(
            build_source_hierarchy_graph(
                &entries,
                vec![module()],
                JdkSourceArchiveLayout::ModulePrefixed,
                SourceGraphBudget::new_with_cancellation(
                    SourceGraphLimits::default(),
                    Some(&cancellation)
                ),
                Some(&cancellation)
            )
            .is_none()
        );
    }

    #[test]
    #[hardwon("#17669: public inherited member types remain accessible through hidden ancestors")]
    fn source_graph_member_access_matches_javac_for_hidden_ancestors() {
        use std::path::Path;
        use std::process::Command;

        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            eprintln!("skipping JDK fixture: javac unavailable");
            return;
        }
        fn write_source(root: &Path, path: &str, source: &str) {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        fn graph_entry(
            path: &str,
            module: &str,
            source: &str,
            budget: &mut SourceGraphBudget,
        ) -> JdkSourceEntry {
            let census =
                crate::analyzer::jvm::java_artifact::source_declaration_index(source).unwrap();
            let graph = source_graph_file(source, budget, None).unwrap();
            assert!(source_graph_matches_index(
                &graph,
                &census.type_scopes,
                &census.package_name,
                source
            ));
            JdkSourceEntry {
                archive_index: 0,
                module: module.to_owned(),
                source_path: path.to_owned(),
                package_name: census.package_name,
                type_names: census.type_names,
                type_scopes: census.type_scopes,
                source_graph: Some(graph),
            }
        }
        fn node_id(graph: &SourceHierarchyGraph<'_>, name: &str) -> u32 {
            let index = graph
                .by_name
                .binary_search_by(|id| graph.nodes[*id as usize].name.cmp(name))
                .unwrap();
            graph.by_name[index]
        }
        fn check_module_graph(hidden: &str, expected: bool) {
            let child = "package api; public class Child extends hidden.Hidden {}";
            let user = "package q; public class Use extends api.Child { public Member value; public api.Child.Member qualified; }";
            let object = "package java.lang; public class Object {}";
            let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
            let modules = [
                "module base { exports api; }",
                "module client { requires base; exports q; }",
                "module java.base { exports java.lang; }",
            ]
            .into_iter()
            .map(|source| source_module_graph(source, &mut budget).unwrap())
            .collect::<Vec<_>>();
            let entries = vec![
                (
                    "base".to_owned(),
                    vec![
                        graph_entry("base/api/Child.java", "base", child, &mut budget),
                        graph_entry("base/hidden/Hidden.java", "base", hidden, &mut budget),
                    ],
                ),
                (
                    "client".to_owned(),
                    vec![graph_entry(
                        "client/q/Use.java",
                        "client",
                        user,
                        &mut budget,
                    )],
                ),
                (
                    "java.base".to_owned(),
                    vec![graph_entry(
                        "java.base/java/lang/Object.java",
                        "java.base",
                        object,
                        &mut budget,
                    )],
                ),
            ];
            let mut graph = build_source_hierarchy_graph(
                &entries,
                modules,
                JdkSourceArchiveLayout::ModulePrefixed,
                budget,
                None,
            )
            .unwrap();
            let packages = ["java.lang", "api", "hidden", "q"]
                .into_iter()
                .map(str::to_owned)
                .collect();
            let stats = graph.certify_source_edges(&packages).unwrap();
            assert_eq!((stats.certified, stats.pending), (2, 0));
            let child = node_id(&graph, "api.Child");
            let user = node_id(&graph, "q.Use");
            let scope = graph
                .canonical_accessible_type(child, user)
                .expect("exported subclass is accessible");
            let lookup = graph.lookup_member(scope, "Member");
            if expected {
                assert!(
                    matches!(lookup, SourceMemberLookup::Present(found) if graph.nodes[found.declaration as usize].name == "hidden.Hidden.Member")
                );
            } else {
                assert!(
                    !matches!(lookup, SourceMemberLookup::Present(_)),
                    "non-public member must not be exposed"
                );
            }
        }
        fn check_product(entries: &[(&str, &str)], expected: Option<&str>) {
            let fixture = tempdir().unwrap();
            let archive = fixture.path().join("src.zip");
            write_zip(&archive, entries);
            let production =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                    .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
            let pack = production.pack.expect("source production path ran");
            let (owner_found, member_type) = pack
                .shards
                .iter()
                .find_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, members, .. } => {
                        let owner = types.iter().find(|ty| ty.name == "q.Use")?;
                        Some((
                            true,
                            members
                                .iter()
                                .find(|member| member.owner == owner.id && member.name == "value")
                                .and_then(|member| member.signature.as_ref())
                                .and_then(|signature| signature.returns.as_ref()),
                        ))
                    }
                    _ => None,
                })
                .unwrap_or((false, None));
            assert!(owner_found, "source owner was extracted");
            if let Some(name) = expected {
                let qualified = pack.shards.iter().find_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, members, .. } => {
                        let owner = types.iter().find(|ty| ty.name == "q.Use")?;
                        members
                            .iter()
                            .find(|member| member.owner == owner.id && member.name == "qualified")
                            .and_then(|member| member.signature.as_ref())
                            .and_then(|signature| signature.returns.as_ref())
                    }
                    _ => None,
                });
                assert!(
                    matches!(qualified, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name: actual, .. }) if actual == name),
                    "qualified={qualified:?}; losses={:?}",
                    production.loss_report
                );
            }
            match expected {
                Some(name) => assert!(
                    matches!(member_type, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name: actual, .. }) if actual == name),
                    "{member_type:?}, losses={:?}",
                    production.loss_report
                ),
                None => {
                    let leaked_qualified = pack.shards.iter().any(|shard| match &shard.payload {
                        AuthoredPayload::DeclarationFacts { types, members, .. } => types
                            .iter()
                            .find(|ty| ty.name == "q.Use")
                            .is_some_and(|owner| {
                                members.iter().any(|member| {
                                    member.owner == owner.id && member.name == "qualified"
                                })
                            }),
                        _ => false,
                    });
                    assert!(
                        !leaked_qualified,
                        "qualified inaccessible member was resolved"
                    );
                    assert!(
                        member_type.is_none(),
                        "inaccessible member was resolved: {member_type:?}"
                    );
                    assert!(
                        !production.loss_report.losses.is_empty(),
                        "unresolved field has a loss"
                    );
                }
            }
        }
        let fixture = tempdir().unwrap();
        let public_hidden = "package hidden; public class Hidden { public static class Member {} }";
        let private_package_hidden =
            "package hidden; public class Hidden { static class Member {} }";
        let module_sources = [
            ("base/module-info.java", "module base { exports api; }"),
            (
                "base/api/Child.java",
                "package api; public class Child extends hidden.Hidden {}",
            ),
            (
                "client/module-info.java",
                "module client { requires base; }",
            ),
            (
                "client/q/Use.java",
                "package q; public class Use extends api.Child { public Member value; public api.Child.Member qualified; }",
            ),
        ];
        for (variant, hidden, expected) in [
            ("public", public_hidden, true),
            ("package", private_package_hidden, false),
        ] {
            let root = fixture.path().join(variant).join("src");
            for (path, source) in module_sources {
                write_source(&root, path, source);
            }
            write_source(&root, "base/hidden/Hidden.java", hidden);
            let output = Command::new("javac")
                .arg("--module-source-path")
                .arg(&root)
                .arg("-d")
                .arg(fixture.path().join(variant).join("classes"))
                .args(["-m", "base,client"])
                .output()
                .unwrap();
            assert_eq!(
                output.status.success(),
                expected,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            if !expected {
                assert!(String::from_utf8_lossy(&output.stderr).contains("Member"));
            }
            check_module_graph(hidden, expected);
            check_product(
                &[
                    (
                        "java.base/module-info.java",
                        "module java.base { exports java.lang; }",
                    ),
                    (
                        "java.base/java/lang/Object.java",
                        "package java.lang; public class Object {}",
                    ),
                    ("base/module-info.java", "module base { exports api; }"),
                    (
                        "base/api/Child.java",
                        "package api; public class Child extends hidden.Hidden {}",
                    ),
                    ("base/hidden/Hidden.java", hidden),
                    (
                        "client/module-info.java",
                        "module client { requires base; exports q; }",
                    ),
                    (
                        "client/q/Use.java",
                        "package q; public class Use extends api.Child { public Member value; public api.Child.Member qualified; }",
                    ),
                ],
                expected.then_some("hidden.Hidden.Member"),
            );
        }
        let package_root = fixture.path().join("package-private-super");
        let hidden = "package p; class Hidden { public static class Member {} }";
        let child = "package p; public class PublicChild extends Hidden {}";
        let user = "package q; public class Use extends p.PublicChild { public Member value; public p.PublicChild.Member qualified; }";
        for (path, source) in [
            ("p/Hidden.java", hidden),
            ("p/PublicChild.java", child),
            ("q/Use.java", user),
        ] {
            write_source(&package_root, path, source);
        }
        let output = Command::new("javac")
            .arg("-d")
            .arg(package_root.join("classes"))
            .arg(package_root.join("p/Hidden.java"))
            .arg(package_root.join("p/PublicChild.java"))
            .arg(package_root.join("q/Use.java"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let module = source_module_graph(
            "module java.base { exports p; exports q; exports java.lang; }",
            &mut budget,
        )
        .unwrap();
        let entries = vec![(
            "java.base".to_owned(),
            vec![
                graph_entry("p/Hidden.java", "java.base", hidden, &mut budget),
                graph_entry("p/PublicChild.java", "java.base", child, &mut budget),
                graph_entry("q/Use.java", "java.base", user, &mut budget),
                graph_entry(
                    "java/lang/Object.java",
                    "java.base",
                    "package java.lang; public class Object {}",
                    &mut budget,
                ),
            ],
        )];
        let mut graph = build_source_hierarchy_graph(
            &entries,
            vec![module],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        let packages = ["java.lang", "p", "q"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let stats = graph.certify_source_edges(&packages).unwrap();
        assert_eq!((stats.certified, stats.pending), (2, 0));
        let child_id = node_id(&graph, "p.PublicChild");
        let user_id = node_id(&graph, "q.Use");
        let scope = graph
            .canonical_accessible_type(child_id, user_id)
            .expect("public subclass is accessible");
        assert!(
            matches!(graph.lookup_member(scope, "Member"), SourceMemberLookup::Present(found) if graph.nodes[found.declaration as usize].name == "p.Hidden.Member")
        );
        check_product(
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports p; exports q; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/p/Hidden.java", hidden),
                ("java.base/p/PublicChild.java", child),
                ("java.base/q/Use.java", user),
            ],
            Some("p.Hidden.Member"),
        );
    }

    #[test]
    #[hardwon("#17669: inherited JDK member types were withheld from source signatures")]
    fn jdk_source_inherited_member_types_match_javac() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skipping JDK fixture: javac unavailable");
            return;
        }
        let source = r#"package api;
class Ancestor { public static class Entry<K,V> {} protected static class Visible {} private static class String {} }
interface Root { class Shared {} }
interface Left extends Root {}
interface Right extends Root {}
public class Derived extends Ancestor implements Left, Right {
    public Entry<String, String> value;
    public Shared diamond;
    public Visible protectedMember;
    public String ordinary;
}"#;
        let fixture = tempdir().unwrap();
        let java = fixture.path().join("Derived.java");
        std::fs::write(&java, source).unwrap();
        let javac = Command::new("javac")
            .arg("-d")
            .arg(fixture.path().join("classes"))
            .arg(java)
            .output()
            .unwrap();
        assert!(
            javac.status.success(),
            "{}",
            String::from_utf8_lossy(&javac.stderr)
        );
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/String.java",
                    "package java.lang; public final class String {}",
                ),
                ("java.base/api/Derived.java", source),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        let members = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => {
                    let owner = types.iter().find(|ty| ty.name == "api.Derived")?;
                    Some(
                        members
                            .iter()
                            .filter(|member| member.owner == owner.id)
                            .collect::<Vec<_>>(),
                    )
                }
                _ => None,
            })
            .expect("public source owner exists");
        for (field, expected) in [
            ("value", "api.Ancestor.Entry"),
            ("diamond", "api.Root.Shared"),
            ("protectedMember", "api.Ancestor.Visible"),
            ("ordinary", "java.lang.String"),
        ] {
            let value = members
                .iter()
                .find(|member| member.name == field)
                .and_then(|member| {
                    member
                        .signature
                        .as_ref()
                        .and_then(|signature| signature.returns.as_ref())
                });
            assert!(
                matches!(value, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) if name == expected),
                "{field}: {value:?}; losses={:?}",
                production.loss_report
            );
        }
        let generic = members
            .iter()
            .find(|member| member.name == "value")
            .and_then(|member| member.signature.as_ref())
            .and_then(|signature| signature.returns.as_ref());
        assert!(
            matches!(generic,
            Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { arguments, .. })
                if arguments.len() == 2 && arguments.iter().all(|argument| matches!(argument,
                    brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }
                        if name == "java.lang.String"))),
            "inherited generic arguments must keep their certified identities: {generic:?}"
        );
    }

    #[test]
    #[hardwon(
        "#17669: 43322049753 certified cross-module static import was dropped during emission"
    )]
    fn jdk_source_cross_module_static_import_emits_certified_hierarchy() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skipping JDK fixture: javac unavailable");
            return;
        }
        let fixture = tempdir().unwrap();
        let root = fixture.path();
        let files = [
            ("alpha/module-info.java", "module alpha { exports p; }"),
            (
                "alpha/p/Outer.java",
                "package p; public class Outer { public static class Base {} }",
            ),
            (
                "beta/module-info.java",
                "module beta { requires alpha; exports q; }",
            ),
            (
                "beta/q/Child.java",
                "package q; import static p.Outer.Base; public class Child extends Base { public Base value; }",
            ),
        ];
        for (name, source) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let output = Command::new("javac")
            .arg("--module-source-path")
            .arg(root)
            .arg("-d")
            .arg(root.join("classes"))
            .args(files.iter().map(|(name, _)| root.join(name)))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let archive = root.join("src.zip");
        let mut entries = files.to_vec();
        entries.extend([
            (
                "java.base/module-info.java",
                "module java.base { exports java.lang; }",
            ),
            (
                "java.base/java/lang/Object.java",
                "package java.lang; public class Object {}",
            ),
        ]);
        write_zip(&archive, &entries);
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        let child = types.iter().find(|ty| ty.name == "q.Child").unwrap();
        let base = types.iter().find(|ty| ty.name == "p.Outer.Base").unwrap();
        assert!(child.hierarchy.iter().any(|edge| matches!(&edge.target,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &base.id)),
            "hierarchy={:?}; losses={:?}", child.hierarchy, production.loss_report);
        let field = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members
                    .iter()
                    .find(|member| member.owner == child.id && member.name == "value"),
                _ => None,
            })
            .expect("field exists");
        assert!(
            matches!(field.signature.as_ref().and_then(|signature| signature.returns.as_ref()),
            Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) if name == "p.Outer.Base"),
            "field={field:?}; losses={:?}",
            production.loss_report
        );
    }

    #[test]
    #[hardwon(
        "#17669: illegal final and mismatched supertype edges must not certify inherited members"
    )]
    fn jdk_source_illegal_supertype_edges_do_not_supply_members() {
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports api; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Base.java",
                    "package api; public final class Base { public static class Nested {} }",
                ),
                (
                    "java.base/api/Concrete.java",
                    "package api; public class Concrete { public static class Nested {} }",
                ),
                (
                    "java.base/api/Face.java",
                    "package api; public interface Face { class Nested {} }",
                ),
                (
                    "java.base/api/Derived.java",
                    "package api; public class Derived extends Base { public Nested field; }",
                ),
                (
                    "java.base/api/WrongImplements.java",
                    "package api; public class WrongImplements implements Concrete { public Nested field; }",
                ),
                (
                    "java.base/api/WrongExtends.java",
                    "package api; public class WrongExtends extends Face { public Nested field; }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        for name in ["api.Derived", "api.WrongImplements", "api.WrongExtends"] {
            let (types, members) = pack
                .shards
                .iter()
                .find_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, members, .. }
                        if types.iter().any(|ty| ty.name == name) =>
                    {
                        Some((types, members))
                    }
                    _ => None,
                })
                .expect("public owner exists");
            let owner = types.iter().find(|ty| ty.name == name).unwrap();
            assert!(
                members
                    .iter()
                    .all(|member| member.owner != owner.id || member.name != "field"),
                "{name}: field must stay withheld"
            );
            assert!(
                production
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss,
                ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str().starts_with(name))),
                "{name}: {:?}",
                production.loss_report
            );
        }
    }

    #[test]
    #[hardwon("#18137: on-demand member imports must not silently resolve to java.lang")]
    fn jdk_source_on_demand_member_imports_follow_graph_proofs() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skipping JDK fixture: javac unavailable");
            return;
        }
        let root = tempdir().unwrap();
        let files = [
            (
                "q/Base.java",
                "package q; public class Base { public static class Nested {} public static class String {} }",
            ),
            (
                "q/Holder.java",
                "package q; public class Holder extends Base {}",
            ),
            ("q/Clean.java", "package q; public class Clean {}"),
            ("s/Nested.java", "package s; public class Nested {}"),
            (
                "r/Single.java",
                "package r; import static q.Holder.Nested; public class Single { public Nested value; }",
            ),
            (
                "r/TypeShadow.java",
                "package r; import q.Holder.*; public class TypeShadow { public String value; }",
            ),
            (
                "r/TypeOther.java",
                "package r; import q.Holder.*; import s.*; public class TypeOther { public Nested value; }",
            ),
            (
                "q/Clash.java",
                "package q; public class Clash { public static class String {} }",
            ),
            (
                "r/Inherited.java",
                "package r; import static q.Holder.*; public class Inherited { public Nested value; }",
            ),
            (
                "r/Absent.java",
                "package r; import static q.Clean.*; public class Absent { public String value; }",
            ),
            (
                "r/TypeInherited.java",
                "package r; import q.Base.*; public class TypeInherited { public Nested value; }",
            ),
            (
                "r/Higher.java",
                "package r; import java.lang.String; import static q.Clash.*; public class Higher { public String value; }",
            ),
        ];
        for (name, source) in files {
            let path = root.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let output = Command::new("javac")
            .arg("-d")
            .arg(root.path().join("classes"))
            .args(files.iter().map(|(name, _)| root.path().join(name)))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // javac accepts the inherited member through static on-demand above,
        // but rejects it through type-on-demand on the same subclass.
        let inherited_bad = root.path().join("r/TypeMiss.java");
        std::fs::write(
            &inherited_bad,
            "package r; import q.Holder.*; public class TypeMiss { Nested value; }",
        )
        .unwrap();
        let output = Command::new("javac")
            .arg("-cp")
            .arg(root.path().join("classes"))
            .arg("-d")
            .arg(root.path().join("classes"))
            .arg(&inherited_bad)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "javac must reject inherited type-on-demand member"
        );
        let bad = root.path().join("r/Ambiguous.java");
        std::fs::write(
            &bad,
            "package r; import static q.Clash.*; public class Ambiguous { String value; }",
        )
        .unwrap();
        let output = Command::new("javac")
            .arg("-cp")
            .arg(root.path().join("classes"))
            .arg("-d")
            .arg(root.path().join("classes"))
            .arg(&bad)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "javac must reject on-demand ambiguity"
        );
        let competing = root.path().join("q/String.java");
        std::fs::write(&competing, "package q; public class String {}").unwrap();
        let type_bad = root.path().join("r/TypeAmbiguous.java");
        std::fs::write(
            &type_bad,
            "package r; import q.*; public class TypeAmbiguous { String value; }",
        )
        .unwrap();
        let output = Command::new("javac")
            .arg("-cp")
            .arg(root.path().join("classes"))
            .arg("-d")
            .arg(root.path().join("classes"))
            .arg(&competing)
            .arg(&type_bad)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "javac must reject type-on-demand ambiguity"
        );
        let archive = root.path().join("src.zip");
        let paths = files
            .iter()
            .map(|(path, _)| format!("java.base/{path}"))
            .collect::<Vec<_>>();
        let mut entries = paths
            .iter()
            .zip(files.iter())
            .map(|(path, (_, source))| (path.as_str(), *source))
            .collect::<Vec<_>>();
        entries.extend([
            ("java.base/module-info.java", "module java.base { exports java.lang; exports q; exports r; exports s; }"),
            ("java.base/java/lang/Object.java", "package java.lang; public class Object {}"),
            ("java.base/java/lang/String.java", "package java.lang; public class String {}"),
            ("java.base/r/Ambiguous.java", "package r; import static q.Clash.*; public class Ambiguous { public String value; }"),
            ("java.base/q/Open.java", "package q; public class Open extends Missing {}"),
            ("java.base/r/TypeMiss.java", "package r; import q.Holder.*; public class TypeMiss { public Nested value; }"),
            ("java.base/r/OpenUse.java", "package r; import static q.Open.*; public class OpenUse { public String value; }"),
            ("java.base/q/String.java", "package q; public class String {}"),
            ("java.base/r/TypeAmbiguous.java", "package r; import q.*; public class TypeAmbiguous { public String value; }"),
        ]);
        write_zip(&archive, &entries);
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        for (owner_name, expected) in [
            ("r.Inherited", Some("q.Base.Nested")),
            ("r.Single", Some("q.Base.Nested")),
            ("r.TypeShadow", None),
            ("r.TypeOther", None),
            ("r.TypeInherited", Some("q.Base.Nested")),
            ("r.Higher", Some("java.lang.String")),
            ("r.Absent", Some("java.lang.String")),
            ("r.Ambiguous", None),
            ("r.TypeMiss", None),
            ("r.OpenUse", None),
            ("r.TypeAmbiguous", None),
        ] {
            let (types, members) = pack
                .shards
                .iter()
                .find_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, members, .. }
                        if types.iter().any(|ty| ty.name == owner_name) =>
                    {
                        Some((types, members))
                    }
                    _ => None,
                })
                .expect("owner exists");
            let owner = types.iter().find(|ty| ty.name == owner_name).unwrap();
            let value = members
                .iter()
                .find(|member| member.owner == owner.id && member.name == "value")
                .and_then(|member| member.signature.as_ref())
                .and_then(|signature| signature.returns.as_ref());
            match expected {
                Some(expected) => assert!(
                    matches!(value, Some(TypeRef::Named { name, .. }) if name == expected),
                    "{owner_name} value={value:?}, losses={:?}",
                    production.loss_report
                ),
                None => assert!(value.is_none(), "{owner_name} value={value:?}"),
            }
        }
    }

    #[test]
    #[hardwon("#17669: inherited enclosing members shadow type parameters in nested headers")]
    fn jdk_source_nested_header_member_precedence_matches_javac() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            eprintln!("skipping JDK fixture: javac unavailable");
            return;
        }
        let b = "package api; public class B { public static class T {} }";
        let c = "package api; public class C<T> extends B { public T value; public abstract class N implements Comparable<T> {} }";
        let d = "package api; public class D<T> { public static class T {} public T value; public abstract class N implements Comparable<T> {} }";
        let open = "package api; public class Open<T> extends Missing { public abstract class N implements Comparable<T> {} }";
        let fixture = tempdir().unwrap();
        for (name, source) in [("B.java", b), ("C.java", c), ("D.java", d)] {
            std::fs::write(fixture.path().join(name), source).unwrap();
        }
        let classes = fixture.path().join("classes");
        let javac = Command::new("javac")
            .arg("-d")
            .arg(&classes)
            .args(["B.java", "C.java", "D.java"].map(|name| fixture.path().join(name)))
            .output()
            .unwrap();
        assert!(
            javac.status.success(),
            "{}",
            String::from_utf8_lossy(&javac.stderr)
        );
        for (name, expected) in [
            ("api.C", "TT;"),
            ("api.C$N", "Ljava/lang/Comparable<Lapi/B$T;>;"),
            ("api.D", "Lapi/D$T;"),
            ("api.D$N", "Ljava/lang/Comparable<Lapi/D$T;>;"),
        ] {
            let output = Command::new("javap")
                .args(["-p", "-v", "-classpath"])
                .arg(&classes)
                .arg(name)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(expected), "{name}: {text}");
        }
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/Comparable.java",
                    "package java.lang; public interface Comparable<T> {}",
                ),
                ("java.base/api/B.java", b),
                ("java.base/api/C.java", c),
                ("java.base/api/D.java", d),
                ("java.base/api/Open.java", open),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        let (types, members) = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => Some((types, members)),
                _ => None,
            })
            .expect("declaration facts");
        let ty = |name: &str| {
            types
                .iter()
                .find(|ty| ty.name == name)
                .unwrap_or_else(|| panic!("missing {name}"))
        };
        for (owner, expected) in [("api.C", None), ("api.D", Some("api.D.T"))] {
            let field = members
                .iter()
                .find(|member| member.owner == ty(owner).id && member.name == "value")
                .and_then(|member| member.signature.as_ref())
                .and_then(|signature| signature.returns.as_ref())
                .expect("field type");
            match expected {
                None => assert!(
                    matches!(field, TypeRef::TypeParameter { name } if name == "T"),
                    "{field:?}"
                ),
                Some(expected) => assert!(
                    matches!(field, TypeRef::Named { name, .. } if name == expected),
                    "{field:?}"
                ),
            }
        }
        for (owner, expected) in [("api.C.N", "api.B.T"), ("api.D.N", "api.D.T")] {
            let hierarchy = &ty(owner).hierarchy;
            assert!(hierarchy.iter().any(|edge| matches!(&edge.target,
                TypeRef::Declared { id, arguments, .. } if id == &ty("java.lang.Comparable").id
                    && matches!(arguments.as_slice(), [TypeRef::Named { name, .. }] if name == expected))),
                "{owner}: {hierarchy:?}; losses={:?}", production.loss_report);
        }
        let open = ty("api.Open.N");
        assert!(
            !open
                .jvm_inventory
                .as_ref()
                .is_some_and(|inventory| inventory.supertypes_complete),
            "an open inherited proof must not fall back to the enclosing type parameter: {open:?}"
        );
    }

    #[test]
    #[hardwon(
        "#17669: a method type variable qualifier must not resolve to an enclosing member type"
    )]
    fn jdk_source_type_variable_member_selection_stays_open() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let source = "package api; class P { public static class Member {} } public class C { public static class T { public static class Member {} } public <T extends P> T.Member value() { return null; } }";
        let fixture = tempdir().unwrap();
        let java = fixture.path().join("C.java");
        std::fs::write(&java, source).unwrap();
        let output = Command::new("javac")
            .arg("-d")
            .arg(fixture.path().join("classes"))
            .arg(java)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = Command::new("javap")
            .arg("-private")
            .arg("-classpath")
            .arg(fixture.path().join("classes"))
            .arg("api.C")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("api.P$Member"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/C.java", source),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.losses.is_empty());
        let pack = production.pack.expect("source producer ran");
        let value_exists = pack.shards.iter().find_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => {
                let owner = types.iter().find(|ty| ty.name == "api.C")?;
                Some(
                    members
                        .iter()
                        .any(|member| member.owner == owner.id && member.name == "value"),
                )
            }
            _ => None,
        });
        assert_eq!(
            value_exists,
            Some(false),
            "must not publish the enclosing T.Member"
        );
    }

    #[test]
    #[hardwon("#17669: on-demand imports must not block nearer source type bindings")]
    fn jdk_source_single_and_package_types_precede_static_on_demand() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let fixture = tempdir().unwrap();
        let root = fixture.path();
        let files = [
            ("p/Local.java", "package p; public class Local {}"),
            ("p/Imported.java", "package p; public class Imported {}"),
            ("q/Imported.java", "package q; public class Imported {}"),
            ("p/StaticType.java", "package p; public class StaticType {}"),
            (
                "q/Holder.java",
                "package q; public class Holder { public static class StaticType {} }",
            ),
            (
                "q/Wild.java",
                "package q; public class Wild { public static class Local {} public static class Imported {} public static class OnlyOnDemand {} }",
            ),
            (
                "p/C.java",
                "package p; import q.Imported; import static q.Wild.*; public class C extends Imported {}",
            ),
            (
                "p/D.java",
                "package p; import static q.Wild.*; public class D extends Local {}",
            ),
            (
                "p/E.java",
                "package p; import static q.Holder.StaticType; import static q.Wild.*; public class E extends StaticType { public StaticType value; }",
            ),
            (
                "p/ShadowBase.java",
                "package p; public class ShadowBase { public static class StaticType {} }",
            ),
            (
                "p/Shadow.java",
                "package p; import static q.Holder.StaticType; public class Shadow extends ShadowBase { public StaticType value; }",
            ),
            (
                "p/Negative.java",
                "package p; import static q.Wild.*; public class Negative extends OnlyOnDemand {}",
            ),
        ];
        for (path, source) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let mut javac = Command::new("javac");
        javac.arg("-d").arg(root.join("classes"));
        for (path, _) in files {
            javac.arg(root.join(path));
        }
        let output = javac.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for (class, expected) in [
            ("p.C", "extends q.Imported"),
            ("p.D", "extends p.Local"),
            ("p.E", "extends q.Holder$StaticType"),
            ("p.Shadow", "extends p.ShadowBase"),
            ("p.Negative", "extends q.Wild$OnlyOnDemand"),
        ] {
            let output = Command::new("javap")
                .arg("-classpath")
                .arg(root.join("classes"))
                .arg(class)
                .output()
                .unwrap();
            assert!(output.status.success());
            if class == "p.E" {
                assert!(
                    String::from_utf8_lossy(&output.stdout).contains("q.Holder$StaticType value")
                );
            }
            if class == "p.Shadow" {
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains("p.ShadowBase$StaticType value")
                );
            }
            assert!(
                String::from_utf8_lossy(&output.stdout).contains(expected),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
        let archive = root.join("src.zip");
        let mut sources = vec![
            (
                "java.base/module-info.java",
                "module java.base { exports p; exports q; exports java.lang; }",
            ),
            (
                "java.base/java/lang/Object.java",
                "package java.lang; public class Object {}",
            ),
        ];
        let paths = files
            .iter()
            .map(|(path, _)| format!("java.base/{path}"))
            .collect::<Vec<_>>();
        sources.extend(
            paths
                .iter()
                .zip(files.iter())
                .map(|(path, (_, source))| (path.as_str(), *source)),
        );
        sources.push(("java.base/p/Unproven.java", "package p; import static q.Holder.StaticType; public class Unproven extends Missing { public StaticType value; }"));
        write_zip(&archive, &sources);
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(
                &request(archive.clone()),
                &ArtifactProducerLimits::default(),
            );
        let pack = production.pack.expect("source producer ran");
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        for (owner, parent) in [
            ("p.C", "q.Imported"),
            ("p.D", "p.Local"),
            ("p.E", "q.Holder.StaticType"),
        ] {
            let owner = types
                .iter()
                .find(|ty| ty.name == owner)
                .expect("source owner");
            let parent = types
                .iter()
                .find(|ty| ty.name == parent)
                .expect("source parent");
            assert!(owner.hierarchy.iter().any(|edge| matches!(&edge.target,
                brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &parent.id)),
                "{} hierarchy={:?}, losses={:?}", owner.name, owner.hierarchy, production.loss_report);
        }
        let e = types.iter().find(|ty| ty.name == "p.E").expect("E");
        let field = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members
                    .iter()
                    .find(|member| member.owner == e.id && member.name == "value"),
                _ => None,
            })
            .and_then(|member| member.signature.as_ref())
            .and_then(|signature| signature.returns.as_ref());
        assert!(
            matches!(field, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) if name == "q.Holder.StaticType"),
            "a proven inherited miss must permit the single-static import: {field:?}; losses={:?}",
            production.loss_report
        );
        let shadow = types
            .iter()
            .find(|ty| ty.name == "p.Shadow")
            .expect("Shadow");
        let shadow_field = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members
                    .iter()
                    .find(|member| member.owner == shadow.id && member.name == "value"),
                _ => None,
            })
            .and_then(|member| member.signature.as_ref())
            .and_then(|signature| signature.returns.as_ref());
        assert!(
            matches!(shadow_field, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) if name == "p.ShadowBase.StaticType"),
            "the inherited member must shadow the import: {shadow_field:?}"
        );
        let unproven = types
            .iter()
            .find(|ty| ty.name == "p.Unproven")
            .expect("Unproven");
        assert!(
            !pack.shards.iter().any(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members
                    .iter()
                    .any(|member| member.owner == unproven.id && member.name == "value"),
                _ => false,
            }),
            "an open inherited proof must withhold the imported type"
        );
        let limits = ArtifactProducerLimits::default();
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &archive, &limits,
            )
            .unwrap();
        let mut evidence = crate::analyzer::jvm::external::JvmMergeEvidence::default();
        let no_graph = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_loaded_artifact_inner(
                &request(archive),
                &limits,
                None,
                &artifact,
                &mut evidence,
                (
                    usize::MAX,
                    SourceGraphLimits {
                        bytes: 1,
                        ..SourceGraphLimits::default()
                    },
                ),
            );
        assert!(
            no_graph
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped)),
            "budget refusal must report an open loss"
        );
        let incomplete_pack = no_graph.pack.expect("the budget-refused source path ran");
        assert!(
            !incomplete_pack
                .shards
                .iter()
                .any(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { members, .. } => members
                        .iter()
                        .any(|member| member.owner == e.id && member.name == "value"),
                    _ => false,
                }),
            "without a graph the single-static type cannot be certified"
        );
        let negative = types
            .iter()
            .find(|ty| ty.name == "p.Negative")
            .expect("owner");
        let nested = types
            .iter()
            .find(|ty| ty.name == "q.Wild.OnlyOnDemand")
            .expect("imported member");
        assert!(negative.hierarchy.iter().any(|edge| matches!(&edge.target,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &nested.id)),
            "static on-demand binding must now be proven: {:?}", negative.hierarchy);
    }

    #[test]
    #[hardwon("#18437: nested cycle cannot prove an on-demand member absent")]
    fn source_graph_nested_cycle_refuses_on_demand_absence() {
        let sources = [
            (
                "java.base/java/lang/Object.java",
                "package java.lang; public class Object {}",
            ),
            (
                "java.base/api/Outer.java",
                "package api; public class Outer { public class A extends Outer.B { public class NonStatic {} } public class B extends Outer.A {} public class Fine {} }",
            ),
            (
                "java.base/api/Use.java",
                "package api; import api.Outer.A.*; import api.Outer.B.*; public class Use {}",
            ),
            (
                "java.base/api/StaticUse.java",
                "package api; import static api.Outer.A.*; public class StaticUse {}",
            ),
        ];
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let entries = sources
            .iter()
            .map(|(path, source)| {
                let census =
                    crate::analyzer::jvm::java_artifact::source_declaration_index(source).unwrap();
                JdkSourceEntry {
                    archive_index: 0,
                    module: "java.base".to_owned(),
                    source_path: (*path).to_owned(),
                    package_name: census.package_name,
                    type_names: census.type_names,
                    type_scopes: census.type_scopes,
                    source_graph: Some(source_graph_file(source, &mut budget, None).unwrap()),
                }
            })
            .collect();
        let entries = vec![("java.base".to_owned(), entries)];
        let module = source_module_graph(
            "module java.base { exports java.lang; exports api; }",
            &mut budget,
        )
        .unwrap();
        let mut graph = build_source_hierarchy_graph(
            &entries,
            vec![module],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        let packages = ["java.lang".to_owned(), "api".to_owned()]
            .into_iter()
            .collect();
        graph.certify_source_edges(&packages).unwrap();
        let a = graph.declaration_id("api.Outer.A").unwrap().unwrap();
        let b = graph.declaration_id("api.Outer.B").unwrap().unwrap();
        let fine = graph.declaration_id("api.Outer.Fine").unwrap().unwrap();
        for (owner, target) in [(a, b), (b, a)] {
            let edges = graph.nodes[owner as usize].edge_range.clone();
            assert_eq!(edges.len(), 1);
            assert!(
                matches!(graph.targets[edges.start as usize], SourceGraphEdgeTarget::Certified(id) if id == target)
            );
            assert_ne!(graph.cycle_affected.as_ref().unwrap()[owner as usize], 0);
            let scope = graph.lexical_scope(owner, owner).unwrap();
            assert!(matches!(
                graph.inherited_member(scope, "Missing").lookup,
                SourceMemberLookup::Open
            ));
            // #18739: the reader's visited-set walker can answer empty on a cycle;
            // neither the producer lookup nor an import may treat that as absence.
            assert!(matches!(
                graph.lookup_member(scope, "Missing"),
                SourceMemberLookup::Open
            ));
            assert!(
                !graph
                    .member_cache
                    .borrow()
                    .contains_key(&(owner, owner, false, false))
            );
        }
        assert_eq!(graph.cycle_affected.as_ref().unwrap()[fine as usize], 0);
        let fine_scope = graph.lexical_scope(fine, fine).unwrap();
        assert!(matches!(
            graph.lookup_member(fine_scope, "Missing"),
            SourceMemberLookup::Absent
        ));
        let use_id = graph.declaration_id("api.Use").unwrap().unwrap();
        assert!(matches!(
            graph
                .import_simple_binding(use_id, "Missing", &packages)
                .kind,
            SourceBindingKind::Open
        ));
        assert!(matches!(
            graph.named_type("api.Outer.Fine", use_id),
            SourceMemberLookup::Present(_)
        ));
        let static_use = graph.declaration_id("api.StaticUse").unwrap().unwrap();
        assert!(matches!(
            graph
                .import_simple_binding(static_use, "NonStatic", &packages)
                .kind,
            SourceBindingKind::Open
        ));

        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        let mut all = sources.to_vec();
        all.push((
            "java.base/module-info.java",
            "module java.base { exports java.lang; exports api; }",
        ));
        write_zip(&archive, &all);
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Complete);
        assert!(
            production.loss_report.exhaustive && production.loss_report.losses.is_empty(),
            "{:?}",
            production.loss_report
        );
    }

    #[test]
    #[hardwon(
        "#18437: cycle containment preserves unrelated source owners and refuses cyclic absence"
    )]
    fn source_graph_cycle_residue_and_inherited_header_stay_local() {
        let sources = [
            (
                "java.base/java/lang/Object.java",
                "package java.lang; public class Object {}",
            ),
            (
                "java.base/api/Map.java",
                "package api; public interface Map {}",
            ),
            (
                "java.base/api/RouteI1.java",
                "package api; public interface RouteI1 extends RouteI2 {}",
            ),
            (
                "java.base/api/RouteI2.java",
                "package api; public interface RouteI2 extends RouteI1 {}",
            ),
            (
                "java.base/api/RouteCycleLeaf.java",
                "package api; public class RouteCycleLeaf implements RouteI1 {}",
            ),
            (
                "java.base/api/CycleInterface.java",
                "package api; public interface CycleInterface extends Map, CycleInterface {}",
            ),
            (
                "java.base/api/CycleLeaf.java",
                "package api; public class CycleLeaf implements CycleInterface {}",
            ),
            (
                "java.base/api/Outer.java",
                "package api; public class Outer implements RouteI1 { public class Child extends Missing {} }",
            ),
        ];
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let entries = sources
            .iter()
            .map(|(path, source)| {
                let census =
                    crate::analyzer::jvm::java_artifact::source_declaration_index(source).unwrap();
                JdkSourceEntry {
                    archive_index: 0,
                    module: "java.base".to_owned(),
                    source_path: (*path).to_owned(),
                    package_name: census.package_name,
                    type_names: census.type_names,
                    type_scopes: census.type_scopes,
                    source_graph: Some(source_graph_file(source, &mut budget, None).unwrap()),
                }
            })
            .collect();
        let entries = vec![("java.base".to_owned(), entries)];
        let module = source_module_graph(
            "module java.base { exports java.lang; exports api; }",
            &mut budget,
        )
        .unwrap();
        let mut graph = build_source_hierarchy_graph(
            &entries,
            vec![module],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        let packages = ["java.lang".to_owned(), "api".to_owned()]
            .into_iter()
            .collect();
        graph.certify_source_edges(&packages).unwrap();
        let affected = graph.cycle_affected.as_ref().unwrap();
        for name in [
            "api.RouteI1",
            "api.RouteI2",
            "api.RouteCycleLeaf",
            "api.CycleInterface",
            "api.CycleLeaf",
            "api.Outer",
            "api.Outer.Child",
        ] {
            let id = graph.declaration_id(name).unwrap().unwrap();
            assert_ne!(affected[id as usize], 0, "{name} must be affected");
        }
        let map = graph.declaration_id("api.Map").unwrap().unwrap();
        assert_eq!(
            affected[map as usize], 0,
            "a supertype of a cycle is not affected"
        );
        // #18739: the legacy external policy can return a closed empty answer
        // on these same cyclic edge shapes. The producer guard must win.
        struct LegacyCycle;
        impl MemberTypeGraph for LegacyCycle {
            type Node = u8;
            type VisitKey = u8;
            type ActiveKey = u8;
            type Member = u8;
            fn visit_key(&self, node: &u8) -> u8 {
                *node
            }
            fn active_key(&self, node: &u8) -> u8 {
                *node
            }
            fn direct_member(&self, _: &u8) -> Result<DirectMemberType<u8>, ()> {
                Ok(DirectMemberType::Absent)
            }
            fn push_direct_supertypes(
                &self,
                node: &u8,
                push: &mut dyn FnMut(u8),
            ) -> Result<(), ()> {
                push(1 - *node);
                Ok(())
            }
            fn same_member(&self, left: &u8, right: &u8) -> bool {
                left == right
            }
        }
        assert!(
            inherited_member_types(&LegacyCycle, vec![0], 256, MemberTypeCyclePolicy::Ignore)
                .unwrap()
                .is_empty()
        );
        for name in ["api.RouteCycleLeaf", "api.CycleInterface"] {
            let id = graph.declaration_id(name).unwrap().unwrap();
            let scope = graph.lexical_scope(id, id).unwrap();
            // #18739: Ignore can report an empty answer for a cycle; a source
            // absence proof must not use it on a cyclic graph.
            assert!(matches!(
                graph.lookup_member(scope, "NotDeclared"),
                SourceMemberLookup::Open
            ));
            assert!(
                !graph
                    .member_cache
                    .borrow()
                    .contains_key(&(id, id, false, false))
            );
        }
        let scope = graph.lexical_scope(map, map).unwrap();
        assert!(matches!(
            graph.lookup_member(scope, "NotDeclared"),
            SourceMemberLookup::Absent
        ));

        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        let mut all = sources.to_vec();
        all.push((
            "java.base/module-info.java",
            "module java.base { exports java.lang; exports api; }",
        ));
        write_zip(&archive, &all);
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(production.loss_report.exhaustive);
        assert!(
            matches!(production.loss_report.losses.as_slice(),
            [ProductionLoss::VerifiedDeclaration { key, reason }]
            if key.as_str() == "api.Outer.Child" && reason == "unsupported hierarchy type"),
            "{:?}",
            production.loss_report
        );
        let affected_names = production
            .diagnostics
            .iter()
            .filter(|d| d.code == "jdk.source.cycle_affected")
            .filter_map(|d| d.declaration.as_deref())
            .collect::<Vec<_>>();
        assert!(
            affected_names.contains(&"api.Outer.Child"),
            "{affected_names:?}"
        );
        assert!(!affected_names.contains(&"api.Map"), "{affected_names:?}");
        assert!(
            affected_names.windows(2).all(|pair| pair[0] < pair[1]),
            "{affected_names:?}"
        );

        // A real unsupported member alongside a cycle-only header must still
        // make the archive partial; only the proven cycle event is contained.
        let mixed_archive = root.path().join("mixed.zip");
        let mixed = all.iter().map(|&(path, source)| {
            if path == "java.base/api/Outer.java" {
                (path, "package api; public class Outer implements RouteI1 { public class Child extends Missing { public MissingField value; } }")
            } else { (path, source) }
        }).collect::<Vec<_>>();
        write_zip(&mixed_archive, &mixed);
        let mixed = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(mixed_archive), &ArtifactProducerLimits::default());
        assert_eq!(mixed.completeness, Completeness::Partial);
        assert!(mixed.loss_report.losses.iter().any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { key, reason } if key.as_str() == "api.Outer.Child" && reason == "unsupported field type")), "{:?}", mixed.loss_report);

        let signature_archive = root.path().join("signature.zip");
        let mut signature = all.iter().map(|&(path, source)| {
            if path == "java.base/api/RouteI1.java" {
                (path, "package api; public interface RouteI1 extends RouteI2 { String sample(); }")
            } else { (path, source) }
        }).collect::<Vec<_>>();
        signature.push((
            "java.base/java/lang/String.java",
            "package java.lang; public final class String {}",
        ));
        signature.push((
            "java.base/api/Good.java",
            "package api; public class Good { public String value; }",
        ));
        write_zip(&signature_archive, &signature);
        let signature = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(
                &request(signature_archive),
                &ArtifactProducerLimits::default(),
            );
        assert_eq!(signature.completeness, Completeness::Partial);
        assert!(signature.loss_report.exhaustive);
        assert_eq!(
            signature.loss_report.losses.len(),
            2,
            "{:?}",
            signature.loss_report
        );
        for (owner, expected_reason) in [
            ("api.Outer.Child", "unsupported hierarchy type"),
            ("api.RouteI1.sample", "unsupported return type"),
        ] {
            assert!(signature.loss_report.losses.iter().any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { key, reason } if key.as_str() == owner && reason == expected_reason)), "{:?}", signature.loss_report);
        }
        let pack = signature.pack.expect("source producer ran");
        let (types, members) = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. }
                    if types.iter().any(|ty| ty.name == "api.Good") =>
                {
                    Some((types, members))
                }
                _ => None,
            })
            .expect("unrelated owner must be retained");
        let good = types.iter().find(|ty| ty.name == "api.Good").unwrap();
        let value = members
            .iter()
            .find(|member| member.owner == good.id && member.name == "value")
            .expect("unrelated String field must resolve");
        assert!(
            matches!(value.signature.as_ref().and_then(|s| s.returns.as_ref()),
            Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) if name == "java.lang.String")
        );
        let cyclic = types.iter().find(|ty| ty.name == "api.RouteI1").unwrap();
        assert!(
            !members
                .iter()
                .any(|member| member.owner == cyclic.id && member.name == "sample"),
            "unresolved member must remain open"
        );
    }

    #[test]
    fn source_graph_cycle_and_small_budget_fail_closed() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/A.java",
                    "package api; public class A extends B {}",
                ),
                (
                    "java.base/api/B.java",
                    "package api; public class B extends A {}",
                ),
            ],
        );
        let limits = ArtifactProducerLimits::default();
        let producer = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed);
        let cyclic = producer.produce_exact_artifact(&request(archive.clone()), &limits);
        assert_eq!(cyclic.completeness, Completeness::Complete);
        assert!(
            cyclic.loss_report.exhaustive && cyclic.loss_report.losses.is_empty(),
            "{:?}",
            cyclic.loss_report
        );
        assert_eq!(
            cyclic
                .diagnostics
                .iter()
                .filter(|d| d.code == "jdk.source.cycle_affected")
                .count(),
            2
        );
        let valid_archive = fixture.path().join("valid.zip");
        write_zip(
            &valid_archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/A.java", "package api; public class A {}"),
            ],
        );
        let baseline = producer.produce_exact_artifact(&request(valid_archive.clone()), &limits);
        assert!(baseline.pack.is_some(), "the valid source path ran");
        assert!(baseline.loss_report.exhaustive && baseline.loss_report.losses.is_empty());
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &valid_archive,
                &limits,
            )
            .unwrap();
        for small in [
            SourceGraphLimits {
                visits_total: 2,
                ..SourceGraphLimits::default()
            },
            SourceGraphLimits {
                bytes: 1,
                ..SourceGraphLimits::default()
            },
        ] {
            let mut evidence = crate::analyzer::jvm::external::JvmMergeEvidence::default();
            let limited = producer.produce_loaded_artifact_inner(
                &request(valid_archive.clone()),
                &limits,
                None,
                &artifact,
                &mut evidence,
                (usize::MAX, small),
            );
            assert_eq!(limited.completeness, Completeness::Partial);
            assert!(
                limited
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
            assert!(
                limited
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "jdk.source.graph_open")
            );
        }
    }

    #[test]
    fn jdk_source_distinct_interface_members_remain_ambiguous() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let source = "package api; interface L { class Choice {} } interface R { class Choice {} } public class Ambiguous implements L, R { public Choice value; }";
        let fixture = tempdir().unwrap();
        let java = fixture.path().join("Ambiguous.java");
        std::fs::write(&java, source).unwrap();
        let javac = Command::new("javac")
            .arg("-d")
            .arg(fixture.path().join("classes"))
            .arg(java)
            .output()
            .unwrap();
        assert!(!javac.status.success());
        assert!(String::from_utf8_lossy(&javac.stderr).contains("ambiguous"));
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/Ambiguous.java", source),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.losses.is_empty());
        let pack = production.pack.expect("source producer ran");
        let owner_and_member = pack.shards.iter().find_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => {
                let owner = types.iter().find(|ty| ty.name == "api.Ambiguous")?;
                Some(
                    members
                        .iter()
                        .any(|member| member.owner == owner.id && member.name == "value"),
                )
            }
            _ => None,
        });
        assert_eq!(owner_and_member, Some(false));
    }

    #[test]
    fn jdk_source_private_member_is_not_inherited_but_is_nest_accessible() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let source = "package api; public class Outer { public static class M {} public static class Super { private static class M {} } public static class Sub extends Super { public M value; public Super.M qualified; } }";
        let fixture = tempdir().unwrap();
        let java = fixture.path().join("Outer.java");
        std::fs::write(&java, source).unwrap();
        let output = Command::new("javac")
            .arg("-d")
            .arg(fixture.path().join("classes"))
            .arg(java)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/Outer.java", source),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        let fields = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => {
                    let owner = types.iter().find(|ty| ty.name == "api.Outer.Sub")?;
                    Some(
                        members
                            .iter()
                            .filter(|member| member.owner == owner.id)
                            .collect::<Vec<_>>(),
                    )
                }
                _ => None,
            })
            .expect("nested source owner exists");
        for (field, expected) in [("value", "api.Outer.M"), ("qualified", "api.Outer.Super.M")] {
            let value = fields
                .iter()
                .find(|member| member.name == field)
                .and_then(|member| member.signature.as_ref())
                .and_then(|signature| signature.returns.as_ref());
            assert!(
                matches!(value, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) if name == expected),
                "{field}: {value:?}; losses={:?}",
                production.loss_report
            );
        }
    }
    #[test]
    fn jdk_source_static_nested_scope_cannot_skip_outer_type_parameter() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let source = "package api; class T {} public class Outer<T> { public static class Child { public T value; } }";
        let fixture = tempdir().unwrap();
        let java = fixture.path().join("Outer.java");
        std::fs::write(&java, source).unwrap();
        let output = Command::new("javac")
            .arg("-d")
            .arg(fixture.path().join("classes"))
            .arg(java)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "javac must reject access to the outer type variable"
        );
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/Outer.java", source),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.losses.is_empty());
        let pack = production.pack.expect("source producer ran");
        let value_exists = pack.shards.iter().find_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => {
                let owner = types.iter().find(|ty| ty.name == "api.Outer.Child")?;
                Some(
                    members
                        .iter()
                        .any(|member| member.owner == owner.id && member.name == "value"),
                )
            }
            _ => None,
        });
        assert_eq!(value_exists, Some(false));
    }

    #[test]
    #[hardwon("#18436: an open inner superclass must not hide an outer protected-access proof")]
    fn jdk_source_protected_outer_subclass_beats_open_inner() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports a; exports b; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/a/C.java",
                    "package a; public class C { protected static class M {} }",
                ),
                (
                    "java.base/b/S.java",
                    "package b; public class S extends a.C { public class N extends Missing { public a.C.M value; } }",
                ),
                (
                    "java.base/b/Out.java",
                    "package b; public class Out { public class N extends Missing { public a.C.M value; } }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        let field = |owner_name: &str| {
            pack.shards.iter().find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => {
                    let owner = types.iter().find(|ty| ty.name == owner_name)?;
                    members
                        .iter()
                        .find(|member| member.owner == owner.id && member.name == "value")
                        .and_then(|member| member.signature.as_ref())
                        .and_then(|signature| signature.returns.as_ref())
                }
                _ => None,
            })
        };
        // Missing may supply an inherited member type named `a`; javac resolves
        // that control to b.Missing$a$C$M instead of the package a.C.M.
        assert!(field("b.S.N").is_none());
        assert!(
            production.loss_report.losses.iter().any(|loss| matches!(
                loss, ProductionLoss::VerifiedDeclaration { key, reason }
                    if key.as_str() == "b.S.N" && reason == "unsupported field type"
            )),
            "{:?}",
            production.loss_report
        );
        assert!(
            field("b.Out.N").is_none(),
            "unproven protected access must stay open"
        );
    }

    #[test]
    fn jdk_source_protected_member_inherited_across_packages() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let fixture = tempdir().unwrap();
        let root = fixture.path();
        std::fs::create_dir_all(root.join("base")).unwrap();
        std::fs::create_dir_all(root.join("client")).unwrap();
        let ancestor = "package base; public class Ancestor { protected static class Member {} }";
        let derived =
            "package client; public class Derived extends base.Ancestor { public Member value; }";
        std::fs::write(root.join("base/Ancestor.java"), ancestor).unwrap();
        std::fs::write(root.join("client/Derived.java"), derived).unwrap();
        let output = Command::new("javac")
            .arg("-d")
            .arg(root.join("classes"))
            .arg(root.join("base/Ancestor.java"))
            .arg(root.join("client/Derived.java"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let archive = root.join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports base; exports client; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/base/Ancestor.java", ancestor),
                ("java.base/client/Derived.java", derived),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        let value = pack.shards.iter().find_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => {
                let owner = types.iter().find(|ty| ty.name == "client.Derived")?;
                members
                    .iter()
                    .find(|member| member.owner == owner.id && member.name == "value")
                    .and_then(|member| member.signature.as_ref())
                    .and_then(|signature| signature.returns.as_ref())
            }
            _ => None,
        });
        assert!(
            matches!(value, Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) if name == "base.Ancestor.Member"),
            "value={value:?}; losses={:?}",
            production.loss_report
        );
    }
    #[test]
    fn jdk_source_package_private_member_does_not_cross_packages() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let fixture = tempdir().unwrap();
        let root = fixture.path();
        std::fs::create_dir_all(root.join("base")).unwrap();
        std::fs::create_dir_all(root.join("client")).unwrap();
        let ancestor = "package base; public class Ancestor { static class Member {} }";
        let derived =
            "package client; public class Derived extends base.Ancestor { public Member value; }";
        std::fs::write(root.join("base/Ancestor.java"), ancestor).unwrap();
        std::fs::write(root.join("client/Derived.java"), derived).unwrap();
        let output = Command::new("javac")
            .arg("-d")
            .arg(root.join("classes"))
            .arg(root.join("base/Ancestor.java"))
            .arg(root.join("client/Derived.java"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        let archive = root.join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports base; exports client; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/base/Ancestor.java", ancestor),
                ("java.base/client/Derived.java", derived),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(!production.loss_report.losses.is_empty());
        let pack = production.pack.expect("source producer ran");
        let value_exists = pack.shards.iter().find_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => {
                let owner = types.iter().find(|ty| ty.name == "client.Derived")?;
                Some(
                    members
                        .iter()
                        .any(|member| member.owner == owner.id && member.name == "value"),
                )
            }
            _ => None,
        });
        assert_eq!(value_exists, Some(false));
    }

    fn normalized_kind_fixture() -> (
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::TypeFact>,
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::MemberFact>,
    ) {
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports java.lang.annotation; exports p; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/String.java",
                    "package java.lang; public class String {}",
                ),
                (
                    "java.base/java/lang/Enum.java",
                    "package java.lang; public abstract class Enum<E> {}",
                ),
                (
                    "java.base/java/lang/Record.java",
                    "package java.lang; public abstract class Record {}",
                ),
                (
                    "java.base/java/lang/annotation/Annotation.java",
                    "package java.lang.annotation; public interface Annotation {}",
                ),
                (
                    "java.base/p/Plain.java",
                    "package p; public enum Plain { ONE }",
                ),
                (
                    "java.base/p/Body.java",
                    "package p; public enum Body { ONE { public int value() { return 1; } }; public abstract int value(); }",
                ),
                (
                    "java.base/p/Mark.java",
                    "package p; public @interface Mark { int value() default 1; }",
                ),
                (
                    "java.base/p/Auto.java",
                    "package p; public record Auto(int value) {}",
                ),
                (
                    "java.base/p/Explicit.java",
                    "package p; public record Explicit(int value) { public Explicit {} public int value() { return value; } @Override public boolean equals(Object x) { return false; } }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        pack.shards
            .into_iter()
            .find_map(|shard| match shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. }
                    if types.iter().any(|ty| ty.name == "p.Plain") =>
                {
                    Some((types, members))
                }
                _ => None,
            })
            .expect("fixture declarations")
    }

    #[test]
    fn jdk_source_enum_implicit_base_and_constant_bodies() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let (types, members) = normalized_kind_fixture();
        let plain = types.iter().find(|ty| ty.name == "p.Plain").unwrap();
        assert_eq!(
            (plain.is_final, plain.is_sealed, plain.is_abstract),
            (Some(true), false, false)
        );
        let parent = type_declaration_id(TypeIdentity {
            ecosystem: "jvm",
            name: "java.lang.Enum",
        });
        assert!(plain.hierarchy.iter().any(|edge| matches!(&edge.target, TypeRef::Declared { id, arguments, .. } if id == &parent && arguments == &vec![TypeRef::named("p.Plain".to_owned())])));
        for name in ["values", "valueOf"] {
            assert_eq!(
                members
                    .iter()
                    .filter(|m| m.owner == plain.id && m.name == name)
                    .count(),
                1
            );
        }
        let body = types.iter().find(|ty| ty.name == "p.Body").unwrap();
        assert_eq!(
            (body.is_final, body.is_sealed, body.is_abstract),
            (Some(false), true, true)
        );
    }

    #[test]
    #[hardwon("#18437: implicit enum hierarchy must not bypass a cyclic closure")]
    fn jdk_source_cycle_affected_enum_stays_open() {
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports p; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/Enum.java",
                    "package java.lang; public abstract class Enum<E> {}",
                ),
                (
                    "java.base/p/Loop.java",
                    "package p; public interface Loop extends Loop {}",
                ),
                (
                    "java.base/p/E.java",
                    "package p; public enum E implements Loop { A }",
                ),
                ("java.base/p/Good.java", "package p; public class Good {}"),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "p.E")),
            "losses={:?} diagnostics={:?}",
            production.loss_report,
            production.diagnostics
        );
        let pack = production.pack.expect("source producer ran");
        assert!(pack.shards.iter().any(|shard| matches!(&shard.payload,
            AuthoredPayload::DeclarationFacts { types, .. } if types.iter().any(|ty| ty.name == "p.Good"))));
        assert!(pack.shards.iter().any(|shard| matches!(&shard.payload,
            AuthoredPayload::DeclarationFacts { types, .. } if types.iter().any(|ty| ty.name == "p.E" && ty.jvm_inventory.as_ref().is_none_or(|inventory| !inventory.supertypes_complete)))));
    }

    #[test]
    #[hardwon("#18436: protected member access follows javac across nesting and headers")]
    fn protected_access_javac_case_matrix() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            return;
        }
        type JavacCase<'a> = (&'a str, bool, &'a [(&'a str, &'a str)]);
        let cases: &[JavacCase<'_>] = &[
            (
                "nonstatic_nested_supertype",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { public class Inner extends a.C.M {} }",
                    ),
                ],
            ),
            (
                "type_on_demand_inherited",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; import a.C.*; public class S extends a.C { M value; }",
                    ),
                ],
            ),
            (
                "static_on_demand_inherited",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; import static a.C.*; public class S extends a.C { M value; }",
                    ),
                ],
            ),
            (
                "single_type_import",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; import a.C.M; public class S extends a.C { M value; }",
                    ),
                ],
            ),
            (
                "single_static_import",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; import static a.C.M; public class S extends a.C { M value; }",
                    ),
                ],
            ),
            (
                "header_implements",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected interface P {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public abstract class S extends a.C implements a.C.P {}",
                    ),
                ],
            ),
            (
                "header_bound",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected interface P {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public abstract class S<T extends a.C.P> extends a.C {}",
                    ),
                ],
            ),
            (
                "sibling_qualifier",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; class Other extends a.C {} public class S extends a.C { Other.M m; }",
                    ),
                ],
            ),
            (
                "static_nested",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { static class N { a.C.M m; } }",
                    ),
                ],
            ),
            (
                "inner_class",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { class N { a.C.M m; } }",
                    ),
                ],
            ),
            (
                "local_class",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { void f() { class N { a.C.M m; } } }",
                    ),
                ],
            ),
            (
                "anonymous_class",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { Object x = new Object() { a.C.M m; }; }",
                    ),
                ],
            ),
            (
                "nested_interface",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { interface N { a.C.M f(); } }",
                    ),
                ],
            ),
            (
                "hidden_owner_via_Q",
                true,
                &[
                    (
                        "a/Q.java",
                        "package a; class C { protected static class M {} } public class Q extends C {}",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.Q { a.Q.M m; }",
                    ),
                ],
            ),
            (
                "hidden_owner_via_C",
                false,
                &[
                    (
                        "a/Q.java",
                        "package a; class C { protected static class M {} } public class Q extends C {}",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.Q { a.C.M m; }",
                    ),
                ],
            ),
            (
                "same_declaring_package",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    ("b/Q.java", "package b; public class Q extends a.C {}"),
                    ("a/Use.java", "package a; class Use { b.Q.M m; }"),
                ],
            ),
            (
                "hiding_public",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; class Mid extends a.C { public static class M {} } public class S extends Mid { Mid.M m; }",
                    ),
                ],
            ),
            (
                "hiding_private",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; class Mid extends a.C { private static class M {} } public class S extends Mid { Mid.M m; }",
                    ),
                ],
            ),
            (
                "qualifier_inaccessible",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; class Hidden extends a.C {} public class S extends a.C {}",
                    ),
                    (
                        "c/Use.java",
                        "package c; public class Use extends a.C { b.Hidden.M m; }",
                    ),
                ],
            ),
            (
                "non_subclass",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    ("b/S.java", "package b; public class S { a.C.M m; }"),
                ],
            ),
            (
                "nonmember_qualifier",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { Object.M m; }",
                    ),
                ],
            ),
            (
                "nested_header_implements",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected interface P {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { class Inner implements a.C.P {} }",
                    ),
                ],
            ),
            (
                "nested_header_bound",
                true,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected interface P {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends a.C { static class N<T extends a.C.P> {} }",
                    ),
                ],
            ),
            (
                "pending_missing_parent",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends Missing { a.C.M value; }",
                    ),
                ],
            ),
            (
                "cycle_superclass",
                false,
                &[
                    (
                        "a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "b/S.java",
                        "package b; public class S extends A { a.C.M value; } class A extends S {}",
                    ),
                ],
            ),
        ];
        for &(name, accepted, files) in cases {
            let root = tempdir().unwrap();
            let mut command = Command::new("javac");
            command.arg("-d").arg(root.path().join("out"));
            for &(path, source) in files {
                let path = root.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, source).unwrap();
                command.arg(path);
            }
            let result = command.output().unwrap();
            assert_eq!(
                result.status.success(),
                accepted,
                "{name}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }

    #[test]
    #[hardwon("#18436: protected member accessibility follows the enclosing subclass body")]
    fn source_graph_protected_access_matrix() {
        let subclass = "package b; public class S extends a.C { public static class N {} public class Inner {} public interface I {} void f() { class Local { a.C.M value; } Object x = new Object() { a.C.M value; }; } }";
        let sources = [
            (
                "java.base/java/lang/Object.java",
                "package java.lang; public class Object {}",
            ),
            (
                "java.base/a/C.java",
                "package a; public class C { protected static class M {} }",
            ),
            (
                "java.base/a/Q.java",
                "package a; class Hidden { protected static class M {} } public class Q extends Hidden {}",
            ),
            ("java.base/a/Use.java", "package a; public class Use {}"),
            ("java.base/b/S.java", subclass),
            (
                "java.base/b/Sub.java",
                "package b; class Sub extends a.C { class N extends Missing { a.C.M value; } }",
            ),
            (
                "java.base/b/Other.java",
                "package b; public class Other extends a.C {}",
            ),
            (
                "java.base/b/Child.java",
                "package b; public class Child extends a.Q {}",
            ),
            (
                "java.base/b/Out.java",
                "package b; public class Out { class N extends Missing { a.C.M value; } }",
            ),
            (
                "java.base/b/HiddenQualifier.java",
                "package b; class HiddenQualifier extends a.C {}",
            ),
            (
                "java.base/c/External.java",
                "package c; public class External extends a.C {}",
            ),
            (
                "java.base/b/Hide.java",
                "package b; public class Hide extends a.C { private static class M {} }",
            ),
            (
                "java.base/b/PublicHide.java",
                "package b; public class PublicHide extends a.C { public static class M {} }",
            ),
            (
                "java.base/b/Imported.java",
                "package b; import a.C.M; public class Imported extends a.C {}",
            ),
            (
                "java.base/b/StaticImported.java",
                "package b; import static a.C.M; public class StaticImported extends a.C {}",
            ),
            (
                "java.base/b/TypeDemand.java",
                "package b; import a.C.*; public class TypeDemand extends a.C {}",
            ),
            (
                "java.base/b/StaticDemand.java",
                "package b; import static a.C.*; public class StaticDemand extends a.C {}",
            ),
            (
                "java.base/b/Pending.java",
                "package b; public class Pending extends Missing {}",
            ),
            (
                "java.base/b/Cycle.java",
                "package b; public class Cycle extends Cycle {}",
            ),
        ];
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let entries = sources
            .iter()
            .map(|(path, source)| {
                let census =
                    crate::analyzer::jvm::java_artifact::source_declaration_index(source).unwrap();
                JdkSourceEntry {
                    archive_index: 0,
                    module: "java.base".to_owned(),
                    source_path: (*path).to_owned(),
                    package_name: census.package_name,
                    type_names: census.type_names,
                    type_scopes: census.type_scopes,
                    source_graph: Some(source_graph_file(source, &mut budget, None).unwrap()),
                }
            })
            .collect();
        let entries = vec![("java.base".to_owned(), entries)];
        let module = source_module_graph(
            "module java.base { exports java.lang; exports a; exports b; exports c; }",
            &mut budget,
        )
        .unwrap();
        let mut graph = build_source_hierarchy_graph(
            &entries,
            vec![module],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        let packages = [
            "java.lang".to_owned(),
            "a".to_owned(),
            "b".to_owned(),
            "c".to_owned(),
        ]
        .into_iter()
        .collect();
        graph.certify_source_edges(&packages).unwrap();
        let modules_by_name = HashMap::default();
        let inventory = super::super::java_artifact::SourceHierarchyInventory {
            modules_by_name: &modules_by_name,
            indexed_packages: &packages,
            graph: Some(&graph),
            graph_required: true,
            names_complete: true,
            complete: true,
            current_module: "java.base".to_owned(),
        };
        assert_eq!(
            super::super::java_artifact::local_type_references_stay_open_for_test(
                subclass, &inventory
            ),
            [true, true]
        );
        let id = |name| graph.declaration_id(name).unwrap().unwrap();
        for name in ["b.S", "b.S.N", "b.S.Inner", "b.S.I", "b.Sub.N", "a.Use"] {
            assert!(
                matches!(
                    graph.named_type("a.C.M", id(name)),
                    SourceMemberLookup::Present(_)
                ),
                "{name}"
            );
        }
        for name in ["b.Out", "b.Out.N", "b.Pending", "b.Cycle"] {
            assert!(
                matches!(
                    graph.named_type("a.C.M", id(name)),
                    SourceMemberLookup::Open
                ),
                "{name}"
            );
        }
        {
            let _header = graph.enter_source_header(Some(id("b.S")));
            assert!(matches!(
                graph.named_type("a.C.M", id("b.S")),
                SourceMemberLookup::Open
            ));
        }
        {
            let _header = graph.enter_source_header(Some(id("b.S.Inner")));
            assert!(matches!(
                graph.named_type("a.C.M", id("b.S.Inner")),
                SourceMemberLookup::Present(_)
            ));
        }
        let other = match graph.named_type("b.Other", id("b.S")) {
            SourceMemberLookup::Present(ty) => ty,
            _ => panic!("sibling scope"),
        };
        assert!(matches!(
            graph.lookup_member(other, "M"),
            SourceMemberLookup::Present(_)
        ));
        let other_from_declaring_package = match graph.named_type("b.Other", id("a.Use")) {
            SourceMemberLookup::Present(ty) => ty,
            _ => panic!("cross-package qualifier"),
        };
        assert!(matches!(
            graph.lookup_member(other_from_declaring_package, "M"),
            SourceMemberLookup::Present(_)
        ));
        let hidden = match graph.named_type("a.Q", id("b.Child")) {
            SourceMemberLookup::Present(ty) => ty,
            _ => panic!("public qualifier"),
        };
        assert!(matches!(
            graph.lookup_member(hidden, "M"),
            SourceMemberLookup::Present(_)
        ));
        assert!(matches!(
            graph.named_type("a.Hidden.M", id("b.Child")),
            SourceMemberLookup::Open
        ));
        assert!(matches!(
            graph.named_type("b.HiddenQualifier", id("c.External")),
            SourceMemberLookup::Open
        ));
        let hide = match graph.named_type("b.Hide", id("b.S")) {
            SourceMemberLookup::Present(ty) => ty,
            _ => panic!("hiding scope"),
        };
        assert!(matches!(
            graph.lookup_member(hide, "M"),
            SourceMemberLookup::Open
        ));
        let public_hide = match graph.named_type("b.PublicHide", id("b.S")) {
            SourceMemberLookup::Present(ty) => ty,
            _ => panic!("public hiding scope"),
        };
        assert!(
            matches!(graph.lookup_member(public_hide, "M"), SourceMemberLookup::Present(ty) if graph.name_of_type(ty) == "b.PublicHide.M")
        );
        for name in ["b.Imported", "b.StaticImported"] {
            assert!(
                matches!(
                    graph.single_import_type(id(name), "M", &packages),
                    SourceMemberLookup::Open
                ),
                "{name}"
            );
        }
        for name in ["b.TypeDemand", "b.StaticDemand"] {
            let owner = id(name);
            let scope = graph.lexical_scope(owner, owner).unwrap();
            assert!(
                matches!(
                    graph.inherited_member(scope, "M").lookup,
                    SourceMemberLookup::Present(_)
                ),
                "{name}"
            );
        }
        let declaring = match graph.named_type("a.C", id("b.S")) {
            SourceMemberLookup::Present(ty) => ty,
            _ => panic!("declaring scope"),
        };
        graph.budget.borrow_mut().limits.depth = 1;
        assert!(
            matches!(
                graph.declared_member(declaring, "M"),
                SourceMemberLookup::Open
            ),
            "protected closure must respect depth after freeze"
        );
    }

    #[test]
    #[hardwon("#18436: protected member access still requires module exports")]
    fn jdk_source_protected_member_respects_module_exports() {
        for exported in [true, false] {
            let root = tempdir().unwrap();
            let archive = root.path().join("src.zip");
            let descriptor = if exported {
                "module base { exports a; }"
            } else {
                "module base {}"
            };
            if std::process::Command::new("javac")
                .arg("-version")
                .output()
                .is_ok_and(|out| out.status.success())
            {
                let sources = [
                    ("base/module-info.java", descriptor),
                    (
                        "base/a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "client/module-info.java",
                        "module client { requires base; exports b; }",
                    ),
                    (
                        "client/b/S.java",
                        "package b; public class S extends a.C { public a.C.M value; }",
                    ),
                ];
                let src = root.path().join("modules");
                let mut javac = std::process::Command::new("javac");
                javac
                    .arg("--module-source-path")
                    .arg(&src)
                    .arg("-d")
                    .arg(root.path().join("classes"));
                for (path, text) in sources {
                    let path = src.join(path);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(&path, text).unwrap();
                    javac.arg(path);
                }
                let output = javac.output().unwrap();
                assert_eq!(
                    output.status.success(),
                    exported,
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            write_zip(
                &archive,
                &[
                    (
                        "java.base/module-info.java",
                        "module java.base { exports java.lang; }",
                    ),
                    (
                        "java.base/java/lang/Object.java",
                        "package java.lang; public class Object {}",
                    ),
                    ("base/module-info.java", descriptor),
                    (
                        "base/a/C.java",
                        "package a; public class C { protected static class M {} }",
                    ),
                    (
                        "client/module-info.java",
                        "module client { requires base; exports b; }",
                    ),
                    (
                        "client/b/S.java",
                        "package b; public class S extends a.C { public a.C.M value; }",
                    ),
                ],
            );
            let production =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                    .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
            let pack = production.pack.expect("source producer ran");
            let value = pack.shards.iter().any(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => types
                    .iter()
                    .find(|ty| ty.name == "b.S")
                    .is_some_and(|owner| {
                        members
                            .iter()
                            .any(|member| member.owner == owner.id && member.name == "value")
                    }),
                _ => false,
            });
            assert_eq!(value, exported, "{:?}", production.loss_report);
        }
    }

    #[test]
    #[hardwon("#18436: protected access requires an enclosing subclass body")]
    fn jdk_source_protected_header_and_import_boundaries() {
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports a; exports b; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/a/C.java",
                    "package a; public class C { protected interface P {} protected static class M {} }",
                ),
                (
                    "java.base/b/S.java",
                    "package b; public class S extends a.C { public class Inner implements a.C.P {} public static class N<T extends a.C.P> {} }",
                ),
                (
                    "java.base/b/Bad.java",
                    "package b; public class Bad extends a.C implements a.C.P {}",
                ),
                (
                    "java.base/b/BadGeneric.java",
                    "package b; public class BadGeneric<T extends a.C.P> extends a.C {}",
                ),
                (
                    "java.base/b/Imported.java",
                    "package b; import a.C.M; public class Imported extends a.C { public M value; }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        let mut types = Vec::new();
        for shard in &pack.shards {
            if let AuthoredPayload::DeclarationFacts {
                types: shard_types, ..
            } = &shard.payload
            {
                types.extend(shard_types);
            }
        }
        let inner = types.iter().find(|ty| ty.name == "b.S.Inner").unwrap();
        assert!(inner.hierarchy.iter().any(|edge| matches!(&edge.target,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. }
            if *id == type_declaration_id(TypeIdentity { ecosystem: "jvm", name: "a.C.P" }))));
        let bad = types.iter().find(|ty| ty.name == "b.Bad").unwrap();
        assert!(!bad.hierarchy.iter().any(|edge| matches!(&edge.target,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. }
            if *id == type_declaration_id(TypeIdentity { ecosystem: "jvm", name: "a.C.P" }))));
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "b.Bad"))
        );
        let nested = types.iter().find(|ty| ty.name == "b.S.N").unwrap();
        assert!(nested.type_parameter_constraints.iter().flat_map(|item| &item.constraint.referenced_types).any(|ty| matches!(ty,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. } if name == "a.C.P")), "{nested:?}");
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "b.BadGeneric"))
        );
    }

    #[test]
    #[hardwon("#18436: protected nested superclass is accessible inside a subclass body")]
    fn jdk_source_protected_nested_supertype_in_subclass_body() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports a; exports b; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/a/C.java",
                    "package a; public class C { protected class M {} }",
                ),
                (
                    "java.base/b/S.java",
                    "package b; public class S extends a.C { public class Inner extends a.C.M {} }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(
                &request(archive.clone()),
                &ArtifactProducerLimits::default(),
            );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:?}",
            production.loss_report
        );
        let pack = production.pack.expect("source producer ran");
        let target = type_declaration_id(TypeIdentity {
            ecosystem: "jvm",
            name: "a.C.M",
        });
        assert!(pack.shards.iter().any(|shard| matches!(&shard.payload,
            AuthoredPayload::DeclarationFacts { types, .. } if types.iter().any(|ty| ty.name == "b.S.Inner" && ty.hierarchy.iter().any(|edge| matches!(&edge.target, TypeRef::Declared { id, .. } if *id == target))))));
        FORCE_PROTECTED_PROOF_INCONSISTENCY.with(|force| force.set(true));
        let inconsistent =
            JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(inconsistent.completeness, Completeness::Partial);
        assert!(
            inconsistent
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            inconsistent
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.source.protected_proof_inconsistent")
        );
    }

    #[test]
    fn jdk_source_enum_with_missing_platform_supertype_compiles() {
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports p; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/p/E.java", "package p; public enum E { A }"),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source producer ran");
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
    }

    #[test]
    fn jdk_source_enum_inherited_abstract_method_retains_owner() {
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            eprintln!("skipping JDK fixture: javac unavailable");
            return;
        }
        let root = tempdir().unwrap();
        let src = "package p; interface I { void f(); } public enum E implements I { A { public void f() {} } }";
        let file = root.path().join("E.java");
        std::fs::write(&file, src).unwrap();
        let result = Command::new("javac")
            .arg("-d")
            .arg(root.path())
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let result = Command::new("javap")
            .args(["-p", "-v"])
            .arg(root.path().join("p/E.class"))
            .output()
            .unwrap();
        assert!(result.status.success());
        assert!(String::from_utf8_lossy(&result.stdout).contains("ACC_ABSTRACT"));
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports p; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/Enum.java",
                    "package java.lang; public abstract class Enum<E> {}",
                ),
                ("java.base/p/E.java", src),
                (
                    "java.base/p/Declared.java",
                    "package p; public enum Declared { A { public void f() {} }; public abstract void f(); }",
                ),
                (
                    "java.base/p/Control.java",
                    "package p; public enum Control { B { public void f() {} }; public void f() {} }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(
            production.loss_report.losses.is_empty(),
            "{:#?}",
            production.loss_report
        );
        let pack = production.pack.expect("source producer ran");
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        assert!(
            !types
                .iter()
                .find(|ty| ty.name == "p.E")
                .unwrap()
                .is_abstract,
            "inherited abstractness is not asserted without proof"
        );
        assert!(
            types
                .iter()
                .find(|ty| ty.name == "p.Declared")
                .unwrap()
                .is_abstract
        );
        assert!(types.iter().any(|ty| ty.name == "p.Control"));
    }

    #[test]
    fn jdk_source_annotation_implicit_interface_and_default_member() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let (types, members) = normalized_kind_fixture();
        let ty = types.iter().find(|ty| ty.name == "p.Mark").unwrap();
        let parent = type_declaration_id(TypeIdentity {
            ecosystem: "jvm",
            name: "java.lang.annotation.Annotation",
        });
        assert!(
            ty.hierarchy
                .iter()
                .any(|edge| matches!(&edge.target, TypeRef::Declared { id, .. } if id == &parent))
        );
        assert_eq!(
            members
                .iter()
                .filter(|m| m.owner == ty.id && m.name == "value" && m.is_abstract)
                .count(),
            1
        );
    }

    #[test]
    fn jdk_source_record_generated_finality_keeps_explicit_members() {
        use brokk_bifrost_analysis::analyzer::semantic_model::NonOverridableEvidence;
        let (types, members) = normalized_kind_fixture();
        let auto = types.iter().find(|ty| ty.name == "p.Auto").unwrap();
        for name in ["equals", "hashCode", "toString"] {
            let m = members
                .iter()
                .find(|m| m.owner == auto.id && m.name == name)
                .unwrap();
            assert!(!m.is_virtual);
            assert_eq!(
                m.non_overridable,
                Some(NonOverridableEvidence::JavaFinalMethod)
            );
        }
        let explicit = types.iter().find(|ty| ty.name == "p.Explicit").unwrap();
        for name in ["<init>", "value", "equals"] {
            assert_eq!(
                members
                    .iter()
                    .filter(|m| m.owner == explicit.id && m.name == name)
                    .count(),
                1
            );
        }
        let method = members
            .iter()
            .find(|m| m.owner == explicit.id && m.name == "equals")
            .unwrap();
        assert!(method.is_virtual);
        assert_eq!(method.non_overridable, None);
    }

    #[test]
    fn package_private_on_demand_candidate_stays_open() {
        // #18676: a proven access denial currently remains open in this tier.
        let sources = [
            (
                "java.base/java/lang/Object.java",
                "package java.lang; public class Object {}",
            ),
            (
                "java.base/java/lang/String.java",
                "package java.lang; public class String {}",
            ),
            ("java.base/q/String.java", "package q; class String {}"),
            (
                "java.base/p/Use.java",
                "package p; import q.*; public class Use { public String value; }",
            ),
        ];
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let entries = sources
            .iter()
            .map(|(path, source)| {
                let census =
                    crate::analyzer::jvm::java_artifact::source_declaration_index(source).unwrap();
                JdkSourceEntry {
                    archive_index: 0,
                    module: "java.base".to_owned(),
                    source_path: (*path).to_owned(),
                    package_name: census.package_name,
                    type_names: census.type_names,
                    type_scopes: census.type_scopes,
                    source_graph: Some(source_graph_file(source, &mut budget, None).unwrap()),
                }
            })
            .collect();
        let entries = vec![("java.base".to_owned(), entries)];
        let module = source_module_graph(
            "module java.base { exports java.lang; exports p; exports q; }",
            &mut budget,
        )
        .unwrap();
        let graph = build_source_hierarchy_graph(
            &entries,
            vec![module],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        let owner = graph.declaration_id("p.Use").unwrap().unwrap();
        let packages = ["java.lang".to_owned(), "p".to_owned(), "q".to_owned()]
            .into_iter()
            .collect();
        let binding = graph.import_simple_binding(owner, "String", &packages);
        assert!(
            matches!(binding.kind, SourceBindingKind::Open),
            "must not select a type, certify absence, or report ambiguity"
        );

        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        let mut archive_entries = sources.to_vec();
        archive_entries.push((
            "java.base/module-info.java",
            "module java.base { exports java.lang; exports p; exports q; }",
        ));
        write_zip(&archive, &archive_entries);
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(production.loss_report.losses.iter().any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, reason } if key.as_str() == "p.Use" && reason == "unsupported field type")));
        let pack = production.pack.expect("source producer ran");
        let (types, members) = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. }
                    if types.iter().any(|ty| ty.name == "p.Use") =>
                {
                    Some((types, members))
                }
                _ => None,
            })
            .expect("owner exists");
        let owner = types.iter().find(|ty| ty.name == "p.Use").unwrap();
        assert!(
            !members
                .iter()
                .any(|member| member.owner == owner.id && member.name == "value")
        );
    }

    #[test]
    #[hardwon("12f08ab47955: implicit enum parent ignored graph certification")]
    fn source_graph_wrong_kind_implicit_enum_parent_stays_unresolved() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports p; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/Enum.java",
                    "package java.lang; public interface Enum {}",
                ),
                ("java.base/p/E.java", "package p; public enum E { A }"),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(production.loss_report.losses.iter().any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, reason } if key.as_str() == "p.E" && reason == "unsupported hierarchy type")));
        let pack = production.pack.expect("source producer ran");
        let owner = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => {
                    types.iter().find(|ty| ty.name == "p.E")
                }
                _ => None,
            })
            .expect("enum retained");
        assert!(
            owner
                .jvm_inventory
                .as_ref()
                .is_none_or(|inventory| !inventory.supertypes_complete)
        );
        assert!(!owner.hierarchy.iter().any(|edge| matches!(&edge.target,
            TypeRef::Named { name, .. } if name == "java.lang.Enum")));
        assert!(
            !owner
                .hierarchy
                .iter()
                .any(|edge| matches!(&edge.target, TypeRef::Declared { .. }))
        );
    }

    #[test]
    #[hardwon("#18874: graphless required implicit enum parent was bound by name")]
    fn source_graphless_required_implicit_enum_parent_stays_open() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{TypeKind, TypeRef};
        let limits = ArtifactProducerLimits::default();
        let entry = |kind, package: &str| SourceHierarchyType {
            is_static: false,
            type_kind: kind,
            module: "java.base".to_owned(),
            package: package.to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        let index = HashMap::from_iter([
            (
                "java.lang.Enum".to_owned(),
                vec![entry(TypeKind::Class, "java.lang")],
            ),
            ("p.E".to_owned(), vec![entry(TypeKind::Enum, "p")]),
        ]);
        let packages = HashSet::default();
        let known = HashSet::from_iter(["java.lang.Enum".to_owned(), "p.E".to_owned()]);
        for required in [true, false] {
            let inventory = SourceHierarchyInventory {
                modules_by_name: &index,
                indexed_packages: &packages,
                graph: None,
                graph_required: required,
                names_complete: true,
                complete: true,
                current_module: "java.base".to_owned(),
            };
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut limit_hit = false;
            let mut losses = ProductionLossReport::default();
            let declarations = source_api_types_in_mode_with_budget(
                "java.base/p/E.java",
                "package p; public enum E { A }",
                &known,
                limits.max_signature_depth,
                &mut remaining,
                &mut limit_hit,
                &mut diagnostics,
                true,
                Some(&inventory),
                Some(&mut losses),
                SourceEmissionMode::All,
                None,
                None,
                None,
            );
            let owner = declarations.iter().find(|ty| ty.name == "p.E").unwrap();
            assert_eq!(
                owner.hierarchy.iter().any(|edge| matches!(&edge.target,
                TypeRef::Named { name, .. } if name == "java.lang.Enum")),
                !required
            );
            assert!(
                !owner
                    .hierarchy
                    .iter()
                    .any(|edge| matches!(&edge.target, TypeRef::Declared { .. }))
            );
            assert_eq!(losses.losses.iter().any(|loss| matches!(loss,
                ProductionLoss::VerifiedDeclaration { key, reason } if key.as_str() == "p.E" && reason == "unsupported hierarchy type")), required);
            if required {
                assert!(
                    !owner
                        .hidden_jvm_inventory
                        .as_ref()
                        .unwrap()
                        .supertypes_complete
                );
                assert!(!owner.source_hierarchy_complete);
            }
        }
    }

    #[test]
    fn source_graph_implicit_parent_requires_accessible_platform_type() {
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let mut make_entry = |path: &str, source: &str| {
            let census =
                crate::analyzer::jvm::java_artifact::source_declaration_index(source).unwrap();
            let graph = source_graph_file(source, &mut budget, None).unwrap();
            JdkSourceEntry {
                archive_index: 0,
                module: "unused".to_owned(),
                source_path: path.to_owned(),
                package_name: census.package_name,
                type_names: census.type_names,
                type_scopes: census.type_scopes,
                source_graph: Some(graph),
            }
        };
        let entries = vec![
            (
                "alpha".to_owned(),
                vec![make_entry("alpha/p/A.java", "package p; public class A {}")],
            ),
            (
                "java.base".to_owned(),
                vec![make_entry(
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                )],
            ),
        ];
        let alpha = source_module_graph("module alpha {}", &mut budget).unwrap();
        let base = source_module_graph(
            "module java.base { exports java.lang to alpha; }",
            &mut budget,
        )
        .unwrap();
        let graph = build_source_hierarchy_graph(
            &entries,
            vec![alpha, base],
            JdkSourceArchiveLayout::ModulePrefixed,
            budget,
            None,
        )
        .unwrap();
        assert_eq!(graph.nodes[0].implicit_parent, Some(1));
        assert!(graph.nodes[0].implicit_complete);
        let mut no_export_budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let alpha = source_module_graph("module alpha {}", &mut no_export_budget).unwrap();
        let base = source_module_graph("module java.base {}", &mut no_export_budget).unwrap();
        let graph = build_source_hierarchy_graph(
            &entries,
            vec![alpha, base],
            JdkSourceArchiveLayout::ModulePrefixed,
            no_export_budget,
            None,
        )
        .unwrap();
        assert!(!graph.nodes[0].implicit_complete);
        assert_eq!(graph.nodes[0].implicit_parent, None);
    }

    #[test]
    fn source_module_graph_keeps_readability_and_qualified_exports() {
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let graph = source_module_graph(
            "module alpha { requires transitive beta; requires static gamma; exports p; exports q to beta, gamma; }",
            &mut budget,
        ).unwrap();
        assert_eq!(graph.name, "alpha");
        assert_eq!(
            graph.requires,
            vec![
                SourceModuleRequirement {
                    name: "beta".to_owned(),
                    transitive: true
                },
                SourceModuleRequirement {
                    name: "gamma".to_owned(),
                    transitive: false
                },
            ]
        );
        assert_eq!(
            graph.exports,
            vec![
                ("p".to_owned(), vec![]),
                ("q".to_owned(), vec!["beta".to_owned(), "gamma".to_owned()])
            ]
        );
        let retained = graph.name.capacity()
            + graph.requires.capacity() * std::mem::size_of::<SourceModuleRequirement>()
            + graph
                .requires
                .iter()
                .map(|item| item.name.capacity())
                .sum::<usize>()
            + graph.exports.capacity() * std::mem::size_of::<(String, Vec<String>)>()
            + graph
                .exports
                .iter()
                .map(|(package, targets)| {
                    package.capacity()
                        + targets.capacity() * std::mem::size_of::<String>()
                        + targets.iter().map(String::capacity).sum::<usize>()
                })
                .sum::<usize>();
        assert!(budget.bytes >= retained);
        assert!(budget.bytes <= retained * 3);
        assert!(!budget.exhausted);
        assert!(source_module_graph("module a { requires b; requires b; }", &mut budget).is_none());
        assert!(
            source_module_graph("module a { exports p; exports p to b; }", &mut budget).is_none()
        );
        let mut tiny = SourceGraphBudget::new(SourceGraphLimits {
            bytes: 1,
            ..SourceGraphLimits::default()
        });
        assert!(source_module_graph("module alpha {}", &mut tiny).is_none());
        assert!(tiny.exhausted);
    }

    #[test]
    fn source_module_readability_follows_transitive_edges_and_requires_complete_evidence() {
        let mut budget = SourceGraphBudget::new(SourceGraphLimits::default());
        let mut modules = [
            "module java.base {}",
            "module alpha { requires beta; }",
            "module beta { requires transitive gamma; requires delta; exports p to alpha; exports q to gamma; exports r; }",
            "module gamma {}",
            "module delta {}",
        ]
        .into_iter()
        .map(|source| source_module_graph(source, &mut budget).unwrap())
        .collect::<Vec<_>>();
        modules.sort_by(|a, b| a.name.cmp(&b.name));
        let readability = source_module_readability(&modules, &mut budget).unwrap();
        let index = |name: &str| modules.iter().position(|m| m.name == name).unwrap();
        let reads =
            |from: &str, to: &str| readability[index(from) * modules.len() + index(to)] != 0;
        assert!(reads("alpha", "alpha"));
        assert!(reads("alpha", "java.base"));
        assert!(reads("alpha", "beta"));
        assert!(reads("alpha", "gamma"));
        assert!(!reads("alpha", "delta"));
        assert!(reads("beta", "delta"));
        assert_eq!(
            source_module_exports_to(&modules, &readability, "alpha", "beta", "p", &mut budget),
            Some(true)
        );
        assert_eq!(
            source_module_exports_to(&modules, &readability, "alpha", "beta", "q", &mut budget),
            Some(false)
        );
        assert_eq!(
            source_module_exports_to(&modules, &readability, "alpha", "beta", "r", &mut budget),
            Some(true)
        );
        assert_eq!(
            source_module_exports_to(
                &modules,
                &readability,
                "beta",
                "beta",
                "private",
                &mut budget
            ),
            Some(true)
        );
        assert_eq!(
            source_module_exports_to(&modules, &readability, "gamma", "beta", "r", &mut budget),
            Some(false)
        );
        modules.retain(|module| module.name != "gamma");
        assert!(source_module_readability(&modules, &mut budget).is_none());
        let mut cyclic = [
            "module java.base {}",
            "module a { requires b; }",
            "module b { requires a; }",
        ]
        .into_iter()
        .map(|source| source_module_graph(source, &mut budget).unwrap())
        .collect::<Vec<_>>();
        cyclic.sort_by(|a, b| a.name.cmp(&b.name));
        assert!(source_module_readability(&cyclic, &mut budget).is_none());
    }

    #[test]
    #[hardwon(
        "#10690: JDK src.zip members never certified their callable family, so the qualified locator java.io.PrintWriter.println was ambiguous over its overloads"
    )]
    fn jdk_source_members_certify_complete_callable_families() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        // The public over-depth signature below causes an unscoped loss and
        // a retry without archive-wide name certification. Explicitly import
        // String so that unrelated overloads remain representable on retry.
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.io; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/io/PrintWriter.java",
                    "package java.io;
                     import java.lang.String;
                     import java.util.List;
                     public class PrintWriter {
                         public void println() {}
                         public void println(String x) {}
                         public void println(int x) {}
                         private void println(List<List<List<String>>> hidden) {}
                         public void format(String x) {}
                         public void format(List<List<List<String>>> deep) {}
                         public int checkError() { return 0; }
                     }",
                ),
            ],
        );
        // A depth of three cannot represent List<List<List<String>>>.
        let limits = ArtifactProducerLimits {
            max_signature_depth: 3,
            ..ArtifactProducerLimits::default()
        };
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &limits);
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        let pack = production.pack.expect("JDK pack");
        let members = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        let family = |name: &str| {
            members
                .iter()
                .filter(|member| member.name == name)
                .map(|member| {
                    (
                        member.signature.as_ref().unwrap().parameters.len(),
                        member.callable_family_complete,
                    )
                })
                .collect::<Vec<_>>()
        };
        // The private overload is outside the public surface and does not
        // open the family; the unrepresentable public overload of `format`
        // does.
        assert_eq!(
            family("println"),
            [(0, true), (1, true), (1, true)],
            "{members:#?}"
        );
        assert_eq!(family("format"), [(1, false)], "{members:#?}");
        assert_eq!(family("checkError"), [(0, true)], "{members:#?}");
        assert_eq!(family("<init>"), [(0, true)], "{members:#?}");
    }

    #[test]
    fn module_prefixed_jdk_sources_produce_independent_module_shards() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.sql/module-info.java",
                    "module java.sql { exports java.sql; }",
                ),
                (
                    "java.sql/java/sql/Driver.java",
                    "package java.sql; public interface Driver { int major(); }",
                ),
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports internal to java.sql; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object { public int hashCode() { return 0; } }",
                ),
                (
                    "java.base/internal/Hidden.java",
                    "package internal; public class Hidden {}",
                ),
            ],
        );
        let renamed_archive = fixture.path().join("renamed-src.zip");
        std::fs::copy(&archive, &renamed_archive).unwrap();
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("JDK pack");
        let renamed_pack =
            JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                .produce_exact_artifact(
                    &request(renamed_archive),
                    &ArtifactProducerLimits::default(),
                )
                .pack
                .expect("renamed JDK pack");
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let renamed_compiled = compile_pack(&renamed_pack, &CompilerOptions::default()).unwrap();
        assert_eq!(compiled.manifest_bytes, renamed_compiled.manifest_bytes);
        assert_eq!(compiled.shards, renamed_compiled.shards);
        assert_eq!(
            pack.shards
                .iter()
                .map(|shard| shard.id.as_str())
                .collect::<Vec<_>>(),
            vec!["declarations.jdk.java.base", "declarations.jdk.java.sql"]
        );
        assert!(
            pack.shards
                .iter()
                .all(|shard| shard.activation == request(std::path::PathBuf::new()).activation),
            "module partitioning must not narrow the operator-authored activation selector"
        );
        let java_base = pack
            .shards
            .iter()
            .find(|shard| shard.id == "declarations.jdk.java.base")
            .unwrap();
        let AuthoredPayload::DeclarationFacts { types, .. } = &java_base.payload else {
            panic!("JDK producer must emit declaration facts");
        };
        assert!(types.iter().all(|fact| fact.name != "internal.Hidden"));
    }

    #[test]
    #[hardwon(
        "#17669: an enclosing direct member superclass was withheld from the JDK source pack"
    )]
    fn jdk_source_certifies_direct_enclosing_member_superclass() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        use std::process::Command;
        if !Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|result| result.status.success())
        {
            eprintln!("skipping JDK fixture: javac unavailable");
            return;
        }
        let fixture = tempdir().unwrap();
        let source = "package api; public class Outer<T> { public class T {} public static class Subset {} public static class Child extends Subset {} public Subset result() { return null; } public <Subset> Subset identity(Subset value) { return value; } public T classShadow(T value) { return value; } public static class Item {} public record Entry(Item value) { public static class Item {} } }";
        let source_file = fixture.path().join("Outer.java");
        let classes = fixture.path().join("classes");
        std::fs::create_dir(&classes).unwrap();
        std::fs::write(&source_file, source).unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("javac")
                .arg("-d")
                .arg(&classes)
                .arg(&source_file),
        );
        assert!(classes.join("api/Outer$Child.class").is_file());
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; }",
                ),
                ("java.base/api/Outer.java", source),
            ],
        );
        let limits = ArtifactProducerLimits::default();
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &archive, &limits,
            )
            .unwrap();
        let (production, evidence) =
            JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                .produce_loaded_artifact_with_merge_evidence(
                    &request(archive),
                    &limits,
                    None,
                    &artifact,
                );
        let pack = production.pack.expect("source pack");
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        let outer = types
            .iter()
            .find(|ty| ty.name == "api.Outer")
            .expect("outer");
        let members = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        let signature = |name: &str| {
            members
                .iter()
                .find(|m| m.owner == outer.id && m.name == name)
                .expect("member")
                .signature
                .as_ref()
                .expect("signature")
        };
        let identity = signature("identity");
        assert!(
            matches!(&identity.returns, Some(TypeRef::TypeParameter { name }) if name == "Subset")
        );
        assert!(
            matches!(&identity.parameters[0].r#type, TypeRef::TypeParameter { name } if name == "Subset")
        );
        let shadow = signature("classShadow");
        assert!(
            matches!(&shadow.returns, Some(TypeRef::Named { name, .. }) if name == "api.Outer.T")
        );
        assert!(
            matches!(&shadow.parameters[0].r#type, TypeRef::Named { name, .. } if name == "api.Outer.T")
        );
        let record = types
            .iter()
            .find(|ty| ty.name == "api.Outer.Entry")
            .expect("record");
        let accessor = members
            .iter()
            .find(|m| m.owner == record.id && m.name == "value")
            .expect("record accessor")
            .signature
            .as_ref()
            .expect("accessor signature");
        assert!(
            matches!(&accessor.returns, Some(TypeRef::Named { name, .. }) if name == "api.Outer.Entry.Item")
        );
        let constructor = members
            .iter()
            .find(|m| m.owner == record.id && m.name == "<init>")
            .expect("record constructor")
            .signature
            .as_ref()
            .expect("constructor signature");
        assert!(
            matches!(&constructor.parameters[0].r#type, TypeRef::Named { name, .. } if name == "api.Outer.Entry.Item")
        );
        let child = types
            .iter()
            .find(|ty| ty.name == "api.Outer.Child")
            .expect("child");
        let subset = types
            .iter()
            .find(|ty| ty.name == "api.Outer.Subset")
            .expect("subset");
        assert!(
            child.hierarchy.iter().any(
                |edge| matches!(&edge.target, TypeRef::Declared { id, .. } if id == &subset.id)
            ),
            "{:?}",
            child.hierarchy
        );
        assert!(!production.loss_report.losses.iter().any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.Outer.Child")), "{:?}", production.loss_report.losses);
        assert!(
            evidence
                .types
                .iter()
                .any(|identity| identity.declaration == "api.Outer.Child")
        );
    }

    #[test]
    #[hardwon(
        "#17669: a reachable inner ancestor lost its hidden enclosing type-parameter declaration"
    )]
    fn jdk_source_hidden_inner_ancestor_retains_its_binder_owner() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports p; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/p/Outer.java",
                    "package p; class Outer<T> { public class Base { public T get() { return null; } } }",
                ),
                (
                    "java.base/p/Child.java",
                    "package p; public class Child extends Outer.Base { public Child(Outer outer) { outer.super(); } }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(
                &request(archive.clone()),
                &ArtifactProducerLimits::default(),
            );
        let pack = production.pack.expect("source production ran");
        compile_pack(&pack, &CompilerOptions::default()).expect("retained binder scope validates");
        let types: Vec<_> = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect();
        let outer = types
            .iter()
            .find(|fact| fact.name == "p.Outer")
            .expect("binder owner");
        let base = types
            .iter()
            .find(|fact| fact.name == "p.Outer.Base")
            .expect("hidden base");
        assert!(outer.jvm_hierarchy_only.is_some() && base.jvm_hierarchy_only.is_some());
        assert_eq!(outer.type_parameters, ["T"]);
        assert_eq!(base.enclosing_type_parameters, ["T"]);
        assert!(
            types
                .iter()
                .any(|fact| fact.name == "p.Child" && fact.jvm_hierarchy_only.is_none())
        );
        let mut limited_packs = 0;
        for max_records in 1..=12 {
            let limits = ArtifactProducerLimits {
                max_records,
                ..ArtifactProducerLimits::default()
            };
            let limited = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                .produce_exact_artifact(&request(archive.clone()), &limits);
            if let Some(pack) = limited.pack {
                limited_packs += 1;
                compile_pack(&pack, &CompilerOptions::default())
                    .unwrap_or_else(|errors| panic!("max_records={max_records}: {errors:#?}"));
            }
        }
        assert!(limited_packs > 0, "limited production path ran");
    }

    #[test]
    fn jdk_source_retains_only_reachable_hidden_ancestors() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Public.java",
                    "package api; public class Public extends internal.Middle {}",
                ),
                (
                    "java.base/api/Imported.java",
                    "package api; import internal.ImportedBase; public class Imported extends ImportedBase {}",
                ),
                (
                    "java.base/internal/ImportedBase.java",
                    "package internal; public class ImportedBase {}",
                ),
                (
                    "java.base/internal/Middle.java",
                    "package internal; public class Middle extends base.Root {}",
                ),
                (
                    "java.base/internal/Unused.java",
                    "package internal; public class Unused {}",
                ),
                (
                    "java.base/base/Root.java",
                    "package base; public class Root { public Root inherited() { return this; } }",
                ),
            ],
        );
        let limits = ArtifactProducerLimits::default();
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &archive, &limits,
            )
            .unwrap();
        let (production, evidence) =
            JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                .produce_loaded_artifact_with_merge_evidence(
                    &request(archive),
                    &limits,
                    None,
                    &artifact,
                );
        for (name, package) in [
            ("api.Public", "api"),
            ("internal.Middle", "internal"),
            ("base.Root", "base"),
        ] {
            let identity = evidence
                .types
                .iter()
                .find(|identity| identity.declaration == name)
                .expect("source merge identity");
            assert_eq!(identity.module.as_deref(), Some("java.base"));
            assert_eq!(identity.package, package);
            assert!(identity.enclosing.is_empty());
        }
        assert!(
            production.loss_report.exhaustive,
            "clean structured source must carry an exhaustive receipt"
        );
        assert!(production.loss_report.losses.is_empty());
        let pack = production.pack.expect("JDK pack");
        assert_eq!(pack.schema_version, 48);
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        assert!(
            types
                .iter()
                .any(|fact| fact.name == "api.Public" && fact.jvm_hierarchy_only.is_none())
        );
        for (name, module, package) in [
            ("internal.Middle", "java.base", "internal"),
            ("internal.ImportedBase", "java.base", "internal"),
            ("base.Root", "java.base", "base"),
        ] {
            let fact = types
                .iter()
                .find(|fact| fact.name == name)
                .expect("reachable hidden ancestor");
            let hidden = fact
                .jvm_hierarchy_only
                .as_ref()
                .expect("hierarchy-only marker");
            assert_eq!(hidden.module.as_deref(), Some(module));
            assert_eq!(hidden.package, package);
            assert!(hidden.enclosing.is_empty());
        }
        let middle = types
            .iter()
            .find(|fact| fact.name == "internal.Middle")
            .unwrap();
        let inventory = middle
            .jvm_inventory
            .as_ref()
            .expect("hidden source inventory");
        assert!(inventory.supertypes_complete);
        assert!(
            !inventory.callables_complete
                && !inventory.values_complete
                && !inventory.types_complete
        );
        assert!(!types.iter().any(|fact| fact.name == "internal.Unused"));
        let root = types.iter().find(|fact| fact.name == "base.Root").unwrap();
        assert!(
            pack.shards.iter().any(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members
                    .iter()
                    .any(|member| member.owner == root.id && member.name == "inherited"
                        && matches!(member.signature.as_ref().and_then(|signature| signature.returns.as_ref()),
                            Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. }) if id == &root.id)),
                _ => false,
            }),
            "reachable hidden ancestor retains its methods for traversal"
        );
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
    }

    #[test]
    fn package_private_source_ancestor_retains_public_methods_without_binary_inventory() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Hidden.java",
                    "package api; class Hidden { public void inherited() {} private void secret() {} }",
                ),
                (
                    "java.base/api/Visible.java",
                    "package api; public class Visible extends Hidden {}",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source pack");
        let (types, members) = pack.shards.iter().fold(
            (Vec::new(), Vec::new()),
            |(mut types, mut members), shard| {
                if let AuthoredPayload::DeclarationFacts {
                    types: shard_types,
                    members: shard_members,
                    ..
                } = &shard.payload
                {
                    types.extend(shard_types);
                    members.extend(shard_members);
                }
                (types, members)
            },
        );
        let hidden = types.iter().find(|fact| fact.name == "api.Hidden").unwrap();
        assert!(hidden.jvm_hierarchy_only.is_some());
        let inventory = hidden
            .jvm_inventory
            .as_ref()
            .expect("source hierarchy inventory");
        assert!(inventory.supertypes_complete);
        assert!(
            !inventory.callables_complete
                && !inventory.values_complete
                && !inventory.types_complete
        );
        assert!(inventory.additional_members.is_empty());
        let hidden_members = members
            .iter()
            .filter(|member| member.owner == hidden.id)
            .collect::<Vec<_>>();
        assert!(hidden_members.iter().any(|member| member.name == "inherited" && member.visibility == Visibility::Public));
        assert!(
            hidden_members
                .iter()
                .all(|member| member.name != "<init>" && member.name != "secret")
        );
    }

    #[test]
    fn malformed_source_keeps_hidden_binding_open() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; }",
                ),
                (
                    "java.base/api/Public.java",
                    "package api; public class Public extends internal.Hidden {}",
                ),
                (
                    "java.base/internal/Hidden.java",
                    "package internal; public class Hidden {}",
                ),
                (
                    "java.base/internal/Broken.java",
                    "package internal; public class Broken { void f( }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "java.source.parse")
        );
        let pack = production.pack.expect("exported root remains available");
        assert!(!pack.shards.iter().any(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, .. } =>
                types.iter().any(|fact| fact.name == "internal.Hidden"),
            _ => false,
        }));
    }

    #[test]
    fn module_source_skips_only_clean_unnamed_package_javadoc_snippets() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/Api.java", "package api; public class Api {}"),
                (
                    "java.base/api/snippet-files/PackageSnippets.java",
                    "class PackageSnippets {}",
                ),
                (
                    "java.base/internal/snippet-files/PackageSnippets.java",
                    "class PackageSnippets {}",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(
            production.loss_report.exhaustive,
            "{:?}",
            production.loss_report
        );
        assert!(production.loss_report.losses.is_empty());
        let pack = production.pack.expect("source pack");
        assert!(pack.shards.iter().any(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, .. } =>
                types.iter().any(|ty| ty.name == "api.Api"),
            _ => false,
        }));
        assert!(pack.shards.iter().all(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, .. } =>
                types.iter().all(|ty| ty.name != "PackageSnippets"),
            _ => true,
        }));
    }

    #[test]
    fn snippet_near_misses_and_flat_layout_keep_duplicate_declarations_open() {
        for (layout, files) in [
            (
                JdkSourceArchiveLayout::ModulePrefixed,
                vec![
                    (
                        "java.base/module-info.java",
                        "module java.base { exports api; }",
                    ),
                    (
                        "java.base/api/One.java",
                        "package api; public class Example {}",
                    ),
                    (
                        "java.base/api/snippet-files/Two.java",
                        "package api; public class Example {}",
                    ),
                ],
            ),
            (
                JdkSourceArchiveLayout::ModulePrefixed,
                vec![
                    (
                        "java.base/module-info.java",
                        "module java.base { exports api; }",
                    ),
                    (
                        "java.base/api/Public.java",
                        "package api; public class Public {}",
                    ),
                    ("java.base/api/One.java", "class Example {}"),
                    (
                        "java.base/api/snippet-files-extra/Two.java",
                        "class Example {}",
                    ),
                ],
            ),
            (
                JdkSourceArchiveLayout::Flat,
                vec![
                    ("api/Public.java", "package api; public class Public {}"),
                    ("api/One.java", "class Example {}"),
                    ("api/snippet-files/Two.java", "class Example {}"),
                ],
            ),
            (
                JdkSourceArchiveLayout::ModulePrefixed,
                vec![
                    (
                        "java.base/module-info.java",
                        "module java.base { exports api; }",
                    ),
                    (
                        "java.base/api/Public.java",
                        "package api; public class Public {}",
                    ),
                    ("java.base/api/One.java", "class Example {}"),
                    (
                        "java.base/foo-bar/snippet-files/Two.java",
                        "class Example {}",
                    ),
                ],
            ),
        ] {
            let fixture = tempdir().unwrap();
            let archive = fixture.path().join("src.zip");
            write_zip(&archive, &files);
            let production = JdkSourceArchivePackProducer::new(layout)
                .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
            assert!(!production.loss_report.exhaustive);
            assert!(
                production
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
        }
    }

    #[test]
    fn module_descriptor_requires_exactly_one_matching_declaration() {
        let exports = exported_module_packages(
            "module java . base { exports java . lang; exports internal to other; }",
            "java.base",
        )
        .unwrap();
        assert_eq!(exports, ["java.lang".to_owned()].into_iter().collect());
        assert!(exported_module_packages("", "java.base").is_none());
        assert!(exported_module_packages("class Example {}", "java.base").is_none());
        assert!(exported_module_packages("module java.other {}", "java.base").is_none());
        assert!(
            exported_module_packages("module java.base {} module java.base {}", "java.base")
                .is_none()
        );
    }

    #[test]
    fn snippet_only_module_rejects_missing_or_mismatched_descriptor_declaration() {
        for descriptor in ["", "module java.other {}"] {
            let fixture = tempdir().unwrap();
            let archive = fixture.path().join("src.zip");
            write_zip(
                &archive,
                &[
                    ("java.base/module-info.java", descriptor),
                    (
                        "java.base/api/snippet-files/Example.java",
                        "class Example {}",
                    ),
                ],
            );
            let production =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                    .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
            assert!(production.pack.is_none());
            assert!(
                production
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "jdk.module_info.parse")
            );
        }
    }

    #[test]
    fn snippet_only_module_still_requires_a_module_descriptor() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[(
                "java.base/api/snippet-files/Example.java",
                "class Example {}",
            )],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.layout.module_marker")
        );
        assert!(production.pack.is_none());
    }

    #[test]
    fn unrelated_header_warnings_do_not_exhaust_the_selected_diagnostic_budget() {
        for combined in [false, true] {
            let fixture = tempdir().unwrap();
            let archive = fixture.path().join("src.zip");
            let mut files = vec![
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Public.java",
                    "package api; public class Public {}",
                ),
            ];
            if combined {
                files.push((
                    "java.base/internal/A.java",
                    "package internal; class A extends Missing {} class B extends Missing {}",
                ));
            } else {
                files.push((
                    "java.base/internal/A.java",
                    "package internal; class A extends Missing {}",
                ));
                files.push((
                    "java.base/internal/B.java",
                    "package internal; class B extends Missing {}",
                ));
            }
            write_zip(&archive, &files);
            let limits = ArtifactProducerLimits {
                max_diagnostics: 1,
                ..ArtifactProducerLimits::default()
            };
            let production =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                    .produce_exact_artifact(&request(archive), &limits);
            assert!(
                production.loss_report.exhaustive,
                "{:?}",
                production.loss_report
            );
            assert!(production.loss_report.losses.is_empty());
        }
    }

    #[test]
    fn duplicate_dotted_owners_leave_source_binding_open() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; }",
                ),
                (
                    "java.base/api/Public.java",
                    "package api; public class Public extends p.Outer.Inner {}",
                ),
                (
                    "java.base/p/Outer.java",
                    "package p; public class Outer { public static class Inner {} }",
                ),
                (
                    "java.base/p/Outer/Inner.java",
                    "package p.Outer; public class Inner {}",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert_eq!(production.completeness, Completeness::Partial);
        let pack = production.pack.expect("exported root remains available");
        assert!(!pack.shards.iter().any(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, .. } =>
                types.iter().any(|fact| fact.name == "p.Outer.Inner"),
            _ => false,
        }));
    }

    #[test]
    fn unrelated_hidden_source_does_not_consume_visible_record_budget() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        let methods = (0..30)
            .map(|i| format!("public void method{i}() {{}} "))
            .collect::<String>();
        let hidden = format!("package a.internal; public class Unrelated {{ {methods} }}");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports z.api; }",
                ),
                ("java.base/a/internal/Unrelated.java", hidden.as_str()),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/z/api/Visible.java",
                    "package z.api; public class Visible { public void works() {} }",
                ),
            ],
        );
        let limits = ArtifactProducerLimits {
            max_records: 8,
            ..ArtifactProducerLimits::default()
        };
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &limits);
        assert!(
            production.loss_report.exhaustive,
            "unrelated hidden members must not spend the record budget: {production:#?}"
        );
        let pack = production.pack.expect("visible roots remain");
        let names = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .map(|fact| fact.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"z.api.Visible"), "{names:?}");
        assert!(!names.contains(&"a.internal.Unrelated"));
    }

    #[test]
    fn reachable_hidden_record_limit_keeps_visible_roots_and_opens_receipt() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        let methods = (0..30)
            .map(|i| format!("public void method{i}() {{}} "))
            .collect::<String>();
        let hidden = format!("package a.internal; public class Hidden {{ {methods} }}");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; exports z.api; }",
                ),
                ("java.base/a/internal/Hidden.java", hidden.as_str()),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/z/api/Visible.java",
                    "package z.api; public class Visible extends a.internal.Hidden {}",
                ),
            ],
        );
        let limits = ArtifactProducerLimits {
            max_records: 8,
            ..ArtifactProducerLimits::default()
        };
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &limits);
        assert!(!production.loss_report.exhaustive);
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
        );
        let pack = production.pack.expect("visible roots remain");
        assert!(pack.shards.iter().any(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, .. } =>
                types.iter().any(|fact| fact.name == "z.api.Visible"),
            _ => false,
        }));
    }

    #[test]
    fn hierarchy_witness_reserve_is_bounded_and_conflicts_stay_invalid() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::VerifiedDeclarationLossKey;
        let owner = "type.owner";
        let loss = ProductionLoss::VerifiedDeclaration {
            key: VerifiedDeclarationLossKey::new("p.Owner".into()),
            reason: "unsupported hierarchy".into(),
        };
        let mut tight_report = ProductionLossReport::default();
        let mut tight_budget = SourceLossBudget::new(1);
        assert!(
            tight_budget
                .record(&mut tight_report, loss.clone(), 0)
                .is_some()
        );
        let mut tight = HashMap::default();
        retain_hierarchy_omission(
            &mut tight,
            &mut tight_budget,
            &mut tight_report,
            owner,
            "Missing",
        );
        assert!(tight_budget.exhausted);
        assert!(tight.is_empty());
        assert_eq!(
            tight_report.losses,
            vec![loss.clone(), ProductionLoss::Unscoped]
        );

        let mut report = ProductionLossReport::default();
        let mut budget = SourceLossBudget::new(2);
        assert!(budget.record(&mut report, loss.clone(), 0).is_some());
        let mut omissions = HashMap::default();
        retain_hierarchy_omission(&mut omissions, &mut budget, &mut report, owner, "Missing");
        assert!(!budget.exhausted);
        assert_eq!(omissions.get(owner).map(String::as_str), Some("Missing"));
        retain_hierarchy_omission(&mut omissions, &mut budget, &mut report, owner, "Other");
        retain_hierarchy_omission(&mut omissions, &mut budget, &mut report, owner, "Missing");
        assert_eq!(omissions.get(owner).map(String::as_str), Some(""));
        assert_eq!(report.losses, vec![loss]);
        assert!(!budget.exhausted);
    }

    #[test]
    fn hierarchy_witness_budget_overflow_fails_closed_at_both_display_caps() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact;
        let root = tempdir().unwrap();
        let archive = root.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/Broken.java",
                    "package java.lang; public class Broken extends Missing {}",
                ),
            ],
        );
        let mut previous = None;
        for max_diagnostics in [0, 64] {
            let limits = ArtifactProducerLimits {
                max_diagnostics,
                ..Default::default()
            };
            let exact = read_exact_artifact(&archive, &limits).unwrap();
            let producer =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed);
            let run = |loss_limit| {
                let mut evidence = super::super::external::JvmMergeEvidence::default();
                let production = producer.produce_loaded_artifact_inner(
                    &request(archive.clone()),
                    &limits,
                    None,
                    &exact,
                    &mut evidence,
                    (loss_limit, SourceGraphLimits::default()),
                );
                (production, evidence)
            };
            let roomy = (1..=32)
                .find(|limit| {
                    let (production, evidence) = run(*limit);
                    production.loss_report.exhaustive && !evidence.hierarchy_omissions.is_empty()
                })
                .expect("a bounded roomy witness fits");
            let (production, evidence) = run(roomy);
            assert!(production.loss_report.exhaustive);
            assert_eq!(evidence.hierarchy_omissions.len(), 1);
            let (tight, tight_evidence) = run(roomy - 1);
            assert!(!tight.loss_report.exhaustive);
            assert!(tight.loss_report.losses.contains(&ProductionLoss::Unscoped));
            assert!(tight_evidence.hierarchy_omissions.is_empty());
            let outcome = (roomy, production.loss_report, tight.loss_report);
            if let Some(previous) = &previous {
                assert_eq!(previous, &outcome);
            }
            previous = Some(outcome);
        }
    }

    #[test]
    fn jdk_unsupported_superclass_witness_is_typed_scoped_and_cap_independent() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact;
        let root = tempdir().unwrap();
        for (label, declaration, expected) in [
            (
                "missing",
                "package java.lang; public class Broken extends Missing {}",
                Some("Missing"),
            ),
            (
                "other",
                "package java.lang; public class Broken extends Other {}",
                Some("Other"),
            ),
            (
                "qualified",
                "package java.lang; public class Broken extends absent.Missing {}",
                None,
            ),
            (
                "implements",
                "package java.lang; public class Broken implements Missing {}",
                None,
            ),
            (
                "imported",
                "package java.lang; import absent.Missing; public class Broken extends Missing {}",
                None,
            ),
        ] {
            let archive = root.path().join(format!("{label}.zip"));
            write_zip(
                &archive,
                &[
                    (
                        "java.base/module-info.java",
                        "module java.base { exports java.lang; }",
                    ),
                    (
                        "java.base/java/lang/Object.java",
                        "package java.lang; public class Object {}",
                    ),
                    ("java.base/java/lang/Broken.java", declaration),
                ],
            );
            let mut previous = None;
            for max_diagnostics in [0, 64] {
                let limits = ArtifactProducerLimits {
                    max_diagnostics,
                    ..Default::default()
                };
                let exact = read_exact_artifact(&archive, &limits).unwrap();
                let (production, evidence) =
                    JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                        .produce_loaded_artifact_with_merge_evidence(
                            &request(archive.clone()),
                            &limits,
                            None,
                            &exact,
                        );
                let owner = evidence
                    .types
                    .iter()
                    .find(|identity| identity.declaration == "java.lang.Broken")
                    .expect("unique retained owner");
                assert_eq!(
                    evidence
                        .hierarchy_omissions
                        .get(&owner.record_id)
                        .map(String::as_str),
                    expected,
                    "{label}"
                );
                if expected.is_some() {
                    assert!(
                        production.loss_report.exhaustive,
                        "{label}: {:?}",
                        production.loss_report
                    );
                    assert!(production.loss_report.losses.iter().any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "java.lang.Broken")));
                }
                if let Some(previous) = previous.take() {
                    assert_eq!(previous, production.loss_report, "{label}");
                } else {
                    previous = Some(production.loss_report);
                }
            }
        }
    }

    #[test]
    fn uncertain_indexed_hidden_parent_is_open_but_external_parent_is_not_a_lost_entry() {
        let fixture = tempdir().unwrap();
        for (name, source, hidden, expect_open) in [
            (
                "uncertain.zip",
                "package api; import other.*; public class Visible extends internal.Hidden {}",
                Some("package internal; public class Hidden {}"),
                true,
            ),
            (
                "external.zip",
                "package api; public class Visible extends missing.External {}",
                None,
                false,
            ),
        ] {
            let archive = fixture.path().join(name);
            let mut entries = vec![
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/Visible.java", source),
            ];
            if let Some(hidden) = hidden {
                entries.push(("java.base/internal/Hidden.java", hidden));
            }
            write_zip(&archive, &entries);
            let production =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                    .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
            assert_eq!(
                production.loss_report.losses.iter().any(|loss| matches!(loss,
                    ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.Visible")),
                expect_open, "{name}: {:?}", production.loss_report
            );
            assert!(
                production.loss_report.exhaustive,
                "{name}: {:?}",
                production.loss_report
            );
            assert!(
                !production
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
        }
    }

    #[test]
    fn source_public_unverified_hidden_edges_are_suppressed_without_touching_other_types() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/Hidden.java", "package api; class Hidden {}"),
                (
                    "java.base/api/Top.java",
                    "package api; public class Top extends Hidden {}",
                ),
                (
                    "java.base/api/Outer.java",
                    "package api; import unknown.*; public class Outer { public static class Inner extends api.Hidden {} }",
                ),
                (
                    "java.base/api/Proven.java",
                    "package api; public class Proven { public static class Inner extends Hidden {} }",
                ),
                (
                    "java.base/api/TopUncert.java",
                    "package api; import unused.*; public class TopUncert<T extends Hidden> extends api.Hidden { public static class Safe {} public Safe identity(Safe x) { return x; } }",
                ),
                (
                    "java.base/api/Other.java",
                    "package api; public class Other extends external.Base {}",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("source pack");
        let (types, members) = pack.shards.iter().fold(
            (Vec::new(), Vec::new()),
            |(mut types, mut members), shard| {
                if let AuthoredPayload::DeclarationFacts {
                    types: shard_types,
                    members: shard_members,
                    ..
                } = &shard.payload
                {
                    types.extend(shard_types);
                    members.extend(shard_members);
                }
                (types, members)
            },
        );
        let get = |name: &str| {
            types
                .iter()
                .find(|fact| fact.name == name)
                .copied()
                .unwrap()
        };
        let hidden = get("api.Hidden");
        assert!(hidden.jvm_hierarchy_only.is_some());
        assert!(
            get("api.Top").hierarchy.iter().any(
                |edge| matches!(&edge.target, TypeRef::Declared { id, .. } if id == &hidden.id)
            ),
            "certified hidden edge must survive internally"
        );
        let proven = get("api.Proven.Inner");
        assert!(
            proven.hierarchy.iter().any(
                |edge| matches!(&edge.target, TypeRef::Declared { id, .. } if id == &hidden.id)
            ),
            "same-package nested superclass is proven"
        );
        assert!(proven.callable_surface_complete);
        for name in ["api.Outer.Inner", "api.TopUncert"] {
            let owner = get(name);
            assert!(owner.hierarchy.iter().all(|edge| !matches!(&edge.target, TypeRef::Named { name, .. } if name == "api.Hidden")), "{owner:#?}");
            assert!(!owner.callable_surface_complete);
        }
        assert!(get("api.Other").hierarchy.iter().any(|edge| matches!(&edge.target, TypeRef::Named { name, .. } if name == "external.Base")), "unrelated hierarchy remains");
        let top = get("api.TopUncert");
        assert!(
            top.type_parameter_constraints
                .iter()
                .flat_map(|item| &item.constraint.referenced_types)
                .any(|r| matches!(r, TypeRef::Named { name, .. } if name == "api.Hidden")),
            "bounds stay unchanged"
        );
        let identity = members
            .iter()
            .find(|member| member.owner == top.id && member.name == "identity")
            .unwrap();
        let signature = identity.signature.as_ref().unwrap();
        assert!(
            matches!(&signature.parameters[0].r#type, TypeRef::Named { name, .. } if name == "api.TopUncert.Safe")
        );
        assert!(
            matches!(&signature.returns, Some(TypeRef::Named { name, .. }) if name == "api.TopUncert.Safe")
        );
    }

    #[test]
    fn nested_open_edge_fences_only_its_returned_owner() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Outer.java",
                    "package api; public class Outer { public static class Broken extends Missing {} }",
                ),
                (
                    "java.base/api/Visible.java",
                    "package api; public class Visible extends internal.Hidden {}",
                ),
                (
                    "java.base/internal/Hidden.java",
                    "package internal; public class Hidden { public void inherited() {} }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(
            production.loss_report.exhaustive,
            "{:?}",
            production.loss_report
        );
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.Outer.Broken"))
        );
        assert!(
            !production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert_eq!(production.completeness, Completeness::Partial);
        let pack = production.pack.expect("root and certified hidden closure");
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        let broken = types
            .iter()
            .find(|fact| fact.name == "api.Outer.Broken")
            .expect("gapped owner returned");
        assert!(
            !broken.callable_surface_complete,
            "dependent proof remains open"
        );
        let hidden = types
            .iter()
            .find(|fact| fact.name == "internal.Hidden")
            .expect("independent hidden ancestor retained");
        assert!(hidden.jvm_hierarchy_only.is_some());
        assert!(pack.shards.iter().any(|shard| {
            match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members
                    .iter()
                    .any(|member| member.owner == hidden.id && member.name == "inherited"),
                _ => false,
            }
        }));
    }

    #[test]
    fn duplicate_source_locator_cannot_certify_an_owner_gap() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Outer.java",
                    "package api; public class Outer { public static class Broken extends Missing {} }",
                ),
                (
                    "java.base/api/Othex.java",
                    "package api; public class Other {}",
                ),
                (
                    "java.base/internal/Hidden.java",
                    "package internal; public class Hidden {}",
                ),
            ],
        );
        // The writer rejects duplicate names; patch both on-disk name fields.
        duplicate_zip_name(
            &archive,
            "java.base/api/Othex.java",
            "java.base/api/Outer.java",
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            !production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.Outer.Broken"))
        );
    }

    #[test]
    fn duplicate_module_descriptor_cannot_publish_conflicting_exports() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; }",
                ),
                ("java.base/module-infx.java", "module java.base {}"),
                (
                    "java.base/api/Visible.java",
                    "package api; public class Visible {}",
                ),
            ],
        );
        duplicate_zip_name(
            &archive,
            "java.base/module-infx.java",
            "java.base/module-info.java",
        );
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &archive,
                &ArtifactProducerLimits::default(),
            )
            .unwrap();
        assert_eq!(
            detect_jdk_source_archive_layout(&artifact)
                .unwrap_err()
                .code,
            "jdk.archive.directory_entries"
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(production.pack.is_none());
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.archive.directory_entries")
        );
    }

    #[test]
    fn ambiguous_directory_metadata_is_rejected_before_layout_or_production() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[(
                "java/lang/Object.java",
                "package java.lang; public class Object {}",
            )],
        );
        let mut bytes = std::fs::read(&archive).unwrap();
        let eocd = bytes
            .windows(4)
            .rposition(|window| window == b"PK\x05\x06")
            .unwrap();
        bytes[eocd + 20..eocd + 22].copy_from_slice(&22u16.to_le_bytes());
        let mut fake = [0u8; 22];
        fake[..4].copy_from_slice(b"PK\x05\x06");
        bytes.extend_from_slice(&fake);
        std::fs::write(&archive, &bytes).unwrap();
        let limits = ArtifactProducerLimits::default();
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &archive, &limits,
            )
            .unwrap();
        assert_eq!(
            detect_jdk_source_archive_layout(&artifact)
                .unwrap_err()
                .code,
            "jdk.archive.invalid"
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::Flat)
            .produce_exact_artifact(&request(archive), &limits);
        assert!(production.pack.is_none());
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.archive.invalid")
        );
    }

    #[test]
    fn normalized_duplicate_module_descriptors_are_rejected() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; }",
                ),
                ("java.base/./module-info.java", "module java.base {}"),
                (
                    "java.base/api/Visible.java",
                    "package api; public class Visible {}",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(production.pack.is_none());
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.archive.path")
        );
    }

    fn duplicate_zip_name(archive: &std::path::Path, from: &str, to: &str) {
        assert_eq!(from.len(), to.len());
        let mut bytes = std::fs::read(archive).unwrap();
        let positions = bytes
            .windows(from.len())
            .enumerate()
            .filter_map(|(index, window)| (window == from.as_bytes()).then_some(index))
            .collect::<Vec<_>>();
        assert_eq!(positions.len(), 2, "local and central filename entries");
        for index in positions {
            bytes[index..index + to.len()].copy_from_slice(to.as_bytes());
        }
        // The ZIP reader collapses duplicates. The declared count remains the
        // number of central records, so the producer must detect the mismatch.
        let decoded = ZipArchive::new(Cursor::new(bytes.as_slice())).unwrap();
        assert_eq!(
            zip_directory_declared_entries(&bytes),
            Some(decoded.len() + 1)
        );
        std::fs::write(archive, &bytes).unwrap();
    }

    #[test]
    fn truncated_written_hierarchy_stays_unscoped() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        let path = std::iter::repeat_n("segment", 150)
            .collect::<Vec<_>>()
            .join(".");
        let source = format!("package api; public class Visible extends {path}.Parent {{}}");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/api/Visible.java", source.as_str()),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            !production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { .. }))
        );
    }

    #[test]
    fn source_loss_event_budget_overflow_is_open_and_preserves_prior_visible_root() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports sound; exports java.lang; }",
                ),
                (
                    "java.base/api/AStable.java",
                    "package api; import static sound.Audio.Encoding; public class AStable { public Encoding convert(Encoding x) { return x; } public Missing unresolved() { return null; } }",
                ),
                (
                    "java.base/api/BGeneric.java",
                    "package api; import static sound.Audio.Encoding; public class BGeneric<T extends Encoding> {}",
                ),
                (
                    "java.base/api/ZLoss.java",
                    "package api; public class ZLoss { public Missing first() { return null; } public Missing second() { return null; } }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/sound/Audio.java",
                    "package sound; public class Audio { public static class Encoding {} }",
                ),
            ],
        );
        let limits = ArtifactProducerLimits::default();
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &archive, &limits,
            )
            .unwrap();
        let producer = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed);
        let baseline = producer.produce_exact_artifact(&request(archive.clone()), &limits);
        let baseline_pack = baseline.pack.expect("baseline source pack");
        assert!(
            baseline_pack
                .shards
                .iter()
                .any(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, members, .. } => types
                        .iter()
                        .find(|ty| ty.name == "api.AStable")
                        .is_some_and(|ty| members
                            .iter()
                            .any(|member| member.owner == ty.id && member.name == "convert")),
                    _ => false,
                }),
            "static-import signature is representable before overflow"
        );
        let mut evidence = crate::analyzer::jvm::external::JvmMergeEvidence::default();
        let production = producer.produce_loaded_artifact_inner(
            &request(archive.clone()),
            &limits,
            None,
            &artifact,
            &mut evidence,
            (1, SourceGraphLimits::default()),
        );
        assert!(!production.loss_report.exhaustive);
        assert_eq!(
            production.loss_report.losses,
            vec![ProductionLoss::Unscoped]
        );
        let pack = production.pack.expect("prior visible root survives");
        assert!(pack.shards.iter().any(|shard| {
            match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => types
                    .iter()
                    .find(|ty| ty.name == "api.AStable")
                    .is_some_and(|ty| {
                        !ty.callable_surface_complete
                            && ty.hierarchy.is_empty()
                            && ty.type_parameter_constraints.is_empty()
                            && ty.jvm_inventory.is_none()
                            && members.iter().all(|member| member.owner != ty.id)
                    }),
                _ => false,
            }
        }));
        assert!(
            evidence
                .types
                .iter()
                .all(|identity| identity.declaration != "api.AStable")
        );
        assert!(
            pack.shards.iter().all(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } =>
                    types.iter().all(|ty| ty.name != "api.BGeneric"),
                _ => true,
            }),
            "a fallback must not erase generic bounds"
        );
        let tight = ArtifactProducerLimits {
            max_records: 1,
            ..limits
        };
        let mut tight_evidence = crate::analyzer::jvm::external::JvmMergeEvidence::default();
        let tight_production = producer.produce_loaded_artifact_inner(
            &request(archive),
            &tight,
            None,
            &artifact,
            &mut tight_evidence,
            (1, SourceGraphLimits::default()),
        );
        assert!(!tight_production.loss_report.exhaustive);
        if let Some(pack) = tight_production.pack {
            let records: usize = pack
                .shards
                .iter()
                .map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, members, .. } => {
                        types.len() + members.len()
                    }
                    _ => 0,
                })
                .sum();
            assert!(
                records <= tight.max_records,
                "fallback exceeds ordinary record capacity"
            );
        }
    }

    #[test]
    fn source_late_loss_budget_overflow_preserves_prior_header() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports sound; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/sound/Audio.java",
                    "package sound; public class Audio { public static class Encoding {} }",
                ),
                (
                    "java.base/api/AStable.java",
                    "package api; public class AStable { private AStable() {} public Missing unresolved() { return null; } public Missing second() { return null; } }",
                ),
                (
                    "java.base/api/Visible.java",
                    "package api; import other.*; public class Visible extends internal.Hidden {}",
                ),
                (
                    "java.base/internal/Hidden.java",
                    "package internal; public class Hidden {}",
                ),
                // A genuinely absent name supplies a stable, later loss event.
                (
                    "java.base/api/ZLoss.java",
                    "package api; public class ZLoss { public Missing unresolved(Missing value) { return value; } }",
                ),
            ],
        );
        let limits = ArtifactProducerLimits::default();
        let producer = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed);
        let baseline = producer.produce_exact_artifact(&request(archive.clone()), &limits);
        assert!(baseline.loss_report.exhaustive);
        assert!(baseline.loss_report.losses.iter().any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.Visible")));
        let artifact =
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(
                &archive, &limits,
            )
            .unwrap();
        let mut evidence = crate::analyzer::jvm::external::JvmMergeEvidence::default();
        let limited = producer.produce_loaded_artifact_inner(
            &request(archive),
            &limits,
            None,
            &artifact,
            &mut evidence,
            // Allow the header uncertainty receipts, then exhaust during the
            // later ZLoss member so the prior-root restoration path is exercised.
            (2, SourceGraphLimits::default()),
        );
        assert!(!limited.loss_report.exhaustive);
        assert_eq!(limited.loss_report.losses, vec![ProductionLoss::Unscoped]);
        let pack = limited.pack.expect("prior root survives late overflow");
        assert!(pack.shards.iter().any(|shard| {
            match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => types
                    .iter()
                    .find(|ty| ty.name == "api.AStable")
                    .is_some_and(|ty| {
                        !ty.callable_surface_complete
                            && ty.hierarchy.is_empty()
                            && members.iter().all(|member| member.owner != ty.id)
                    }),
                _ => false,
            }
        }));
        assert!(
            evidence
                .types
                .iter()
                .all(|identity| identity.declaration != "api.AStable")
        );
    }

    #[test]
    fn source_facts_and_typed_receipt_ignore_diagnostic_display_limits() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Visible.java",
                    "package api; public class Visible extends internal.Hidden { public Missing broken() { return null; } }",
                ),
                (
                    "java.base/internal/Hidden.java",
                    "package internal; public class Hidden { public Missing missing() { return null; } public void kept() {} }",
                ),
                (
                    "java.base/internal/Unused.java",
                    "package internal; class Unused extends Missing {}",
                ),
            ],
        );
        let producer = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed);
        let mut baseline = None;
        for (max_diagnostics, max_diagnostic_message_bytes) in
            [(0, 0), (1, 1), (256, 4096), (100_000, 100_000)]
        {
            let limits = ArtifactProducerLimits {
                max_diagnostics,
                max_diagnostic_message_bytes,
                ..ArtifactProducerLimits::default()
            };
            let production = producer.produce_exact_artifact(&request(archive.clone()), &limits);
            let pack = production.pack.expect("source pack");
            assert!(
                production.loss_report.exhaustive,
                "{:?}",
                production.loss_report
            );
            assert!(!production.loss_report.losses.is_empty());
            assert_eq!(production.completeness, Completeness::Partial);
            if max_diagnostics == 0 {
                assert!(production.suppressed_diagnostics.total() > 0);
            }
            let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
            let result = (compiled, production.loss_report);
            if let Some(expected) = &baseline {
                assert_eq!(
                    &result, expected,
                    "display caps {max_diagnostics}/{max_diagnostic_message_bytes}"
                );
            } else {
                baseline = Some(result);
            }
        }
        let mut limited_baseline = None;
        for (max_diagnostics, max_diagnostic_message_bytes) in
            [(0, 0), (256, 4096), (100_000, 100_000)]
        {
            let limits = ArtifactProducerLimits {
                max_signature_depth: 0,
                max_diagnostics,
                max_diagnostic_message_bytes,
                ..ArtifactProducerLimits::default()
            };
            let limited = producer.produce_exact_artifact(&request(archive.clone()), &limits);
            assert!(!limited.loss_report.exhaustive);
            assert!(
                limited
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
            let pack = limited
                .pack
                .map(|pack| compile_pack(&pack, &CompilerOptions::default()).unwrap());
            let result = (pack, limited.loss_report);
            if let Some(expected) = &limited_baseline {
                assert_eq!(&result, expected);
            } else {
                limited_baseline = Some(result);
            }
        }
    }

    #[test]
    fn malformed_source_receipt_is_independent_of_display_limits() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; }",
                ),
                (
                    "java.base/api/Visible.java",
                    "package api; public class Visible {}",
                ),
                (
                    "java.base/internal/Bad.java",
                    "package internal; class Bad { void broken( }",
                ),
            ],
        );
        let producer = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed);
        let mut baseline = None;
        for (count, bytes) in [(0, 0), (256, 4096), (100_000, 100_000)] {
            let limits = ArtifactProducerLimits {
                max_diagnostics: count,
                max_diagnostic_message_bytes: bytes,
                ..ArtifactProducerLimits::default()
            };
            let production = producer.produce_exact_artifact(&request(archive.clone()), &limits);
            assert!(!production.loss_report.exhaustive);
            assert!(
                production
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
            let compiled = production
                .pack
                .map(|pack| compile_pack(&pack, &CompilerOptions::default()).unwrap());
            let result = (compiled, production.loss_report);
            if let Some(expected) = &baseline {
                assert_eq!(&result, expected);
            } else {
                baseline = Some(result);
            }
        }
    }

    #[test]
    fn source_resolves_public_static_member_class_import_in_top_level_body() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports sound; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/sound/Audio.java",
                    "package sound; public class Audio { public static class Encoding {} }",
                ),
                (
                    "java.base/api/Provider.java",
                    "package api; import static sound.Audio.Encoding; public class Provider { public Encoding convert(Encoding x) { return x; } }",
                ),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(
            production.loss_report.exhaustive,
            "{:?}",
            production.loss_report
        );
        assert!(production.loss_report.losses.is_empty());
        let pack = production.pack.expect("source pack");
        let member = pack
            .shards
            .iter()
            .find_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, members, .. } => {
                    let owner = types.iter().find(|ty| ty.name == "api.Provider")?;
                    members
                        .iter()
                        .find(|member| member.owner == owner.id && member.name == "convert")
                }
                _ => None,
            })
            .expect("static-imported type survives signature extraction");
        let signature = member.signature.as_ref().unwrap();
        assert!(
            matches!(&signature.parameters[0].r#type, TypeRef::Named { name, .. } if name == "sound.Audio.Encoding")
        );
        assert!(
            matches!(&signature.returns, Some(TypeRef::Named { name, .. }) if name == "sound.Audio.Encoding")
        );
    }

    #[test]
    #[hardwon(
        "#21444: one body-only parse error in a Java source archive collapsed the whole JDK pack"
    )]
    fn source_member_loss_fences_only_its_verified_family() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact;
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/api/Api.java",
                    "package api; public class Api { public void wanted() {} public Missing broken() { switch (x) { case A _, B _ -> 2; default -> 0; } return null; } public int broken(int x) { return x; } }",
                ),
            ],
        );
        let limits = ArtifactProducerLimits::default();
        let exact = read_exact_artifact(&archive, &limits).unwrap();
        let (production, evidence) =
            JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                .produce_loaded_artifact_with_merge_evidence(
                    &request(archive),
                    &limits,
                    None,
                    &exact,
                );
        let owner = evidence
            .types
            .iter()
            .find(|ty| ty.declaration == "api.Api")
            .unwrap();
        assert_eq!(
            evidence
                .source_method_losses
                .get(&owner.record_id)
                .map(String::as_str),
            Some("api.Api.broken")
        );
        assert!(
            production.loss_report.exhaustive,
            "{:?}",
            production.loss_report
        );
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.Api.broken"))
        );
        assert!(!production.loss_report.losses.iter().any(|loss| matches!(loss, ProductionLoss::Unscoped)
            || matches!(loss, ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.Api")));
        let pack = production.pack.expect("source pack");
        let members = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        assert!(
            members
                .iter()
                .any(|member| member.name == "wanted" && member.callable_family_complete)
        );
        let broken = members
            .iter()
            .filter(|member| member.name == "broken")
            .collect::<Vec<_>>();
        assert_eq!(broken.len(), 1);
        assert!(!broken[0].callable_family_complete);
    }

    #[test]
    fn omitted_owner_never_converts_its_loss_into_a_verified_scope() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports api; exports java.lang; }",
                ),
                (
                    "java.base/api/AFirst.java",
                    "package api; public class AFirst { public void one() {} public void two() {} }",
                ),
                (
                    "java.base/api/ZLast.java",
                    "package api; public class ZLast { public static class Broken extends Missing {} }",
                ),
                (
                    "java.base/internal/Hidden.java",
                    "package internal; public class Hidden {}",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
            ],
        );
        let limits = ArtifactProducerLimits {
            max_records: 2,
            ..ArtifactProducerLimits::default()
        };
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(&request(archive), &limits);
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            !production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "api.ZLast.Broken"))
        );
    }

    #[test]
    fn source_record_budget_reports_loss() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("src.zip");
        write_zip(
            &archive,
            &[(
                "java/lang/Object.java",
                "package java.lang; public class Object { public void method() {} }",
            )],
        );
        let limits = ArtifactProducerLimits {
            max_records: 1,
            ..ArtifactProducerLimits::default()
        };
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::Flat)
            .produce_exact_artifact(&request(archive), &limits);
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
        );
    }

    #[test]
    #[hardwon(
        "#21444: one body-only parse error in a Java source archive collapsed the whole JDK pack"
    )]
    fn body_recovery_preserves_jdk_declarations() {
        for (broken, expected_complete) in [
            (
                "void f(Object v) { switch (v) { case A _, B _ -> 2; default -> 0; } }",
                true,
            ),
            (
                "Broken(Object v) { switch (v) { case A _, B _ -> 2; default -> 0; } }",
                true,
            ),
            (
                "void f(Object v) { class Local {} switch (v) { case A _, B _ -> 2; default -> 0; } }",
                false,
            ),
            ("public Missing extends {", false),
            (
                "void f(Object v) { switch (v) { case A _, B _ -> 2; } public void swallowed() {}",
                false,
            ),
        ] {
            let fixture = tempdir().unwrap();
            let archive = fixture.path().join("src.zip");
            let source = format!("package java.lang; public class Broken {{ {broken} }}");
            write_zip(
                &archive,
                &[
                    (
                        "java.base/module-info.java",
                        "module java.base { exports java.lang; }",
                    ),
                    (
                        "java.base/java/lang/Object.java",
                        "package java.lang; public class Object {}",
                    ),
                    (
                        "java.base/java/lang/String.java",
                        "package java.lang; public class String { public String trim() { return this; } }",
                    ),
                    (
                        "java.base/java/lang/Runtime.java",
                        "package java.lang; public class Runtime { public static Runtime getRuntime() { return null; } public void exec(String s) {} }",
                    ),
                    (
                        "java.base/java/lang/System.java",
                        "package java.lang; public class System { public static String getenv(String s) { return null; } }",
                    ),
                    ("java.base/java/lang/Broken.java", &source),
                ],
            );
            let production =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
                    .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
            assert_eq!(
                production.completeness == Completeness::Complete,
                expected_complete,
                "{broken}: {:?} {:?}",
                production.diagnostics,
                production.loss_report
            );
            if !expected_complete {
                assert!(
                    production
                        .diagnostics
                        .iter()
                        .any(|d| d.code == "java.source.parse")
                );
            }
            if expected_complete {
                assert!(
                    production.diagnostics.is_empty(),
                    "{:?}",
                    production.diagnostics
                );
                assert!(
                    production.loss_report.exhaustive && production.loss_report.losses.is_empty()
                );
                let pack = production.pack.unwrap();
                let members = pack
                    .shards
                    .iter()
                    .flat_map(|shard| match &shard.payload {
                        AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                        _ => &[],
                    })
                    .collect::<Vec<_>>();
                for name in ["getRuntime", "exec", "getenv", "trim"] {
                    assert!(
                        members.iter().any(|member| member.name == name),
                        "missing {name}"
                    );
                }
            }
        }
    }

    #[test]
    fn clean_flat_layout_preserves_complete_legacy_projection() {
        for descriptor in [None, Some("module java.base { exports api; }")] {
            let fixture = tempdir().unwrap();
            let archive = fixture.path().join("flat.zip");
            let mut entries = vec![("api/Visible.java", "package api; public class Visible {}")];
            if let Some(descriptor) = descriptor {
                entries.push(("module-info.java", descriptor));
            }
            write_zip(&archive, &entries);
            let limits = ArtifactProducerLimits::default();
            let artifact = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(&archive, &limits).unwrap();
            let (production, evidence) =
                JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::Flat)
                    .produce_loaded_artifact_with_merge_evidence(
                        &request(archive),
                        &limits,
                        None,
                        &artifact,
                    );
            assert!(
                evidence
                    .types
                    .iter()
                    .any(|identity| identity.declaration == "api.Visible"
                        && identity.module.as_deref() == Some("java.base"))
            );
            assert_eq!(production.completeness, Completeness::Complete);
            assert!(production.loss_report.exhaustive);
            assert!(production.loss_report.losses.is_empty());
            let pack = production.pack.expect("legacy ordinary flat projection");
            assert_eq!(pack.shards[0].id, "declarations.jdk.java.base");
            let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
                panic!("expected declarations");
            };
            assert!(types.iter().any(|ty| ty.name == "api.Visible"));
            assert!(types.iter().all(|ty| ty.jvm_hierarchy_only.is_none()));
        }
    }

    #[test]
    fn flat_non_base_descriptor_is_rejected_without_false_base_coordinates() {
        let fixture = tempdir().unwrap();
        let archive = fixture.path().join("flat.zip");
        write_zip(
            &archive,
            &[
                ("module-info.java", "module custom.mod { exports api; }"),
                ("api/Visible.java", "package api; public class Visible {}"),
            ],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::Flat)
            .produce_exact_artifact(&request(archive), &ArtifactProducerLimits::default());
        assert!(production.pack.is_none());
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.module_info.parse"
                    && diagnostic.message.contains("custom.mod")
                    && diagnostic.message.contains("java.base"))
        );
    }

    #[test]
    fn flat_layout_assigns_sources_to_java_base_and_rejects_module_prefixes() {
        let fixture = tempdir().unwrap();
        let flat = fixture.path().join("flat.zip");
        write_zip(
            &flat,
            &[(
                "java/lang/Object.java",
                "package java.lang; public class Object {}",
            )],
        );
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::Flat)
            .produce_exact_artifact(&request(flat), &ArtifactProducerLimits::default());
        let pack = production.pack.expect("flat JDK pack");
        assert_eq!(pack.shards.len(), 1);
        assert_eq!(pack.shards[0].id, "declarations.jdk.java.base");

        let module_prefixed = fixture.path().join("module.zip");
        write_zip(
            &module_prefixed,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
            ],
        );
        let rejected = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::Flat)
            .produce_exact_artifact(
                &request(module_prefixed),
                &ArtifactProducerLimits::default(),
            );
        assert!(rejected.pack.is_none());
        assert!(
            rejected
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.layout.flat")
        );
    }

    #[test]
    #[ignore = "requires BIFROST_JDK_SOURCE_ZIP pointing to a pinned JDK src.zip"]
    fn pinned_jdk_source_archive_smoke() {
        let path = std::env::var_os("BIFROST_JDK_SOURCE_ZIP")
            .map(std::path::PathBuf::from)
            .expect("set BIFROST_JDK_SOURCE_ZIP");
        let version = std::env::var("BIFROST_JDK_VERSION").expect("set BIFROST_JDK_VERSION");
        let production = JdkSourceArchivePackProducer::new(JdkSourceArchiveLayout::ModulePrefixed)
            .produce_exact_artifact(
                &request_for_version(path, &version),
                &ArtifactProducerLimits::default(),
            );
        let pack = production.pack.expect("real JDK source pack");
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap_or_else(|errors| {
            for shard in &pack.shards {
                let AuthoredPayload::DeclarationFacts { members, .. } = &shard.payload else {
                    continue;
                };
                let mut by_id: HashMap<&str, Vec<_>> = HashMap::default();
                for member in members {
                    by_id.entry(&member.id).or_default().push(member);
                }
                for duplicates in by_id.values().filter(|members| members.len() > 1) {
                    eprintln!("duplicate JDK members in {}: {duplicates:#?}", shard.id);
                }
            }
            panic!("pack compilation failed: {errors:#?}");
        });
        assert!(pack.shards.len() > 1, "expected module shards");
        let java_base = pack
            .shards
            .iter()
            .find(|shard| shard.id == "declarations.jdk.java.base")
            .expect("java.base shard");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &java_base.payload else {
            panic!("JDK source producer must emit declaration facts");
        };
        eprintln!(
            "JDK source smoke: shards={}, java_base_types={}, java_base_members={}, stored_bytes={}, raw_bytes={}, completeness={:?}, diagnostics={:#?}",
            pack.shards.len(),
            types.len(),
            members.len(),
            compiled
                .shards
                .iter()
                .map(|shard| shard.descriptor.stored_size)
                .sum::<u64>(),
            compiled
                .shards
                .iter()
                .map(|shard| shard.descriptor.raw_size)
                .sum::<u64>(),
            production.completeness,
            production.diagnostics
        );
        for expected in ["java.lang.Object", "java.lang.String", "java.util.List"] {
            assert!(
                types.iter().any(|fact| fact.name == expected),
                "missing {expected}; diagnostics={:#?}",
                production.diagnostics
            );
        }
        assert!(
            members.iter().any(|fact| fact.name == "hashCode"),
            "java.lang.Object.hashCode should come from source; diagnostics={:#?}",
            production.diagnostics
        );
    }

    fn request(path: std::path::PathBuf) -> ArtifactProductionRequest {
        request_for_version(path, "21.0.2")
    }

    fn request_for_version(path: std::path::PathBuf, version: &str) -> ArtifactProductionRequest {
        crate::analyzer::jvm::jdk_artifact_request(
            path,
            ExternalArtifactKind::JdkSourceZip,
            version,
            Vec::new(),
        )
    }
}
