use crate::model_context;

use brokk_bifrost_analysis::path_utils::AmbiguousPathInput;

use crate::searchtools::selectors::AmbiguousSymbol;

use crate::searchtools::summaries::ContainerKind;

use crate::searchtools::summaries::ContainerListing;

use crate::searchtools::summaries::ContainerListingEntry;

use crate::searchtools::summaries::MostRelevantFilesIncompleteReason;

use crate::searchtools::summaries::MostRelevantFilesResult;
use crate::searchtools::summaries::SummaryIncompleteReason;

use crate::searchtools::selectors::NotFoundInput;

use crate::searchtools::scan_usages::ScanUsagesEntry;

use crate::searchtools::scan_usages::ScanUsagesInput;

use crate::searchtools::scan_usages::ScanUsagesResult;

use crate::searchtools::scan_usages::ScanUsagesStatus;

use crate::searchtools::navigation::SearchSymbolHit;

use crate::searchtools::navigation::SearchSymbolsFile;

use crate::searchtools::navigation::SearchSymbolsResult;

use crate::searchtools::summaries::SkimFile;

use crate::searchtools::summaries::SkimFilesResult;

use crate::searchtools::sources::SourceBlock;

use crate::searchtools::summaries::SummaryBlock;

use crate::searchtools::summaries::SummaryElement;

use crate::searchtools::summaries::SummaryResult;

use crate::searchtools::navigation::SymbolAncestors;

use crate::searchtools::navigation::SymbolAncestorsResult;

use crate::searchtools::navigation::SymbolLocation;

use crate::searchtools::navigation::SymbolLocationsResult;

use crate::searchtools::sources::SymbolSourcesIncomplete;

use crate::searchtools::sources::SymbolSourcesIncompleteReason;

use crate::searchtools::sources::SymbolSourcesResult;

use crate::searchtools::TooBroadMatch;

use crate::searchtools::TooBroadScope;

use crate::searchtools::navigation::TooManySymbolMatches;

use crate::searchtools::scan_usages::UsageFileGroup;

use crate::searchtools::scan_usages::UsageGraphResult;

use crate::searchtools::scan_usages::UsageLocation;

use crate::searchtools::scan_usages::scan_usages_target_label;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderOptions {
    pub render_line_numbers: bool,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            render_line_numbers: true,
        }
    }
}

pub trait RenderText {
    fn render_text(&self, options: RenderOptions) -> String;
}

impl RenderText for SearchSymbolsResult {
    fn render_text(&self, options: RenderOptions) -> String {
        // The cap is enforced before ranking, so a tripped request has no files
        // and no model declarations to show; the counts are the whole answer.
        if let Some(too_many) = &self.too_many_matches {
            return render_too_many_symbol_matches(too_many, self);
        }
        let mut blocks: Vec<String> = self
            .files
            .iter()
            .map(|file| file.render_text(options))
            .collect();
        blocks.extend(self.model_symbols.iter().map(|symbol| {
            format!(
                "## {}\n\n- Kind: {:?}\n- Location: `{}`\n- Origin: {:?}\n- Pack: `{}` `{}`\n- Producer: `{}` `{}`\n- Rule: `{}`\n- Proof: {:?}\n- Complete: {:?}\n- Ambiguous: {}\n- Activation: {}\n- Matched evidence: {:?}",
                symbol.qualified_name,
                symbol.kind,
                symbol.location.identity(),
                symbol.provenance.origin,
                symbol.provenance.pack_id,
                symbol.provenance.pack_version,
                symbol.provenance.producer,
                symbol.provenance.producer_version,
                symbol.provenance.rule_id.as_deref().unwrap_or("none"),
                symbol.provenance.proof,
                symbol.provenance.completeness,
                symbol.provenance.ambiguous,
                symbol.provenance.activation.reason,
                symbol.provenance.activation.matched_evidence,
            )
        }));
        if blocks.is_empty() {
            return match self.note.as_deref() {
                Some(note) => format!("No matching symbols found.\n\nNote: {note}"),
                None => "No matching symbols found.".to_string(),
            };
        }
        let mut lines = vec![
            "# Symbol search results".to_string(),
            String::new(),
            format!(
                "- Patterns: {}",
                render_inline_list(self.patterns.iter().map(String::as_str))
            ),
            format!("- Files: {} of {}", self.files.len(), self.total_files),
            format!(
                "- Model declarations: {} of {}",
                self.model_symbols.len(),
                self.total_model_symbols
            ),
        ];
        if self.truncated {
            lines.push(
                "- Truncated: yes; files ranked by symbol relevance, with recent activity used only as a tie-breaker when available."
                    .to_string(),
            );
        }
        if let Some(note) = self.note.as_deref() {
            lines.push(format!("- Note: {note}"));
        }
        lines.push(String::new());
        lines.push(blocks.join("\n\n"));
        lines.join("\n")
    }
}

fn render_too_many_symbol_matches(
    too_many: &TooManySymbolMatches,
    result: &SearchSymbolsResult,
) -> String {
    assert!(
        result.files.is_empty(),
        "ranking was skipped, so no files can be ranked: {result:?}"
    );
    let mut lines = vec![
        "# Symbol search results".to_string(),
        String::new(),
        format!(
            "- Patterns: {}",
            render_inline_list(result.patterns.iter().map(String::as_str))
        ),
        format!(
            "- Too many matches: {} symbols matched, over the {} this search will rank, so ranking was skipped and no files are listed.",
            too_many.total_candidates, too_many.cap
        ),
    ];
    if let Some(note) = result.note.as_deref() {
        lines.push(format!("- Note: {note}"));
    }
    lines.join("\n")
}

impl RenderText for SymbolLocationsResult {
    fn render_text(&self, options: RenderOptions) -> String {
        let mut lines: Vec<String> = self
            .locations
            .iter()
            .map(|location| location.render_text(options))
            .collect();
        lines.extend(self.model_locations.iter().map(|symbol| {
            format!(
                "{}: {} [{:?}; pack={}@{}; producer={}@{}; rule={}; proof={:?}; ambiguous={}; activation={}; matched_evidence={:?}]",
                symbol.qualified_name,
                symbol.location.identity(),
                symbol.provenance.origin,
                symbol.provenance.pack_id,
                symbol.provenance.pack_version,
                symbol.provenance.producer,
                symbol.provenance.producer_version,
                symbol.provenance.rule_id.as_deref().unwrap_or("none"),
                symbol.provenance.proof,
                symbol.provenance.ambiguous,
                symbol.provenance.activation.reason,
                symbol.provenance.activation.matched_evidence,
            )
        }));
        if !self.not_found.is_empty() {
            lines.push(format!(
                "Not found: {}",
                render_not_found_inline(&self.not_found)
            ));
        }
        if !self.ambiguous.is_empty() {
            lines.push(format!(
                "Ambiguous: {}",
                self.ambiguous
                    .iter()
                    .map(|item| format!("{} -> {}", item.target, item.matches.join(", ")))
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        lines.extend(
            self.incomplete
                .iter()
                .map(|item| format!("Incomplete: {item}")),
        );
        if lines.is_empty() {
            "No matching symbols found.".to_string()
        } else {
            lines.join("\n")
        }
    }
}

impl RenderText for SymbolAncestorsResult {
    fn render_text(&self, _options: RenderOptions) -> String {
        let mut blocks: Vec<String> = self
            .ancestors
            .iter()
            .map(SymbolAncestors::render_text)
            .collect();
        if !self.not_found.is_empty() {
            blocks.push(render_not_found(&self.not_found));
        }
        if !self.ambiguous.is_empty() {
            blocks.push(render_ambiguous_symbols_table(&self.ambiguous));
        }
        blocks.extend(
            self.incomplete
                .iter()
                .map(|item| format!("Incomplete: {item}")),
        );
        if blocks.is_empty() {
            "No matching ancestors found.".to_string()
        } else {
            blocks.join("\n\n")
        }
    }
}

impl RenderText for SummaryResult {
    fn render_text(&self, options: RenderOptions) -> String {
        let mut blocks: Vec<String> = self
            .summaries
            .iter()
            .map(|summary| summary.render_text(options))
            .collect();
        blocks.extend(
            self.listings
                .iter()
                .map(|listing| render_container_listing(listing, options)),
        );
        if !self.not_found.is_empty() {
            blocks.push(format!(
                "Not found: {}",
                render_not_found_inline(&self.not_found)
            ));
        }
        blocks.extend(self.ambiguous.iter().map(render_ambiguous_symbol));
        if !self.ambiguous_paths.is_empty() {
            blocks.push(render_ambiguous_paths(&self.ambiguous_paths));
        }
        blocks.extend(self.too_broad.iter().map(render_too_broad_scope));
        if !self.complete {
            let notice = match self.incomplete_reason {
                Some(SummaryIncompleteReason::SemanticModelsPending) => {
                    "semantic models selected but not published"
                }
                Some(SummaryIncompleteReason::Cancelled) => {
                    "summary lookup was cancelled before all selectors reached a verdict"
                }
                Some(SummaryIncompleteReason::TimeBudget) => {
                    "summary lookup exceeded its time budget"
                }
                Some(SummaryIncompleteReason::StructureUnavailable) => {
                    "indexed syntax was unavailable"
                }
                Some(SummaryIncompleteReason::SemanticEvidenceUnavailable) => {
                    "structured semantic evidence was unavailable"
                }
                Some(SummaryIncompleteReason::ArtifactUnavailable) => {
                    "a required artifact was unavailable"
                }
                Some(SummaryIncompleteReason::SemanticEvidenceGap) => {
                    "structured semantic evidence was incomplete"
                }
                Some(SummaryIncompleteReason::StoreFailure) => "indexed reads failed",
                Some(SummaryIncompleteReason::InternalInvariant) => {
                    "an internal engine error stopped summary lookup"
                }
                Some(SummaryIncompleteReason::SourceUnavailable) => {
                    "source content was unavailable"
                }
                None => "summary lookup was incomplete",
            };
            blocks.push(format!("Incomplete: {notice}."));
        }
        if blocks.is_empty() {
            "No matching summaries found.".to_string()
        } else {
            blocks.join("\n\n")
        }
    }
}

fn render_symbol_sources_incomplete(items: &[SymbolSourcesIncomplete]) -> String {
    let targets = items
        .iter()
        .map(|item| {
            let reason = match item.reason {
                SymbolSourcesIncompleteReason::Cancelled => "cancelled",
                SymbolSourcesIncompleteReason::ReadIncomplete => {
                    item.detail.as_deref().unwrap_or("read incomplete")
                }
                SymbolSourcesIncompleteReason::SourceUnavailable => item
                    .detail
                    .as_deref()
                    .unwrap_or("source content was unavailable"),
                SymbolSourcesIncompleteReason::InsideUnclosedConstruct => {
                    "inside a construct its file's parse never closed"
                }
            };
            format!("{} ({reason})", escape_markdown_inline_code(&item.target))
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("Incomplete: {targets}")
}

fn render_container_listing(listing: &ContainerListing, options: RenderOptions) -> String {
    let label = match listing.kind {
        ContainerKind::Directory => "Directory",
        ContainerKind::Package => "Package",
    };
    let languages = if listing.languages.is_empty() {
        String::new()
    } else {
        format!(" ({})", listing.languages.join(", "))
    };
    let mut lines = vec![format!("{label} {}{languages}", listing.target)];
    lines.extend(
        listing
            .entries
            .iter()
            .map(|entry| render_container_listing_entry(entry, options)),
    );
    if listing.entries.is_empty() {
        lines.push("(empty)".to_string());
    }
    if listing.truncated {
        lines.push(format!(
            "[showing {} of {} entries]",
            listing.entries.len(),
            listing.total_entries
        ));
    }
    lines.join("\n")
}

fn render_container_listing_entry(entry: &ContainerListingEntry, options: RenderOptions) -> String {
    match entry {
        ContainerListingEntry::Directory { path, .. } => format!("[directory] {path}"),
        ContainerListingEntry::File { path, .. } => format!("[file] {path}"),
        ContainerListingEntry::Package {
            qualified_name,
            languages,
            ..
        } => {
            let languages = if languages.is_empty() {
                String::new()
            } else {
                format!("; {}", languages.join(", "))
            };
            format!("[package{languages}] {qualified_name}")
        }
        ContainerListingEntry::Type {
            symbol,
            language,
            path,
            start_line,
            end_line,
            ..
        } => {
            let location = if options.render_line_numbers {
                format!("{path}:{start_line}..{end_line}")
            } else {
                path.clone()
            };
            format!("[type; {language}] {symbol}: {location}")
        }
    }
}

impl RenderText for SymbolSourcesResult {
    fn render_text(&self, options: RenderOptions) -> String {
        let mut blocks = Vec::new();
        if !self.sources.is_empty()
            && (!self.not_found.is_empty()
                || !self.ambiguous.is_empty()
                || !self.ambiguous_paths.is_empty())
        {
            blocks.push(render_symbol_sources_mixed_status(self));
        }
        if !self.not_found.is_empty() {
            blocks.push(render_not_found(&self.not_found));
        }
        if !self.ambiguous.is_empty() {
            blocks.push(render_ambiguous_symbols_table(&self.ambiguous));
        }
        if !self.ambiguous_paths.is_empty() {
            blocks.push(render_ambiguous_paths(&self.ambiguous_paths));
        }
        if !self.incomplete.is_empty() {
            blocks.push(render_symbol_sources_incomplete(&self.incomplete));
        } else if !self.complete {
            blocks.push(
                "Incomplete: source lookup was cancelled before all selectors reached a verdict."
                    .to_string(),
            );
        }
        blocks.extend(self.too_broad.iter().map(render_too_broad_scope));
        blocks.extend(
            self.sources
                .iter()
                .map(|source| source.render_text(options)),
        );
        if blocks.is_empty() {
            "No matching sources found.".to_string()
        } else {
            blocks.join("\n\n")
        }
    }
}

fn render_symbol_sources_mixed_status(result: &SymbolSourcesResult) -> String {
    let unresolved = result
        .not_found
        .iter()
        .map(|item| item.input.as_str())
        .chain(result.ambiguous.iter().map(|item| item.target.as_str()))
        .chain(
            result
                .ambiguous_paths
                .iter()
                .map(|item| item.input.as_str()),
        );
    format!(
        "Some requested symbols were unresolved: {} (see recovery guidance below)",
        render_inline_list(unresolved)
    )
}

impl RenderText for SkimFilesResult {
    fn render_text(&self, _options: RenderOptions) -> String {
        let blocks: Vec<String> = self.files.iter().map(render_skim_file).collect();
        let mut text = if blocks.is_empty() {
            match self.note.as_deref() {
                Some(note) => format!("No matching files found.\n\nNote: {note}"),
                None => "No matching files found.".to_string(),
            }
        } else {
            let mut text = blocks.join("\n\n");
            if self.truncated {
                text.push_str(&format!(
                    "\n\nResults truncated: showing {} of {} files selected by recent activity when available. Results are displayed alphabetically.",
                    self.files.len(),
                    self.total_files
                ));
            }
            if let Some(note) = self.note.as_deref() {
                text.push_str("\n\nNote: ");
                text.push_str(note);
            }
            if !self.ambiguous_paths.is_empty() {
                text.push_str("\n\n");
                text.push_str(&render_ambiguous_paths(&self.ambiguous_paths));
            }
            text
        };
        if !self.complete {
            text.push_str("\n\n");
            text.push_str(&crate::searchtools::summaries::read_incomplete_notice(
                self.incomplete_reason,
            ));
        }
        text
    }
}

impl RenderText for MostRelevantFilesResult {
    fn render_text(&self, _options: RenderOptions) -> String {
        if self.files.is_empty()
            && self.not_found.is_empty()
            && self.duplicates.is_empty()
            && self.ambiguous_paths.is_empty()
            && self.complete
        {
            return "No related files found.".to_string();
        }

        let mut lines: Vec<String> = self
            .files
            .iter()
            .map(|file| format!("{} [{}]", file.path, file.test.label()))
            .collect();
        if !self.not_found.is_empty() {
            lines.push(format!(
                "Not found: {}",
                render_not_found_inline(&self.not_found)
            ));
        }
        if !self.duplicates.is_empty() {
            lines.push(format!("Duplicate seeds: {}", self.duplicates.join(", ")));
        }
        if !self.ambiguous_paths.is_empty() {
            lines.push(String::new());
            lines.push(render_ambiguous_paths(&self.ambiguous_paths));
        }
        if !self.complete {
            lines.push(String::new());
            let reason = match self.incomplete_reason {
                Some(MostRelevantFilesIncompleteReason::TimeBudget) => {
                    "the request exceeded its time budget before a complete result could be \
                     published"
                }
                Some(MostRelevantFilesIncompleteReason::Cancelled) => {
                    "the request was cancelled before a complete result could be published"
                }
                Some(MostRelevantFilesIncompleteReason::UsageGraphIncomplete) => {
                    "the usage graph could not certify a complete edge inventory"
                }
                Some(MostRelevantFilesIncompleteReason::HistoryPartial) => "commit-history ranking used partial history because a boundary commit could not be diffed",
                Some(MostRelevantFilesIncompleteReason::UsageGraphIncompleteAndHistoryPartial) => "the usage graph could not certify a complete edge inventory and commit-history ranking used partial history",
                Some(MostRelevantFilesIncompleteReason::ImportNeighbourhoodIncompleteAndHistoryPartial) => "the reverse-import neighbourhood could not be certified complete and commit-history ranking used partial history",
                Some(MostRelevantFilesIncompleteReason::HistoryUnavailable) => {
                    "this repository could not supply recent commit history locally"
                }
                Some(
                    MostRelevantFilesIncompleteReason::UsageGraphIncompleteAndHistoryUnavailable,
                ) => {
                    "the usage graph could not certify a complete edge inventory and this \
                     repository could not supply recent commit history locally"
                }
                Some(MostRelevantFilesIncompleteReason::ImportNeighbourhoodIncomplete) => {
                    "the reverse-import neighbourhood could not be certified complete"
                }
                Some(
                    MostRelevantFilesIncompleteReason::ImportNeighbourhoodIncompleteAndHistoryUnavailable,
                ) => {
                    "the reverse-import neighbourhood could not be certified complete and this \
                     repository could not supply recent commit history locally"
                }
                None => "the requested ranking did not complete",
            };
            lines.push(format!("Incomplete: {reason}."));
        }
        lines.join("\n")
    }
}

impl RenderText for ScanUsagesResult {
    fn render_text(&self, _options: RenderOptions) -> String {
        if self.results.is_empty() {
            return format!("No {} requests were provided.", self.surface.tool_name());
        }
        let mut sections = Vec::new();
        if self.results.iter().any(|entry| {
            matches!(
                entry.status,
                ScanUsagesStatus::VerifiedAbsent
                    | ScanUsagesStatus::NoExternalUsages
                    | ScanUsagesStatus::UnverifiedAbsent
            )
        }) {
            let truncated_absence = self.results.iter().any(|entry| {
                entry.status == ScanUsagesStatus::UnverifiedAbsent
                    && entry.absence_caveats.iter().any(|caveat| {
                        *caveat
                            == crate::searchtools::scan_usages::ScanUsagesAbsenceCaveat::CandidateFilesTruncated
                    })
            });
            sections.push(render_scan_usages_scope(&self.scope, truncated_absence));
        }
        if self.results.len() > 1 {
            sections.push(render_scan_usages_summary_banner(self));
        }
        sections.extend(self.results.iter().map(render_scan_usages_entry_text));
        sections.join("\n\n")
    }
}

impl RenderText for UsageGraphResult {
    fn render_text(&self, options: RenderOptions) -> String {
        let mut lines = vec![format!(
            "{} nodes, {} edges",
            self.nodes.len(),
            self.edges.len()
        )];
        if !self.complete {
            lines.push("Incomplete graph:".to_string());
            lines.extend(
                self.incomplete_reasons
                    .iter()
                    .map(|reason| format!("- {}: {}", reason.code, reason.message)),
            );
        }
        if !self.scope_obligations.is_empty() {
            lines.push("Graph scope assumptions:".into());
            lines.extend(
                self.scope_obligations
                    .iter()
                    .map(|obligation| format!("- {}: {}", obligation.code, obligation.message)),
            );
        }
        if !self.truncated_symbols.is_empty() {
            lines.push(format!(
                "{} truncated symbol(s); re-call {} with narrower paths for call-site detail:",
                self.truncated_symbols.len(),
                if options.render_line_numbers {
                    "scan_usages_by_location"
                } else {
                    "scan_usages_by_reference"
                }
            ));
            lines.extend(self.truncated_symbols.iter().map(|symbol| {
                format!(
                    "- {} ({}): {} callsites exceeded limit {}",
                    symbol.fqn, symbol.language, symbol.total_callsites, symbol.limit
                )
            }));
        }
        lines.join("\n")
    }
}

fn render_scan_usages_entry_text(entry: &ScanUsagesEntry) -> String {
    let label = render_scan_usages_input(&entry.input);
    let mut lines = vec![format!("{}: {}", label, entry.status.as_str())];
    if let Some(message) = &entry.message {
        lines.push(format!("  message: {message}"));
    }
    if let (Some(fq_name), Some(path), Some(line)) = (
        entry.fq_name.as_ref(),
        entry.definition_path.as_ref(),
        entry.definition_line,
    ) {
        lines.push(format!("  resolved: {fq_name} ({path}:{line})"));
    }
    for note in &entry.notes {
        lines.push(format!("  note: {note}"));
    }
    if let Some(total_hits) = entry.total_hits {
        lines.push(format!("  proven usage(s): {total_hits}"));
    }
    for relation in &entry.model_relations {
        lines.push(format!(
            "  modeled relation: {} {} -> {} [origin={:?}; pack={}@{}; producer={}@{}; rule={}; proof={:?}; completeness={:?}; ambiguous={}; activation={}; matched_evidence={:?}]",
            relation.kind,
            relation.from,
            relation.to,
            relation.provenance.origin,
            relation.provenance.pack_id,
            relation.provenance.pack_version,
            relation.provenance.producer,
            relation.provenance.producer_version,
            relation.provenance.rule_id.as_deref().unwrap_or("none"),
            relation.provenance.proof,
            relation.provenance.completeness,
            relation.provenance.ambiguous,
            relation.provenance.activation.reason,
            relation.provenance.activation.matched_evidence,
        ));
    }
    if entry.model_relations_omitted != 0 {
        lines.push(format!(
            "  modeled relation(s) omitted: {}",
            entry.model_relations_omitted
        ));
    }
    if let Some(unproven_hits) = entry.unproven_hits
        && unproven_hits > 0
    {
        lines.push(format!("  unproven match(es): {unproven_hits}"));
    }
    if !entry.absence_caveats.is_empty() {
        let caveats = entry
            .absence_caveats
            .iter()
            .map(|caveat| caveat.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("  absence caveat(s): {caveats}"));
    }
    if let Some(count) = entry.definition_sites_excluded {
        lines.push(format!(
            "  note: {count} definition-site hit(s) were excluded from external usages."
        ));
    }
    if let Some(count) = entry.files_truncated {
        lines.push(format!(
            "  note: {count} file group(s) omitted from rendered output; re-call with narrower paths for detail."
        ));
    }
    if !entry.candidate_targets.is_empty() {
        lines.push(format!(
            "  candidate target(s): {}",
            entry.candidate_targets.join(", ")
        ));
    }
    if let Some(too_many) = &entry.too_many_candidates {
        lines.push(format!(
            "  resolution cap: {} declaration(s) matched, over the limit {}; no candidate list was produced",
            too_many.total_candidates, too_many.cap
        ));
    }
    if let Some(total_callsites) = entry.total_callsites {
        let limit = entry
            .limit
            .map(|limit| limit.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        lines.push(format!(
            "  callsite cap: {total_callsites} callsites exceeded limit {limit}"
        ));
    }
    if let Some(sample) = &entry.candidate_files_sample {
        if !sample.scanned.is_empty() {
            lines.push(format!("  scanned: {}", sample.scanned.join(", ")));
        }
        if sample.omitted_count > 0 {
            lines.push(format!(
                "  omitted {} file(s): {}",
                sample.omitted_count,
                sample.omitted.join(", ")
            ));
        }
    }
    if let Some(count) = entry.same_owner_sites {
        lines.push(format!(
            "  same-owner site(s): {count} (excluded from external usage counts)"
        ));
    }
    lines.extend(render_usage_file_groups_text(&entry.files, false));
    if !entry.same_owner_files.is_empty() {
        lines.push("same-owner sites (self/this receiver or own-type static):".to_string());
        lines.extend(render_usage_file_groups_text(&entry.same_owner_files, true));
    }
    if !entry.unproven_files.is_empty() {
        lines.push("unproven matches:".to_string());
        lines.extend(render_usage_file_groups_text(&entry.unproven_files, true));
    }
    lines.join("\n")
}

fn render_scan_usages_scope(
    scope: &crate::searchtools::scan_usages::ScanUsagesScope,
    truncated_absence: bool,
) -> String {
    let source_scope = if scope.include_tests {
        "analyzed source including test files"
    } else {
        "production analyzed source only (include_tests=false)"
    };
    let path_scope = if scope.whole_workspace {
        // "whole analyzed workspace" is a false statement for a session built
        // over a named subset, and this is the channel a model actually reads,
        // so the rendered scope names the slice too (#2770).
        match scope.session_subset {
            Some(subset) => format!(
                "whole analyzed workspace, which this session scopes to {} file{}",
                subset.files,
                if subset.files == 1 { "" } else { "s" }
            ),
            None => "whole analyzed workspace".to_string(),
        }
    } else {
        let mut rendered = format!("effective paths: {}", scope.paths.join(", "));
        if let Some(omitted) = scope.paths_omitted {
            rendered.push_str(&format!(" (+{omitted} more)"));
        }
        rendered
    };
    let mut lines = vec![format!("Scope: {source_scope}; {path_scope}.")];
    if let Some(ignored) = scope.ignored_paths {
        let label = if ignored == 1 {
            "filter was ignored because it was"
        } else {
            "filters were ignored because they were"
        };
        lines.push(format!(
            "Note: {ignored} supplied path {label} blank or invalid."
        ));
    }
    if !scope.unmatched_paths.is_empty() {
        let more = scope
            .unmatched_paths_omitted
            .map(|count| format!(" (+{count} more)"))
            .unwrap_or_default();
        lines.push(format!(
            "Note: these paths name no workspace file or directory and searched nothing: {}{more}. Check the spelling against the workspace tree.",
            scope.unmatched_paths.join(", ")
        ));
    }
    if !scope.include_tests {
        lines.push(
            "Next step for absent results: retry with include_tests=true to include test usages."
                .to_string(),
        );
    }
    if !scope.whole_workspace && !truncated_absence {
        lines.push(
            "Next step for a broader absence check: drop or widen paths to search the whole analyzed workspace."
                .to_string(),
        );
    }
    lines.join("\n")
}

fn render_scan_usages_summary_banner(result: &ScanUsagesResult) -> String {
    let summary = &result.summary;
    let mut parts = Vec::new();
    push_scan_usages_status_count(&mut parts, summary.found, ScanUsagesStatus::Found);
    push_scan_usages_status_count(
        &mut parts,
        summary.verified_absent,
        ScanUsagesStatus::VerifiedAbsent,
    );
    push_scan_usages_status_count(
        &mut parts,
        summary.no_external_usages,
        ScanUsagesStatus::NoExternalUsages,
    );
    push_scan_usages_status_count(
        &mut parts,
        summary.unverified_absent,
        ScanUsagesStatus::UnverifiedAbsent,
    );
    push_scan_usages_status_count(&mut parts, summary.not_found, ScanUsagesStatus::NotFound);
    push_scan_usages_status_count(&mut parts, summary.ambiguous, ScanUsagesStatus::Ambiguous);
    push_scan_usages_status_count(&mut parts, summary.failure, ScanUsagesStatus::Failure);
    push_scan_usages_status_count(
        &mut parts,
        summary.too_many_callsites,
        ScanUsagesStatus::TooManyCallsites,
    );
    let request_label = if summary.requested == 1 {
        "request"
    } else {
        "requests"
    };
    let mut lines = vec![format!(
        "{} {} {request_label}: {}; see per-request sections.",
        summary.requested,
        result.surface.tool_name(),
        parts.join("; ")
    )];

    let zero_members = result
        .results
        .iter()
        .filter(|entry| {
            matches!(
                entry.status,
                ScanUsagesStatus::VerifiedAbsent
                    | ScanUsagesStatus::NoExternalUsages
                    | ScanUsagesStatus::UnverifiedAbsent
            )
        })
        .map(|entry| {
            format!(
                "{} ({})",
                render_scan_usages_input(&entry.input),
                entry.status.as_str()
            )
        })
        .collect::<Vec<_>>();
    if !zero_members.is_empty() {
        lines.push(format!("No proven usages: {}.", zero_members.join(", ")));
    }

    let not_found = render_scan_usages_members_with_status(result, ScanUsagesStatus::NotFound);
    if !not_found.is_empty() {
        lines.push(format!("Not found: {}.", not_found.join(", ")));
    }

    let failures = render_scan_usages_members_with_status(result, ScanUsagesStatus::Failure);
    if !failures.is_empty() {
        lines.push(format!("Failures: {}.", failures.join(", ")));
    }

    lines.join("\n")
}

fn push_scan_usages_status_count(parts: &mut Vec<String>, count: usize, status: ScanUsagesStatus) {
    if count > 0 {
        parts.push(format!("{count} {}", status.as_str()));
    }
}

fn render_scan_usages_members_with_status(
    result: &ScanUsagesResult,
    status: ScanUsagesStatus,
) -> Vec<String> {
    result
        .results
        .iter()
        .filter(|entry| entry.status == status)
        .map(|entry| render_scan_usages_input(&entry.input))
        .collect()
}

fn render_scan_usages_input(input: &ScanUsagesInput) -> String {
    match input {
        ScanUsagesInput::Symbol(symbol) => symbol.clone(),
        ScanUsagesInput::Target(target) => scan_usages_target_label(target),
    }
}

fn render_usage_file_groups_text(files: &[UsageFileGroup], indent: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let prefix = if indent { "  " } else { "" };
    for file in files {
        lines.push(format!("{prefix}{}", file.path));
        if file.hits.is_empty() {
            if let Some(hit_count) = file.hit_count {
                lines.push(format!("{prefix}  {hit_count} hit(s)"));
            }
            continue;
        }
        for hit in &file.hits {
            lines.extend(render_usage_location_text(hit, prefix));
        }
    }
    lines
}

fn render_usage_location_text(hit: &UsageLocation, prefix: &str) -> Vec<String> {
    let location = match (hit.column, hit.end_line, hit.end_column) {
        (Some(column), Some(end_line), Some(end_column)) => {
            format!("{}:{column}-{end_line}:{end_column}", hit.line)
        }
        _ => hit.line.to_string(),
    };
    let mut line = format!("{prefix}  line {location}");
    if !hit.enclosing.is_empty() {
        line.push_str(&format!(" in {}", hit.enclosing));
    }
    if let Some(kind) = &hit.kind {
        line.push_str(&format!(" [{kind}]"));
    }
    if hit.confidence < 1.0 {
        line.push_str(&format!(" [confidence {:.2}]", hit.confidence));
    }
    let mut lines = vec![line];
    if let Some(snippet) = &hit.snippet {
        lines.extend(
            model_context::cap_lines(snippet)
                .lines()
                .map(|snippet_line| format!("{prefix}    {snippet_line}")),
        );
    }
    lines
}

fn render_search_symbol_file(file: &SearchSymbolsFile, options: RenderOptions) -> String {
    let mut lines = vec![
        format!(
            "## {} ({} lines)",
            escape_markdown_heading(&file.path),
            file.loc
        ),
        String::new(),
    ];
    append_symbol_hits(&mut lines, "Class", "Classes", &file.classes, options);
    append_symbol_hits(
        &mut lines,
        "Function",
        "Functions",
        &file.functions,
        options,
    );
    append_symbol_hits(&mut lines, "Field", "Fields", &file.fields, options);
    append_symbol_hits(&mut lines, "Module", "Modules", &file.modules, options);
    append_symbol_hits(&mut lines, "Macro", "Macros", &file.macros, options);
    lines.join("\n")
}

fn append_symbol_hits(
    lines: &mut Vec<String>,
    label: &str,
    heading: &str,
    hits: &[SearchSymbolHit],
    options: RenderOptions,
) {
    if hits.is_empty() {
        return;
    }
    if lines.last().is_some_and(|line| !line.is_empty()) {
        lines.push(String::new());
    }
    lines.push(format!("### {heading}"));
    lines.push(String::new());
    if options.render_line_numbers {
        lines.push("| Kind | Line | Symbol | Signature |".to_string());
        lines.push("| --- | ---: | --- | --- |".to_string());
        lines.extend(hits.iter().map(|hit| {
            format!(
                "| {} | {} | {} | {} |",
                label,
                render_symbol_line(hit.line),
                escape_markdown_table_cell(&hit.symbol),
                escape_markdown_table_cell(&hit.signature)
            )
        }));
    } else {
        lines.push("| Kind | Symbol | Signature |".to_string());
        lines.push("| --- | --- | --- |".to_string());
        lines.extend(hits.iter().map(|hit| {
            format!(
                "| {} | {} | {} |",
                label,
                escape_markdown_table_cell(&hit.symbol),
                escape_markdown_table_cell(&hit.signature)
            )
        }));
    }
}

fn render_summary_block(block: &SummaryBlock, options: RenderOptions) -> String {
    let mut chunks = vec![block.path.clone()];
    if let Some(fallback_reason) = &block.fallback_reason {
        chunks.push(format!("Note: {fallback_reason}"));
    }
    chunks.extend(
        block
            .elements
            .iter()
            .filter(|element| !element.text.is_empty())
            .map(|element| element.render_text(options)),
    );
    chunks.join("\n").trim().to_string()
}

fn render_ambiguous_symbol(symbol: &AmbiguousSymbol) -> String {
    let mut lines = vec![format!(
        "Ambiguous {}: {}",
        symbol.target,
        symbol.matches.join(", ")
    )];
    if let Some(note) = &symbol.note {
        lines.push(format!("Note: {note}"));
    }
    lines.join("\n")
}

fn render_ambiguous_paths(paths: &[AmbiguousPathInput]) -> String {
    let mut lines = vec!["Ambiguous paths:".to_string()];
    lines.extend(
        paths
            .iter()
            .map(|item| format!("- {} -> {}", item.input, item.matches.join(", "))),
    );
    lines.join("\n")
}

fn render_too_broad_scope(scope: &TooBroadScope) -> String {
    match scope.matched_kind {
        TooBroadMatch::Files => {
            // A file scope is only reported once it matched more files than
            // the cap, so it always carries at least one sample path.
            assert!(
                !scope.sample.is_empty(),
                "too-broad file scope without a sample: {scope:?}"
            );
            [
                format!(
                    "Too broad: target {} matched {} files, over the {} file limit for one target, so it was skipped.",
                    scope.target, scope.matched, scope.cap
                ),
                format!("Sample of the match: {}", scope.sample.join(", ")),
                scope.note.clone(),
            ]
            .join("\n")
        }
        // No sample by construction: the candidate list is the work the cap
        // skipped (#1908). Same wording as `scan_usages`, which applies the
        // same cap to the same resolution phase.
        TooBroadMatch::Declarations => {
            assert!(
                scope.sample.is_empty(),
                "a skipped resolution fan-out cannot carry a sample: {scope:?}"
            );
            format!(
                "Too broad: target {} matched {} declarations, over the {}-declaration resolution limit for one selector, so no candidate list was produced.\n{}",
                scope.target, scope.matched, scope.cap, scope.note
            )
        }
    }
}

fn render_skim_file(file: &SkimFile) -> String {
    let mut lines = vec![format!("{} ({} lines)", file.path, file.loc)];
    lines.extend(file.lines.iter().cloned());
    lines.join("\n")
}

impl SearchSymbolsFile {
    fn render_text(&self, options: RenderOptions) -> String {
        render_search_symbol_file(self, options)
    }
}

impl SymbolLocation {
    fn render_text(&self, options: RenderOptions) -> String {
        if options.render_line_numbers {
            return format!(
                "{}: {}:{}..{}",
                self.symbol, self.path, self.start_line, self.end_line
            );
        }
        format!("{}: {}", self.symbol, self.path)
    }
}

impl SymbolAncestors {
    fn render_text(&self) -> String {
        let mut lines = vec![
            format!("## {}", escape_markdown_heading(&self.symbol)),
            String::new(),
        ];
        if self.ancestors.is_empty() && self.complete {
            lines.push("No ancestors.".to_string());
        } else {
            lines.extend(
                self.ancestors
                    .iter()
                    .map(|ancestor| format!("- {}", escape_markdown_inline_code(ancestor))),
            );
        }
        if !self.complete {
            if !self.incomplete_reasons.is_empty() {
                lines.push(format!(
                    "Incomplete: {}",
                    self.incomplete_reasons.join(", ")
                ));
            }
            for group in &self.alternatives {
                lines.push(format!("One of: {}", group.join(" | ")));
            }
        }
        lines.join("\n")
    }
}

impl SummaryBlock {
    fn render_text(&self, options: RenderOptions) -> String {
        render_summary_block(self, options)
    }
}

impl SummaryElement {
    fn render_text(&self, options: RenderOptions) -> String {
        let safe_text = model_context::cap_lines(&self.text);
        if self.presentation.as_deref() == Some("sampled_excerpt") {
            return safe_text;
        }
        let lines: Vec<&str> = safe_text.lines().collect();
        if lines.is_empty() {
            return String::new();
        }
        if !options.render_line_numbers {
            return safe_text;
        }
        let prefix = if self.start_line == self.end_line {
            format!("{}: {}", self.start_line, lines[0])
        } else {
            format!("{}..{}: {}", self.start_line, self.end_line, lines[0])
        };
        std::iter::once(prefix)
            .chain(lines.into_iter().skip(1).map(str::to_string))
            .collect::<Vec<String>>()
            .join("\n")
    }
}

impl SourceBlock {
    fn render_text(&self, options: RenderOptions) -> String {
        let mut header = if options.render_line_numbers {
            format!(
                "## {}\n\n- Location: {}:{}..{}",
                escape_markdown_heading(&self.label),
                self.path,
                self.start_line,
                self.end_line
            )
        } else {
            format!(
                "## {}\n\n- Path: {}",
                escape_markdown_heading(&self.label),
                self.path
            )
        };
        if let Some(note) = &self.note {
            header.push_str(&format!("\n- Note: {note}"));
        }
        if let Some(role) = &self.occurrence_role {
            header.push_str(&format!("\n- Occurrence: {role}"));
        }
        if let Some(selector) = &self.canonical_selector {
            header.push_str(&format!("\n- Canonical selector: `{selector}`"));
        }
        // A sampled excerpt is head+tail with an OMITTED delimiter in between, so
        // sequential numbering would fabricate line numbers after the gap.
        let body = if self.presentation.as_deref() == Some("sampled_excerpt") {
            model_context::cap_lines(&self.text)
        } else {
            render_source_body(&self.text, self.start_line, options)
        };
        format!("{header}\n\n{}", fenced_code_block(&body))
    }
}

fn render_source_body(text: &str, start_line: usize, options: RenderOptions) -> String {
    let safe_text = model_context::cap_lines(text);
    if !options.render_line_numbers {
        return safe_text;
    }
    safe_text
        .lines()
        .enumerate()
        .map(|(idx, line)| format!("{}: {}", start_line + idx, line))
        .collect::<Vec<String>>()
        .join("\n")
}

fn render_symbol_line(line: usize) -> String {
    if line > 0 {
        line.to_string()
    } else {
        String::new()
    }
}

fn render_inline_list<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let rendered: Vec<_> = items.map(escape_markdown_inline_code).collect();
    if rendered.is_empty() {
        "`<none>`".to_string()
    } else {
        rendered.join(", ")
    }
}

fn render_not_found_inline(items: &[NotFoundInput]) -> String {
    items
        .iter()
        .map(render_not_found_item)
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_not_found_item(item: &NotFoundInput) -> String {
    let input = escape_markdown_inline_code(&item.input);
    match &item.note {
        Some(note) => format!("{input}: {note}"),
        None => input,
    }
}

fn render_not_found(items: &[NotFoundInput]) -> String {
    let mut lines = vec!["## Not found".to_string(), String::new()];
    lines.extend(
        items
            .iter()
            .map(|item| format!("- {}", render_not_found_item(item))),
    );
    lines.join("\n")
}

fn render_ambiguous_symbols_table(symbols: &[AmbiguousSymbol]) -> String {
    let mut lines = vec![
        "## Ambiguous symbols".to_string(),
        String::new(),
        "| Target | Matches | Note |".to_string(),
        "| --- | --- | --- |".to_string(),
    ];
    lines.extend(symbols.iter().map(|symbol| {
        format!(
            "| {} | {} | {} |",
            escape_markdown_table_cell(&symbol.target),
            escape_markdown_table_cell(&symbol.matches.join(", ")),
            escape_markdown_table_cell(symbol.note.as_deref().unwrap_or(""))
        )
    }));
    lines.join("\n")
}

fn fenced_code_block(text: &str) -> String {
    let fence = code_fence_for(text);
    format!("{fence}text\n{text}\n{fence}")
}

fn code_fence_for(text: &str) -> String {
    let mut longest_run = 0;
    let mut current_run = 0;
    for ch in text.chars() {
        if ch == '`' {
            current_run += 1;
            longest_run = longest_run.max(current_run);
        } else {
            current_run = 0;
        }
    }
    "`".repeat(longest_run.max(2) + 1)
}

fn escape_markdown_inline_code(text: &str) -> String {
    format!("`{}`", text.replace('`', "\\`"))
}

fn escape_markdown_heading(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

fn escape_markdown_table_cell(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\n', "<br>")
        .replace('\r', "")
}

#[cfg(test)]
#[path = "searchtools_render/rendered_reasons.rs"]
mod rendered_reasons;

#[cfg(test)]
mod tests {

    use crate::searchtools_render::*;

    #[test]
    fn symbol_sources_renders_incomplete_targets_without_not_found_claim() {
        let result = SymbolSourcesResult {
            sources: vec![SourceBlock {
                origin: crate::searchtools::sources::SourceOrigin::Workspace,
                label: "Ready".to_string(),
                path: "src/Ready.java".to_string(),
                start_line: 1,
                end_line: 1,
                text: "class Ready {}".to_string(),
                canonical_selector: None,
                occurrence_role: None,
                presentation: None,
                note: None,
                semantic_model: None,
                inside_unclosed_construct: None,
            }],
            not_found: Vec::new(),
            ambiguous: Vec::new(),
            ambiguous_paths: Vec::new(),
            too_broad: Vec::new(),
            complete: false,
            incomplete: vec![SymbolSourcesIncomplete {
                target: "Slow".to_string(),
                reason: SymbolSourcesIncompleteReason::Cancelled,
                detail: None,
            }],
        };

        let text = result.render_text(RenderOptions::default());

        assert!(text.contains("Incomplete:"), "{text}");
        assert!(text.contains("Ready"), "{text}");
        assert!(text.contains("Slow"), "{text}");
        assert!(text.contains("cancelled"), "{text}");
        assert!(!text.contains("Not found"), "{text}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#592: Checks truncated absence suggests widening only for ordinary path scoping, not when the actual limitation is a candidate cap"
    )]
    fn truncated_absence_scope_does_not_recommend_widening_paths() {
        let scope = crate::searchtools::scan_usages::ScanUsagesScope {
            include_tests: true,
            whole_workspace: false,
            session_subset: None,
            paths: vec!["src/**/*.rs".to_string()],
            paths_omitted: None,
            ignored_paths: None,
            unmatched_paths: Vec::new(),
            unmatched_paths_omitted: None,
        };

        let ordinary = render_scan_usages_scope(&scope, false);
        assert!(ordinary.contains("drop or widen paths"), "{ordinary}");

        let truncated = render_scan_usages_scope(&scope, true);
        assert!(!truncated.contains("drop or widen paths"), "{truncated}");
    }

    #[test]
    fn most_relevant_files_renders_partial_history() {
        let result = MostRelevantFilesResult {
            session_subset: None,
            files: Vec::new(),
            not_found: Vec::new(),
            ambiguous_paths: Vec::new(),
            duplicates: Vec::new(),
            complete: false,
            ranking_mode_used: crate::relevance::MostRelevantFilesRankingMode::Cascade,
            incomplete_reason: Some(MostRelevantFilesIncompleteReason::HistoryPartial),
        };
        let text = result.render_text(RenderOptions::default());
        assert!(text.contains("partial history"), "{text}");
        assert_eq!(
            serde_json::to_value(result).unwrap()["incomplete_reason"],
            "history_partial"
        );
    }

    #[test]
    fn most_relevant_files_renders_both_independent_incomplete_reasons() {
        let result = MostRelevantFilesResult {
            session_subset: None,
            files: Vec::new(),
            not_found: Vec::new(),
            ambiguous_paths: Vec::new(),
            duplicates: Vec::new(),
            complete: false,
            ranking_mode_used: crate::relevance::MostRelevantFilesRankingMode::UsageGraphExact,
            incomplete_reason: Some(
                MostRelevantFilesIncompleteReason::UsageGraphIncompleteAndHistoryUnavailable,
            ),
        };

        let text = result.render_text(RenderOptions::default());

        assert!(text.contains("complete edge inventory"), "{text}");
        assert!(text.contains("recent commit history"), "{text}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2770: whole-workspace scope discloses the session-limited file slice"
    )]
    fn whole_workspace_scope_names_the_session_slice_when_there_is_one() {
        let whole = crate::searchtools::scan_usages::ScanUsagesScope {
            include_tests: true,
            whole_workspace: true,
            session_subset: None,
            paths: Vec::new(),
            paths_omitted: None,
            ignored_paths: None,
            unmatched_paths: Vec::new(),
            unmatched_paths_omitted: None,
        };
        let scoped = crate::searchtools::scan_usages::ScanUsagesScope {
            session_subset: Some(brokk_bifrost_core::analyzer::project::SubsetCoverage {
                files: 12,
            }),
            ..whole.clone()
        };
        let one_file = crate::searchtools::scan_usages::ScanUsagesScope {
            session_subset: Some(brokk_bifrost_core::analyzer::project::SubsetCoverage {
                files: 1,
            }),
            ..whole.clone()
        };

        assert_eq!(
            "Scope: analyzed source including test files; whole analyzed workspace.",
            render_scan_usages_scope(&whole, false)
        );
        assert_eq!(
            "Scope: analyzed source including test files; whole analyzed workspace, which this session scopes to 12 files.",
            render_scan_usages_scope(&scoped, false)
        );
        assert_eq!(
            "Scope: analyzed source including test files; whole analyzed workspace, which this session scopes to 1 file.",
            render_scan_usages_scope(&one_file, false)
        );
    }
}
