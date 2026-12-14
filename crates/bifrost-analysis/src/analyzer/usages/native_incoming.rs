//! Request-local projection of selected inverse rows into incoming calls.
//!
//! Languages retain source authority and operation publication. This assembler
//! never changes an edge's binding proof based on its source-level call shape.

use std::sync::Arc;

use crate::analyzer::structural::facts::FileFacts;
use crate::analyzer::structural::reference_edges::{EdgeDerivationResult, ReferenceEdgeRow};
use crate::analyzer::usages::call_relations::{
    CallRelationBudgetRefusal, CallRelationDiagnostic, CallRelationDiagnosticCode,
    CallRelationDiagnosticPayload, CallRelationLimits, CallRelationResult, CallRelationScanLimit,
    CallRelationWork, CallSite, CallerInventoryCoverage, is_call_relation_unit, raw_call_site,
};
use crate::analyzer::usages::get_definition::call_sites::{
    CallSiteSyntax, call_site_syntax_for_reference,
};
use crate::analyzer::usages::proof_rank;
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile};
use brokk_bifrost_core::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use brokk_bifrost_core::analyzer::usages::model::{ReferenceKind, UsageHitKind, UsageProof};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashMap;

/// A file's source-authority admission, cached only for this request.
pub enum IncomingFile {
    Rejected,
    Loaded(Option<Arc<FileFacts>>),
}

/// File and byte accounting shared by the language authority checks.
pub struct IncomingFileBudget<'a> {
    limits: CallRelationLimits,
    work: &'a mut CallRelationWork,
    truncated: &'a mut bool,
    refused_scan_limit: Option<CallRelationScanLimit>,
    budget_refusals: &'a mut Vec<CallRelationBudgetRefusal>,
    /// The refused scan limits, joined into the projection's captures once
    /// the file is loaded.
    reuse: ReuseVerdict,
}

impl IncomingFileBudget<'_> {
    pub fn file_capacity_exhausted(&mut self) -> bool {
        let refused = brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            self.work.scanned_files,
            self.limits.max_files,
        )
        .try_allow(1)
        .err();
        let exhausted = refused.is_some();
        *self.truncated |= exhausted;
        if let Some(refused) = refused {
            self.reuse.join_in(refused.reuse_verdict());
            self.refused_scan_limit = Some(CallRelationScanLimit::Files);
            CallRelationBudgetRefusal::Files {
                consumed: self.work.scanned_files,
                limit: self.limits.max_files,
            }
            .record(self.budget_refusals);
        }
        exhausted
    }

    pub fn source_fits(&mut self, bytes: usize) -> bool {
        let refused = brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            self.work.scanned_source_bytes,
            self.limits.max_source_bytes,
        )
        .try_allow(bytes)
        .err();
        let fits = refused.is_none();
        *self.truncated |= !fits;
        if let Some(refused) = refused {
            self.reuse.join_in(refused.reuse_verdict());
            self.refused_scan_limit = Some(CallRelationScanLimit::SourceBytes);
            CallRelationBudgetRefusal::SourceBytes {
                consumed: self.work.scanned_source_bytes,
                attempted: self.work.scanned_source_bytes.saturating_add(bytes),
                limit: self.limits.max_source_bytes,
            }
            .record(self.budget_refusals);
        }
        fits
    }

    pub fn admit_source(&mut self, bytes: usize) -> bool {
        if self.file_capacity_exhausted() || !self.source_fits(bytes) {
            return false;
        }
        self.work.scanned_files += 1;
        self.work.scanned_source_bytes += bytes;
        true
    }
}

/// Projection failures whose vocabulary belongs to the language.
pub enum IncomingProjectionIssue<'a> {
    FactsUnavailable(&'a ProjectFile),
    OwnerUnavailable(&'a ReferenceEdgeRow),
}

/// Source authority, owner rules and diagnostic vocabulary for incoming calls.
pub trait IncomingCallProjection {
    type Error;

    fn load_file(
        &mut self,
        file: &ProjectFile,
        budget: &mut IncomingFileBudget<'_>,
        diagnostics: &mut Vec<CallRelationDiagnostic>,
    ) -> Result<IncomingFile, Self::Error>;

    /// Check source inventory gaps even when no forward edge reaches a target.
    fn file_inventory_diagnostic(
        &mut self,
        _file: &ProjectFile,
        _target: &CodeUnit,
    ) -> Option<CallRelationDiagnostic> {
        None
    }

    /// Language grammar may exclude references before charging a candidate.
    /// The shared projection marks the inventory Incomplete for every
    /// rejected reference, because a rejection does not prove the occurrence
    /// cannot call the target.
    fn accept_reference(&self, _edge: &ReferenceEdgeRow, _syntax: &CallSiteSyntax) -> bool {
        true
    }

    /// Resolve convention syntax from the language's structured tree.
    fn convention_syntax(&self, _edge: &ReferenceEdgeRow) -> Option<CallSiteSyntax> {
        None
    }

    /// Whether dispatch can reach this target without a named reverse row.
    ///
    /// The projection asks only while the caller inventory is still Complete,
    /// so a language that never seeds Complete before projecting never
    /// reaches this hook. Java seeds no Complete inventory today; once it
    /// does, it must answer here for targets the JDK can call back without a
    /// source reference, such as `Runnable.run`, `compareTo` and `equals`.
    fn unenumerable_dispatch(&mut self, _target: &CodeUnit) -> Result<bool, Self::Error> {
        Ok(false)
    }

    fn caller(&self, edge: &ReferenceEdgeRow, _syntax: &CallSiteSyntax) -> Option<CodeUnit> {
        edge.site.enclosing.clone()
    }

    /// Keep admitted source evidence only for a surviving scan candidate that
    /// needs diagnostic rechecking. No hook runs before grants or on cancellation.
    fn retain_diagnostic_source(
        &mut self,
        _file: &ProjectFile,
        _facts: &FileFacts,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn report_issue(&self, issue: IncomingProjectionIssue<'_>) -> CallRelationDiagnostic;

    /// Join a refused scan limit into the language's current captures. The
    /// incoming sites cannot carry a verdict, so the projection, which owns
    /// the analyzer, routes it.
    fn join_reuse_verdict(&self, verdict: ReuseVerdict);
}

/// Pending calls and paired language metadata for exactly one requested target.
/// Only project_selected_incoming constructs this request-local collection.
pub struct IncomingSites<M>(Vec<(CallSite, usize, M)>);

/// Project rows for exactly one target, asserted on every selected edge.
/// Metadata remains paired until finish_incoming_sites removes duplicate calls.
///
/// None denotes cancellation. A selected-operation caller must discard its
/// provisional result on cancellation or error and publish only after Ready.
pub fn project_selected_incoming<'e, M, P: IncomingCallProjection>(
    projection: &mut P,
    target: &CodeUnit,
    rows: impl IntoIterator<Item = (&'e ReferenceEdgeRow, M)>,
    limits: CallRelationLimits,
    cancellation: &CancellationToken,
    result: &mut CallRelationResult,
) -> Result<Option<IncomingSites<M>>, P::Error> {
    if cancellation.is_cancelled() {
        result.cancelled = true;
        result.caller_inventory = CallerInventoryCoverage::Incomplete;
        return Ok(None);
    }
    // Ask only while the answer can still be Complete: otherwise the hook's
    // reads cannot change the answer and would only add read keys.
    if result.caller_inventory == CallerInventoryCoverage::Complete
        && projection.unenumerable_dispatch(target)?
    {
        result.caller_inventory = CallerInventoryCoverage::Incomplete;
    }
    let mut files = HashMap::default();
    let mut sites = Vec::new();
    for (edge, metadata) in rows {
        if cancellation.is_cancelled() {
            result.sites.clear();
            result.cancelled = true;
            result.caller_inventory = CallerInventoryCoverage::Incomplete;
            return Ok(None);
        }
        assert_eq!(
            &edge.target, target,
            "reverse batch preserves target identity"
        );
        let file = &edge.site.file;
        if !files.contains_key(file) {
            let mut budget = IncomingFileBudget {
                limits,
                work: &mut result.work,
                truncated: &mut result.truncated,
                refused_scan_limit: None,
                budget_refusals: &mut result.budget_refusals,
                reuse: ReuseVerdict::Content,
            };
            let loaded = projection.load_file(file, &mut budget, &mut result.diagnostics);
            projection.join_reuse_verdict(budget.reuse);
            let loaded = loaded?;
            if let Some(limit) = budget.refused_scan_limit {
                result.diagnostics.push(CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::ScanGrantRefused(limit),
                    CallRelationDiagnosticPayload::IncomingScanGrantRefused {
                        path: crate::path_utils::rel_path_string(file),
                        target: target.fq_name().to_string(),
                        limit,
                    }
                    .at(file, None),
                    target.fq_name().to_string(),
                ));
            }
            // Missing facts are charged once but reported only once per file.
            let loaded = match loaded {
                IncomingFile::Loaded(None) => {
                    result.diagnostics.push(
                        projection.report_issue(IncomingProjectionIssue::FactsUnavailable(file)),
                    );
                    IncomingFile::Rejected
                }
                loaded => loaded,
            };
            files.insert(file.clone(), loaded);
        }
        let IncomingFile::Loaded(Some(facts)) = &files[file] else {
            result.caller_inventory = CallerInventoryCoverage::Incomplete;
            continue;
        };
        let syntax = if edge.site.site_kind == Some(brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ConventionReference) {
            projection.convention_syntax(edge)
        } else {
            call_site_syntax_for_reference(facts, edge.site.range.start_byte, edge.site.range.end_byte)
        };
        let Some(syntax) = syntax else {
            // Loaded facts retain the complete call inventory: bounded or
            // cancelled extraction publishes no FileFacts. Parser recovery can
            // still hide calls, so absence of syntax is no proof in that case.
            // Imports, binders and type-only references cannot invoke the target.
            // Other non-callee occurrences can let its value escape; callers
            // through that value are not enumerated by the selected inverse.
            let non_value = matches!(
                edge.usage_kind,
                UsageHitKind::Import
                    | UsageHitKind::Reexport
                    | UsageHitKind::Definition
                    | UsageHitKind::OverrideDeclaration
            ) || matches!(
                edge.reference_kind.known().iter().next(),
                Some(
                    ReferenceKind::TypeReference
                        | ReferenceKind::SelfTypeAlias
                        | ReferenceKind::Inheritance
                )
            );
            if !non_value || !facts.recovered_regions().is_empty() {
                result.caller_inventory = CallerInventoryCoverage::Incomplete;
            }
            continue;
        };
        if !projection.accept_reference(edge, &syntax) {
            // The hook only filters; it cannot prove that a rejected
            // occurrence does not call the target, so the inventory is open.
            result.caller_inventory = CallerInventoryCoverage::Incomplete;
            continue;
        }
        if result.work.examined_candidates >= limits.max_candidates {
            result.truncated = true;
            CallRelationBudgetRefusal::Candidates {
                consumed: result.work.examined_candidates,
                limit: limits.max_candidates,
            }
            .record(&mut result.budget_refusals);
            result.caller_inventory = CallerInventoryCoverage::Incomplete;
            continue;
        }
        result.work.examined_candidates += 1;
        let Some(caller) = projection
            .caller(edge, &syntax)
            .filter(is_call_relation_unit)
        else {
            result.caller_inventory = CallerInventoryCoverage::Incomplete;
            result
                .diagnostics
                .push(projection.report_issue(IncomingProjectionIssue::OwnerUnavailable(edge)));
            continue;
        };
        if cancellation.is_cancelled() {
            result.cancelled = true;
            result.caller_inventory = CallerInventoryCoverage::Incomplete;
            return Ok(None);
        }
        if edge.proof != UsageProof::Proven {
            projection.retain_diagnostic_source(file, facts)?;
        }
        sites.push((
            raw_call_site(file.clone(), caller, target.clone(), syntax, edge.proof),
            sites.len(),
            metadata,
        ));
    }
    if cancellation.is_cancelled() {
        result.cancelled = true;
        result.caller_inventory = CallerInventoryCoverage::Incomplete;
        return Ok(None);
    }
    Ok(Some(IncomingSites(sites)))
}

/// Incoming calls to one target from the one file whose forward edges are
/// `forward`, projected through the same language rules as the whole-workspace
/// reverse relation.
///
/// Every call site of the file was resolved by the forward producer, so the
/// answer needs no candidate admission: a site belongs to the target exactly
/// when its resolution contains it. The file's forward completeness is the
/// answer's completeness, because an unresolved or ambiguous reference in the
/// file might call the target. `diagnostics` is the language's rendering of
/// that completeness. The union of these answers over every file equals the
/// reverse relation's sites for the target.
pub fn project_in_file_incoming<P: IncomingCallProjection>(
    projection: &mut P,
    file: &ProjectFile,
    target: &CodeUnit,
    forward: &EdgeDerivationResult,
    diagnostics: Vec<CallRelationDiagnostic>,
    limits: CallRelationLimits,
    cancellation: &CancellationToken,
) -> Result<CallRelationResult, P::Error> {
    let mut result = CallRelationResult {
        caller_inventory: if forward.completeness.is_complete() {
            CallerInventoryCoverage::Complete
        } else {
            CallerInventoryCoverage::Incomplete
        },
        diagnostics,
        ..CallRelationResult::default()
    };
    if let Some(diagnostic) = projection.file_inventory_diagnostic(file, target) {
        result.caller_inventory = CallerInventoryCoverage::Incomplete;
        if !result.diagnostics.contains(&diagnostic) {
            result.diagnostics.push(diagnostic);
        }
    }
    let rows = forward
        .edges
        .iter()
        .filter(|edge| edge.target == *target)
        .map(|edge| (edge, ()));
    if let Some(sites) =
        project_selected_incoming(projection, target, rows, limits, cancellation, &mut result)?
    {
        finish_incoming_sites(sites, &mut result);
    }
    Ok(result)
}

/// Finalize calls for the one target asserted by project_selected_incoming.
/// Thus physical-range deduplication may omit the callee from its key.
/// Return only surviving unproven metadata, in its original acceptance order,
/// for language binding rechecks.
pub fn finish_incoming_sites<M>(
    IncomingSites(mut sites): IncomingSites<M>,
    result: &mut CallRelationResult,
) -> Vec<M> {
    sites.sort_by(|(left, _, _), (right, _, _)| {
        left.file
            .cmp(&right.file)
            .then_with(|| left.range.start_byte.cmp(&right.range.start_byte))
            .then_with(|| left.range.end_byte.cmp(&right.range.end_byte))
            .then_with(|| left.caller.cmp(&right.caller))
            .then_with(|| left.callee.cmp(&right.callee))
            .then_with(|| proof_rank(left.proof).cmp(&proof_rank(right.proof)))
    });
    sites.dedup_by(|(left, _, _), (right, _, _)| {
        let same_range = left.file == right.file
            && left.range.start_byte == right.range.start_byte
            && left.range.end_byte == right.range.end_byte;
        if same_range {
            // One physical call range has one enclosing callable.
            debug_assert_eq!(left.caller, right.caller);
        }
        same_range
    });
    let mut unproven = Vec::new();
    for (site, ordinal, metadata) in sites {
        if site.proof != UsageProof::Proven {
            unproven.push((ordinal, metadata));
        }
        result.sites.push(site);
    }
    unproven.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    unproven.into_iter().map(|(_, metadata)| metadata).collect()
}

/// Resolve the first structural caller, retaining the selected edge's owner fallback.
pub fn structural_incoming_caller<'a>(
    providers: impl IntoIterator<Item = &'a dyn crate::analyzer::structural::StructuralFactProvider>,
    edge: &ReferenceEdgeRow,
    syntax: &CallSiteSyntax,
) -> Option<CodeUnit> {
    providers
        .into_iter()
        .find_map(|provider| {
            provider
                .structural_enclosing_code_units(&edge.site.file, &[syntax.range])
                .and_then(|mut owners| owners.pop().flatten())
        })
        .or(edge.site.enclosing.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::usages::get_definition::call_sites::CallSyntaxKind;
    use brokk_bifrost_core::analyzer::model::{CodeUnitType, Range};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#5658: duplicate unproven calls were rechecked despite a proven row")]
    fn binding_recheck_only_sees_surviving_unproven_calls() {
        let file = ProjectFile::new(std::env::temp_dir(), "incoming.rs");
        let caller = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "caller");
        let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
        let site = |start_byte, proof| {
            let range = Range {
                start_byte,
                end_byte: start_byte + 8,
                start_line: 0,
                end_line: 0,
            };
            raw_call_site(
                file.clone(),
                caller.clone(),
                target.clone(),
                CallSiteSyntax {
                    range,
                    callee_range: range,
                    receiver: None,
                    arguments: Vec::new(),
                    kind: CallSyntaxKind::Function,
                },
                proof,
            )
        };
        // Input order must not let a weaker duplicate trigger binding work.
        let pending = IncomingSites(vec![
            (site(40, UsageProof::Unproven), 0, "first"),
            (site(20, UsageProof::Unproven), 1, "second"),
            (site(0, UsageProof::Unproven), 2, "shadowed"),
            (site(0, UsageProof::Proven), 3, "proven"),
            (site(20, UsageProof::Unproven), 4, "duplicate"),
        ]);
        let mut result = CallRelationResult::default();
        let recheck = finish_incoming_sites(pending, &mut result);
        assert_eq!(recheck, ["first", "second"]);
        assert_eq!(result.sites.len(), 3);
        assert_eq!(result.sites[0].range.start_byte, 0);
        assert_eq!(result.sites[0].proof, UsageProof::Proven);
        assert_eq!(result.sites[1].proof, UsageProof::Unproven);
    }
}
