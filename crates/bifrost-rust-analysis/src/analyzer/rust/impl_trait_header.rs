//! Native reads of impl trait headers.
//!
//! An `impl Trait for Type` states its trait as an ordinary type reference.
//! This reader answers "which trait does this header name" with the selected
//! native resolver, the same answer `get_definition` gives at that site, and
//! classifies it so no unproved header can read as a trait or as an absence.
//!
//! One [`HierarchyContext`] is a request's whole read context: it owns the
//! request's cancellation and at most one selected operation, either borrowed
//! from the caller's live operation (the graph's, a proof's, the usages
//! batch's) or opened lazily by the first residual header (see
//! [`RustTypeProof`]). A request with no residual header opens nothing, and a
//! request with many headers opens once.

use crate::analyzer::rust::RustAnalyzer;
use crate::analyzer::rust::header_evidence::record_header_stop;
use crate::analyzer::rust::std_types::{
    RustTypeProof, RustTypeProofResolver, SourceSelection, native_proof_budget,
};
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
use brokk_bifrost_analysis::analyzer::usages::get_definition::{
    DefinitionLookupOutcome, DefinitionLookupStatus, RustClosedWorld,
    hold_rust_answer_to_its_proof, rust_closed_world_for_diagnostic_kind,
};
use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile, Range};
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;
use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_resolution::resolution::ResolutionCompletion;
use brokk_bifrost_rust::graph_support::{
    HierarchyReadContext, MountMemo, RustCargoRouteError, RustFactSource, RustImplHeaderOpen,
    RustImplTraitHeader, is_rust_trait_declaration,
};
use brokk_bifrost_rust::header_evidence::{HeaderGap, HeaderGapClass};
use brokk_bifrost_rust::hierarchy::RustHierarchySourceFacts;
use tree_sitter::Node;

#[cfg(test)]
thread_local! {
    static HEADER_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Headers requested of any reader on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_header_reads_for_test() -> usize {
    HEADER_READS.with(|reads| reads.replace(0))
}

pub(crate) struct HierarchyContext<'r> {
    rust: &'r RustAnalyzer,
    resolver: HeaderResolver<'r>,
    keep_going: &'r (dyn Fn() -> bool + 'r),
    stops: HeaderStopRecorder,
    mounts: MountMemo,
}

/// The one recorder of an impl header's typed stop: each distinct operational
/// cause is recorded once per request, and the first is remembered as the
/// request's operational gap. Every reader of headers records through it.
#[derive(Default)]
pub(crate) struct HeaderStopRecorder {
    /// The first operational gap this request answered with.
    operational: Option<HeaderGap>,
    /// Causes whose typed stop this request has already recorded.
    recorded: Vec<RustImplHeaderOpen>,
}

impl HeaderStopRecorder {
    pub(crate) fn record<'a>(
        &mut self,
        rust: &RustAnalyzer,
        answers: impl IntoIterator<Item = &'a RustImplTraitHeader>,
    ) {
        for answer in answers {
            let RustImplTraitHeader::Open(cause) = answer else {
                continue;
            };
            let gap = HeaderGap { cause: *cause };
            if gap.class() != HeaderGapClass::Operational {
                continue;
            }
            self.operational.get_or_insert(gap);
            if !self.recorded.contains(cause) {
                self.recorded.push(*cause);
                record_header_stop(rust, gap);
            }
        }
    }
}

enum HeaderResolver<'r> {
    /// Not yet needed; created by the first residual header.
    Pending,
    /// The selected-operation owner could not be created.
    Unavailable,
    Owned(Box<RustTypeProof<'r>>),
    /// A caller that already owns the request's operation lends it.
    Borrowed(&'r dyn RustTypeProofResolver),
}

impl<'r> HierarchyContext<'r> {
    /// A context that opens its one operation lazily, under the active
    /// query's cancellation.
    pub(crate) fn new(rust: &'r RustAnalyzer, keep_going: &'r (dyn Fn() -> bool + 'r)) -> Self {
        Self {
            rust,
            resolver: HeaderResolver::Pending,
            keep_going,
            stops: HeaderStopRecorder::default(),
            mounts: MountMemo::default(),
        }
    }

    /// Read headers through an operation `resolver` already owns, so the
    /// request never opens a second one.
    pub(crate) fn borrowing(
        rust: &'r RustAnalyzer,
        resolver: &'r dyn RustTypeProofResolver,
        keep_going: &'r (dyn Fn() -> bool + 'r),
    ) -> Self {
        Self {
            rust,
            resolver: HeaderResolver::Borrowed(resolver),
            keep_going,
            stops: HeaderStopRecorder::default(),
            mounts: MountMemo::default(),
        }
    }

    fn resolver(&mut self) -> Option<&dyn RustTypeProofResolver> {
        if matches!(self.resolver, HeaderResolver::Pending) {
            self.resolver = match RustTypeProof::new(self.rust as &dyn IAnalyzer) {
                Some(proof) => HeaderResolver::Owned(Box::new(proof)),
                None => HeaderResolver::Unavailable,
            };
        }
        match &self.resolver {
            HeaderResolver::Owned(proof) => Some(proof.resolver()),
            HeaderResolver::Borrowed(resolver) => Some(*resolver),
            HeaderResolver::Pending | HeaderResolver::Unavailable => None,
        }
    }
}

impl<'r> HierarchyReadContext<'r> for HierarchyContext<'r> {
    fn keep_going(&self) -> &'r (dyn Fn() -> bool + 'r) {
        self.keep_going
    }

    fn operational_gap(&self) -> Option<HeaderGap> {
        self.stops.operational
    }

    /// The answers, after the test override, with each distinct operational
    /// cause's typed stop recorded once: the one path that records a stop.
    fn read(
        &mut self,
        file: &ProjectFile,
        facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<Vec<RustImplTraitHeader>, RustCargoRouteError> {
        #[allow(unused_mut)]
        let mut answers = self.read_answers(file, facts, impls)?;
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut forced = self
                .rust
                .forced_impl_headers
                .lock()
                .expect("forced header lock");
            for (declaration, answer) in impls.iter().zip(answers.iter_mut()) {
                let key = (file.clone(), declaration.get());
                if let Some(header) = forced.entries.get(&key).cloned() {
                    *answer = header;
                    forced.consumed.insert(key);
                }
            }
        }
        self.stops.record(self.rust, &answers);
        Ok(answers)
    }

    fn cfg_conditional(
        &mut self,
        file: &ProjectFile,
        facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<HashSet<SourceDeclarationId>, RustCargoRouteError> {
        self.cfg_conditional_impls(file, facts, impls)
    }
}

impl HierarchyContext<'_> {
    fn read_answers(
        &mut self,
        file: &ProjectFile,
        facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<Vec<RustImplTraitHeader>, RustCargoRouteError> {
        let keep_going = self.keep_going;
        let open = |cause| vec![RustImplTraitHeader::Open(cause); impls.len()];
        if impls.is_empty() {
            return Ok(Vec::new());
        }
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        #[cfg(test)]
        HEADER_READS.with(|reads| reads.set(reads.get() + impls.len()));
        if self.mounts.is_multi_mounted(self.rust, file) {
            return Ok(open(RustImplHeaderOpen::MultiMounted));
        }
        let rust = self.rust;
        let scope = AnalyzerQueryScope::new(rust);
        let Some(parsed) = rust.prepared_syntax(scope.token(), file) else {
            return Ok(open(RustImplHeaderOpen::Unavailable));
        };
        // The facts' impl coordinates are byte offsets into one blob: a tree
        // parsed from other bytes (even a same-length edit) must not be read
        // through them.
        if !facts_describe_source(rust, file, facts, parsed.source()) {
            return Ok(open(RustImplHeaderOpen::StaleSource));
        }
        // A cfg-conditional impl is resolved by no consumer: its header may
        // name a trait through a cfg-hidden import, which the selected world
        // does not contain, so it is open whatever the point answer says.
        let conditional: HashSet<SourceDeclarationId> = impls
            .iter()
            .copied()
            .filter(|declaration| impl_cfg_conditional(&parsed, facts, declaration) == Some(true))
            .collect();
        let Some(resolver) = self.resolver() else {
            return Ok(open(RustImplHeaderOpen::Unavailable));
        };
        // The tree must be the blob this operation selected: a site read from
        // newer bytes would name a different header than the operation sees.
        match resolver.source_selection(file, parsed.source()) {
            SourceSelection::Selected => {}
            // Only a byte mismatch is a stale snapshot; an operation that did
            // not open is unavailable, and its own typed stop is recorded once
            // by the stop pass in `read`.
            SourceSelection::Mismatch => return Ok(open(RustImplHeaderOpen::StaleSource)),
            SourceSelection::Unavailable => return Ok(open(RustImplHeaderOpen::Unavailable)),
            SourceSelection::Cancelled => return Err(RustCargoRouteError::Cancelled),
        }
        let rel_path = brokk_bifrost_core::path_utils::rel_path_string(file);
        // The point answer's own reads are not recorded per file, and a header
        // can route through any chain of re-exports, globs and modules whose
        // names the probes below cannot enumerate. Record the Rust language
        // scope: any Rust edit invalidates a unit that consumed a residual
        // header. Row-bound headers never reach this read.
        rust.record_read(rust.workspace_scope_read_key(&[Language::Rust]));
        let mut answers = Vec::with_capacity(impls.len());
        for declaration in impls {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            if conditional.contains(declaration) {
                answers.push(RustImplTraitHeader::Open(RustImplHeaderOpen::Incomplete));
                continue;
            }
            let Some(site) = facts.impl_spans.get(declaration).and_then(|&(start, end)| {
                header_site(
                    &rel_path,
                    parsed.tree().root_node(),
                    parsed.source(),
                    start,
                    end,
                )
            }) else {
                answers.push(RustImplTraitHeader::Open(RustImplHeaderOpen::NoSyntaxSite));
                continue;
            };
            answers.push(resolve_header_site(
                rust, resolver, file, &parsed, &site, keep_going,
            )?);
        }
        Ok(answers)
    }

    fn cfg_conditional_impls(
        &mut self,
        file: &ProjectFile,
        facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<HashSet<SourceDeclarationId>, RustCargoRouteError> {
        if impls.is_empty() {
            return Ok(HashSet::default());
        }
        let scope = AnalyzerQueryScope::new(self.rust);
        let Some(parsed) = self.rust.prepared_syntax(scope.token(), file) else {
            return Ok(impls.iter().copied().collect());
        };
        // Facts of another blob than the tree: every impl is conditional, so
        // no consumer attributes it through a row and the locator read
        // answers StaleSource.
        if !facts_describe_source(self.rust, file, facts, parsed.source()) {
            return Ok(impls.iter().copied().collect());
        }
        Ok(impls
            .iter()
            .copied()
            .filter(|declaration| {
                // No syntax node is unknown cfg: conservatively conditional.
                impl_cfg_conditional(&parsed, facts, declaration).unwrap_or(true)
            })
            .collect())
    }
}

/// Whether `facts` were read for exactly the bytes of `source`.
fn facts_describe_source(
    rust: &RustAnalyzer,
    file: &ProjectFile,
    facts: &RustHierarchySourceFacts,
    source: &str,
) -> bool {
    facts
        .blob_oid
        .is_some_and(|oid| rust.inner.source_matches_blob_oid(file, source, oid))
}

/// Route questions in a header must borrow the same selected inventory as
/// the resolver, including when an outer operation is already active.
fn with_header_route_frame<T>(
    resolver: &dyn RustTypeProofResolver,
    keep_going: &dyn Fn() -> bool,
    read: impl FnOnce() -> Result<T, RustCargoRouteError>,
) -> Result<T, RustCargoRouteError> {
    if !keep_going()
        || resolver
            .cancellation()
            .is_some_and(|token| token.is_cancelled())
    {
        return Err(RustCargoRouteError::Cancelled);
    }
    let _frame = resolver.route_read_frame().map_err(|()| {
        if !keep_going()
            || resolver
                .cancellation()
                .is_some_and(|token| token.is_cancelled())
        {
            RustCargoRouteError::Cancelled
        } else {
            RustCargoRouteError::Unavailable
        }
    })?;
    read()
}

fn header_unrooted(
    rust: &RustAnalyzer,
    resolver: &dyn RustTypeProofResolver,
    file: &ProjectFile,
    keep_going: &dyn Fn() -> bool,
) -> Result<bool, RustCargoRouteError> {
    with_header_route_frame(resolver, keep_going, || {
        let routes = rust.file_routes(file, None)?;
        Ok(!routes.is_in_target(file) && routes.owner_roots(file).0.is_empty())
    })
}

/// Resolve one header site through `resolver`'s operation and classify it.
fn resolve_header_site(
    rust: &RustAnalyzer,
    resolver: &dyn RustTypeProofResolver,
    file: &ProjectFile,
    parsed: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    site: &ResolvedReferenceSite,
    keep_going: &dyn Fn() -> bool,
) -> Result<RustImplTraitHeader, RustCargoRouteError> {
    // The answer depends on whatever declares or re-exports the name, not only
    // on the file it was resolved from: record the same name probes a
    // definition request records, and the imports and re-exports that name the
    // spelling.
    brokk_bifrost_analysis::analyzer::usages::get_definition::record_definition_probe_reads(
        rust,
        Language::Rust,
        site,
        parsed.source(),
    );
    match rust.rust_module_import_candidate_aliases(&site.text) {
        Ok(_) => {}
        // A cancelled read is the request's cancelled outcome, never an
        // unavailable header with a provider stop.
        Err(RustCargoRouteError::Cancelled) => return Err(RustCargoRouteError::Cancelled),
        Err(_) => return Ok(RustImplTraitHeader::Open(RustImplHeaderOpen::Unavailable)),
    }
    let resolved = resolver.resolve_definition_only(BoundedReceiverQuery {
        analyzer: rust,
        file,
        source: parsed.source(),
        tree: Some(parsed.tree()),
        site,
        budget: native_proof_budget(),
        cancellation: resolver.cancellation(),
    });
    match resolved {
        BoundedResolution::Complete { value, .. } => {
            let held = hold_rust_answer_to_its_proof(value);
            // The resolved declarations' own facts are inputs too.
            for index in rust.workspace_fact_indexes() {
                if index.fact_index_language() == Language::Rust {
                    for definition in &held.definitions {
                        index.declaration_facts_digest(definition);
                    }
                }
            }
            Ok(match classify(rust, held)? {
                // No selected crate reaches this file: "no such name" proves
                // nothing there. Only an unresolved header asks the route
                // question: a proved trait does not depend on it, and the
                // question itself records a route gap on a bounded image.
                RustImplTraitHeader::Open(RustImplHeaderOpen::Unresolved) => {
                    match header_unrooted(rust, resolver, file, keep_going) {
                        Ok(true) => RustImplTraitHeader::Open(RustImplHeaderOpen::Incomplete),
                        Ok(false) => RustImplTraitHeader::Open(RustImplHeaderOpen::Unresolved),
                        Err(RustCargoRouteError::Cancelled) => {
                            return Err(RustCargoRouteError::Cancelled);
                        }
                        Err(_) => RustImplTraitHeader::Open(RustImplHeaderOpen::Unavailable),
                    }
                }
                header => header,
            })
        }
        BoundedResolution::Cancelled { .. } => Err(RustCargoRouteError::Cancelled),
        BoundedResolution::Exceeded { .. } => Ok(RustImplTraitHeader::Open(
            RustImplHeaderOpen::BudgetExceeded,
        )),
        BoundedResolution::Unavailable { .. } => {
            Ok(RustImplTraitHeader::Open(RustImplHeaderOpen::Unavailable))
        }
    }
}

/// The header of one impl item a caller already holds a tree for (trait
/// applicability), read through the caller's own resolver and classified with
/// the same gates as the request reader: a multi-mounted file, a cfg-conditional
/// impl, a source that is not the selected blob and a site-less impl are each a
/// typed gap, never a trait.
pub(crate) fn header_of_impl_node(
    rust: &RustAnalyzer,
    resolver: &dyn RustTypeProofResolver,
    file: &ProjectFile,
    parsed: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    node: Node<'_>,
    mounts: &mut MountMemo,
) -> Result<RustImplTraitHeader, RustCargoRouteError> {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
    let open = |cause| Ok(RustImplTraitHeader::Open(cause));
    if mounts.is_multi_mounted(rust, file) {
        return open(RustImplHeaderOpen::MultiMounted);
    }
    let conditional = match brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(
        node,
        parsed.source(),
    ) {
        RustCfgCondition::Always => false,
        RustCfgCondition::Atom(name) => name != "test",
        _ => true,
    };
    if conditional {
        return open(RustImplHeaderOpen::Incomplete);
    }
    match resolver.source_selection(file, parsed.source()) {
        SourceSelection::Selected => {}
        SourceSelection::Mismatch => return open(RustImplHeaderOpen::StaleSource),
        SourceSelection::Unavailable => return open(RustImplHeaderOpen::Unavailable),
        SourceSelection::Cancelled => return Err(RustCargoRouteError::Cancelled),
    }
    let keep_going = || {
        !resolver
            .cancellation()
            .is_some_and(|token| token.is_cancelled())
    };
    let rel_path = brokk_bifrost_core::path_utils::rel_path_string(file);
    let Some(site) = header_site(
        &rel_path,
        parsed.tree().root_node(),
        parsed.source(),
        node.start_byte(),
        node.end_byte(),
    ) else {
        return open(RustImplHeaderOpen::NoSyntaxSite);
    };
    // As the request reader: a header can route through names no probe
    // enumerates, so a consumer of it depends on the Rust language scope.
    rust.record_read(rust.workspace_scope_read_key(&[Language::Rust]));
    resolve_header_site(rust, resolver, file, parsed, &site, &keep_going)
}

/// The reference site of an impl item's trait: the final name of the trait
/// path, found structurally from the impl's exact syntax span.
/// The final name of an impl's trait path (`Run` of `a::Run<T>`), when it is a
/// plain type identifier.
pub(crate) fn trait_terminal(trait_node: Node<'_>) -> Option<Node<'_>> {
    let mut head = trait_node;
    if head.kind() == "generic_type" {
        head = head.child_by_field_name("type")?;
    }
    let terminal = head.child_by_field_name("name").unwrap_or(head);
    matches!(terminal.kind(), "type_identifier").then_some(terminal)
}

fn header_site(
    rel_path: &str,
    root: Node<'_>,
    source: &str,
    start: usize,
    end: usize,
) -> Option<ResolvedReferenceSite> {
    let item = root
        .descendant_for_byte_range(start, end)
        .filter(|node| node.kind() == "impl_item" && node.byte_range() == (start..end))?;
    let terminal = trait_terminal(item.child_by_field_name("trait")?)?;
    Some(ResolvedReferenceSite {
        path: rel_path.to_owned(),
        text: source.get(terminal.byte_range())?.to_owned(),
        range: Range {
            start_byte: terminal.start_byte(),
            end_byte: terminal.end_byte(),
            start_line: terminal.start_position().row + 1,
            end_line: terminal.end_position().row + 1,
        },
        focus_start_byte: terminal.start_byte(),
        focus_end_byte: terminal.end_byte(),
    })
}

/// The typed execution cause an answer carries, if any. An `Unavailable`
/// status without evidence is an operational provider failure too.
fn operational_cause(outcome: &DefinitionLookupOutcome) -> Option<DerivationExecutionCause> {
    outcome
        .incomplete_evidence
        .as_ref()
        .and_then(|evidence| evidence.dispatch_execution_cause())
        .or((outcome.status == DefinitionLookupStatus::Unavailable)
            .then_some(DerivationExecutionCause::Provider))
}

/// Classify one held native answer into what the header proves.
pub(super) fn classify(
    rust: &RustAnalyzer,
    outcome: DefinitionLookupOutcome,
) -> Result<RustImplTraitHeader, RustCargoRouteError> {
    use RustImplHeaderOpen as Open;
    // An outcome that carries a typed execution cause (a store error in the
    // selected declaration lookup, a budget, a snapshot stop) is an
    // operational gap with that cause, before any structural reading of its
    // status: the reader records its typed stop.
    if let Some(cause) = operational_cause(&outcome) {
        return Ok(RustImplTraitHeader::Open(match cause {
            DerivationExecutionCause::Budget => Open::BudgetExceeded,
            DerivationExecutionCause::Snapshot => Open::StaleSource,
            DerivationExecutionCause::Provider => Open::Unavailable,
            DerivationExecutionCause::Cancelled => return Err(RustCargoRouteError::Cancelled),
        }));
    }
    let evidence_complete = outcome.incomplete_evidence.as_ref().is_none_or(|evidence| {
        evidence.reasons.is_empty() && evidence.completion == ResolutionCompletion::Complete
    });
    let proves = |world: fn(&RustClosedWorld) -> bool| {
        outcome.diagnostics.iter().any(|diagnostic| {
            rust_closed_world_for_diagnostic_kind(&diagnostic.kind)
                .is_some_and(|proof| world(&proof) && proof.admits(outcome.status))
        })
    };
    Ok(match outcome.status {
        DefinitionLookupStatus::Resolved => {
            // Modeled and pack definitions are rejected here: a pack-declared
            // trait is never a workspace trait, whatever its name.
            if !evidence_complete || !outcome.modeled_definitions.is_empty() {
                return Ok(RustImplTraitHeader::Open(if evidence_complete {
                    Open::NotWorkspaceTrait
                } else {
                    Open::Incomplete
                }));
            }
            match outcome.definitions.as_slice() {
                [unit] => match workspace_trait(rust, unit) {
                    Ok(true) => RustImplTraitHeader::Workspace(unit.clone()),
                    Ok(false) => RustImplTraitHeader::Open(Open::NotWorkspaceTrait),
                    // A cancelled read is the cancelled outcome, not a gap.
                    Err(RustCargoRouteError::Cancelled) => {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    Err(_) => RustImplTraitHeader::Open(Open::Unavailable),
                },
                [] => RustImplTraitHeader::Open(Open::Incomplete),
                _ => RustImplTraitHeader::Open(Open::Ambiguous),
            }
        }
        DefinitionLookupStatus::UnresolvableImportBoundary
            if proves(|world| {
                matches!(
                    world,
                    RustClosedWorld::ProvedExternalBoundary
                        | RustClosedWorld::ModelBackedExternal
                        | RustClosedWorld::ExactExternalCallable
                )
            }) =>
        {
            RustImplTraitHeader::External
        }
        // A name a cfg alternative hides is absent from this configuration's
        // world only; the other alternatives may still name a trait.
        DefinitionLookupStatus::NoDefinition
            if outcome
                .diagnostics
                .iter()
                .any(|d| d.kind == "conditional_cfg") =>
        {
            RustImplTraitHeader::Open(Open::Incomplete)
        }
        DefinitionLookupStatus::NoDefinition
            if proves(|world| matches!(world, RustClosedWorld::SelectionComplete)) =>
        {
            RustImplTraitHeader::Open(Open::Unresolved)
        }
        _ => RustImplTraitHeader::Open(Open::Incomplete),
    })
}

/// A trait declaration the workspace itself owns: its file is a live analyzed
/// source, so no toolchain, registry or pack unit can answer.
fn workspace_trait(rust: &RustAnalyzer, unit: &CodeUnit) -> Result<bool, RustCargoRouteError> {
    Ok(is_rust_trait_declaration(rust, unit)?
        && RustFactSource::live_blobs(rust)
            .oid_for_path(unit.source())
            .is_some())
}

/// Whether an impl's effective cfg may disable it: `Some(true)` for a
/// condition other than `test` (which product analysis treats as active, so a
/// `#[cfg(test)]` module's impls stay in their traits' families), `None` when
/// the impl has no node in the primary tree.
fn impl_cfg_conditional(
    parsed: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    facts: &RustHierarchySourceFacts,
    declaration: &SourceDeclarationId,
) -> Option<bool> {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
    let &(start, end) = facts.impl_spans.get(declaration)?;
    let node = parsed
        .tree()
        .root_node()
        .descendant_for_byte_range(start, end)
        .filter(|node| node.kind() == "impl_item" && node.byte_range() == (start..end))?;
    Some(
        match brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(node, parsed.source())
        {
            RustCfgCondition::Always => false,
            RustCfgCondition::Atom(name) => name != "test",
            _ => true,
        },
    )
}
