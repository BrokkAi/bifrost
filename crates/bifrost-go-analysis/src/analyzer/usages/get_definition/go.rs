use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::QueryScope;
use brokk_bifrost_analysis::analyzer::common::language_for_file;
use brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition;
use brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::usages::get_definition::*;
use brokk_bifrost_analysis::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_analysis::analyzer::usages::reference_site::ResolvedReferenceSite;
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
use brokk_bifrost_analysis::analyzer::{
    AnalyzerQueryScope, CodeUnit, DeclarationKind, IAnalyzer, ImportAnalysisProvider, ImportInfo,
    Language, ProjectFile, resolve_analyzer,
};
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_go::syntax::go_is_statement;
use std::sync::Arc;
use tree_sitter::Node;

use crate::analyzer::GoAnalyzer;
use crate::analyzer::go::type_identity_proof::go_result_type_nodes_with_scope;

use brokk_bifrost_go::references::GoSelectorDescriptor;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use crate::analyzer::go::package_identity::GoModeledPackageCallResolution;

use crate::analyzer::go::package_identity::GoOverlayPackages;

use brokk_bifrost_analysis::analyzer::languages::package_fq_name;

use brokk_bifrost_analysis::analyzer::store::StoreError;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoExternalPackageProvenance;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedExternalImport;

use brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope;

use brokk_bifrost_core::analyzer::model::DispatchExtensibility;

use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome;

use brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery;

use brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest;

use brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue;

use brokk_bifrost_core::analyzer::model::SignatureMetadata;

use brokk_bifrost_core::analyzer::model::StructuredTypeIdentity;

use brokk_bifrost_core::analyzer::common::node_source_text_trimmed as go_node_text;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::{parent_if_field, root_node};
use brokk_bifrost_core::analyzer::usages::common::same_node;
use brokk_bifrost_core::analyzer::{PackageRelationKind, PackageRelationValue, RelationalName};
use brokk_bifrost_go::packages::go_internal_import_allowed;
use brokk_bifrost_go::references::go_name_shadowed_at_with_scope;
use tree_sitter::Tree;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GoWorkspacePackageStatus {
    Present,
    Absent,
    /// The exact package-membership query did not complete.
    Unknown,
}

fn go_historical_build_authority_missing(go: &GoAnalyzer) -> bool {
    matches!(
        go.project().build_authority(),
        brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
    )
}

pub(crate) trait GoDefinitionProvider {
    fn fqn(&self, fqn: &str) -> Vec<CodeUnit>;
    fn workspace_package_status(&self, import_path: &str) -> GoWorkspacePackageStatus;
    fn workspace_declaration_identities_authoritative(&self) -> bool;
    fn workspace_package_inventory_complete(&self) -> bool {
        false
    }
    fn import_infos(
        &self,
        token: QueryToken<'_>,
        go: &GoAnalyzer,
        file: &ProjectFile,
    ) -> Vec<ImportInfo> {
        ResolutionSession::query_limited_rows_with_optional_session(
            self.session(),
            |limit| go.import_info_limited(token, file, limit),
            || go.import_info_of(token, file),
        )
    }
    fn signature_metadata(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Vec<SignatureMetadata> {
        analyzer.signature_metadata(unit)
    }
    fn record_package_identity_unavailable(&self, _file: &ProjectFile) {}
    fn scope_step(&self) -> bool {
        true
    }
    fn session(&self) -> Option<&ResolutionSession> {
        None
    }
    fn nested_arity_budget(&self) -> ReceiverAnalysisBudget {
        ReceiverAnalysisBudget::default()
    }
    #[cfg(test)]
    fn record_arity_session(&self, _session: &ResolutionSession) {}

    fn result_shape_execution_stopped(&self) -> bool {
        self.session()
            .is_some_and(|session| !session.observe_cancellation())
    }

    fn external_import_name(&self, _import_path: &str) -> Option<String> {
        None
    }

    /// Positive declaration evidence for one package-qualified call target.
    /// `None` means the activated overlay cannot identify the selected name.
    fn external_package_call_resolution(
        &self,
        _import_path: &str,
        _member: &str,
        _parameter_count: usize,
    ) -> Option<GoModeledPackageCallResolution> {
        None
    }

    fn selected_call_result_count(
        &self,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _source: &str,
        _callee: Node<'_>,
        _argument_count: usize,
        _session: &ResolutionSession,
    ) -> Option<usize> {
        None
    }

    fn external_package_member_is_published(&self, _import_path: &str, _member: &str) -> bool {
        false
    }

    /// Exact visible declaration identity for one structured package member.
    /// Go declaration packs may store package variables and constants below a
    /// synthetic module-scope owner, so this lookup must consider both exact
    /// storage names without choosing through ambiguity.
    fn external_visible_package_member(&self, _import_path: &str, _member: &str) -> Option<String> {
        None
    }
}

#[derive(Hash, PartialEq, Eq)]
struct GoNestedCallKey {
    file: ProjectFile,
    callee_start: usize,
    callee_end: usize,
    argument_count: usize,
}

pub(crate) struct AnalyzerGoDefinitionProvider<'a> {
    analyzer: &'a GoAnalyzer,
    session: Option<&'a ResolutionSession>,
    semantic_model_overlay: Option<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
        >,
    >,
    native_budget: ReceiverAnalysisBudget,
    #[cfg(test)]
    arity_sessions: std::cell::RefCell<Vec<u64>>,
    nested_counts: CaptureScopedMemo<std::cell::RefCell<HashMap<GoNestedCallKey, Option<usize>>>>,
}

impl<'a> AnalyzerGoDefinitionProvider<'a> {
    #[cfg(test)]
    pub(crate) fn new(
        analyzer: &'a GoAnalyzer,
        semantic_model_overlay: Option<
            std::sync::Arc<
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
            >,
        >,
    ) -> Self {
        Self {
            analyzer,
            session: None,
            semantic_model_overlay,
            native_budget: ReceiverAnalysisBudget::default(),
            #[cfg(test)]
            arity_sessions: std::cell::RefCell::new(Vec::new()),
            nested_counts: CaptureScopedMemo::default(),
        }
    }

    pub(crate) fn bounded(
        analyzer: &'a GoAnalyzer,
        session: &'a ResolutionSession,
        semantic_model_overlay: Option<
            std::sync::Arc<
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
            >,
        >,
    ) -> Self {
        Self {
            analyzer,
            session: Some(session),
            semantic_model_overlay,
            native_budget: ReceiverAnalysisBudget::default(),
            #[cfg(test)]
            arity_sessions: std::cell::RefCell::new(Vec::new()),
            nested_counts: CaptureScopedMemo::default(),
        }
    }
}

fn go_request_cancellation(
    support: &dyn GoDefinitionProvider,
    go: &GoAnalyzer,
) -> CancellationToken {
    support
        .session()
        .and_then(ResolutionSession::cancellation)
        .cloned()
        .or_else(|| go.active_query_cancellation())
        .unwrap_or_default()
}

/// The token a Go operation root hands its session: the explicit token and the
/// ambient query-scope token, either of which cancels the operation.
fn go_operation_cancellation(
    analyzer: &dyn IAnalyzer,
    explicit: Option<&CancellationToken>,
) -> Option<CancellationToken> {
    match resolve_analyzer::<GoAnalyzer>(analyzer) {
        Some(go) => go.effective_query_cancellation(explicit),
        None => explicit.cloned(),
    }
}

impl AnalyzerGoDefinitionProvider<'_> {
    fn selected_model_result_count_from_resolution(
        &self,
        file: &ProjectFile,
        value: &crate::analyzer::go::native_points::GoNativeDefinitionResolution,
        cancellation: &CancellationToken,
        argument_count: usize,
    ) -> Option<usize> {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{
            ModelProvider, ModelRefMapping, ModelSymbolRef, SemanticModelCallApplication,
            SemanticModelCallableDisposition as Disposition,
            SemanticModelCallableIncompleteReason as Incomplete, SemanticModelCallableKey,
        };
        let overlay = self.semantic_model_overlay.as_deref()?;
        let selected = if let Some(selection) = value.model_member_selection.as_deref() {
            let mut candidates = selection
                .candidates
                .iter()
                .filter(|candidate| candidate.selected && !candidate.rejected);
            let candidate = candidates.next()?;
            if candidates.next().is_some() {
                return None;
            }
            (candidate.member.clone(), candidate.declaration.clone())
        } else {
            let proof = value.exact_external_call.as_ref();
            let identity = value.external_callee_identity.as_ref()?;
            let application_kind =
                proof.map_or(value.call_application, |proof| proof.call_application());
            let has_receiver = match application_kind {
                CallApplicationKind::BoundReceiver => true,
                CallApplicationKind::PackageFunction => false,
                _ => return None,
            };
            let key = SemanticModelCallableKey::new(
                "go",
                identity.owner_fqn(),
                identity.member(),
                has_receiver,
                u32::try_from(argument_count).ok()?,
            );
            let matched =
                brokk_bifrost_analysis::analyzer::semantic_model::selected_model_callable(
                    self.analyzer,
                    overlay,
                    key,
                    proof.and_then(|proof| proof.external_member_identity()),
                    &SemanticModelCallApplication::positional(u32::try_from(argument_count).ok()?),
                )?;
            let matched = matched.matched;
            // Go has one declaration per function name; a partial pack still
            // proves the arity of its single positive record.
            if !matches!(
                matched.disposition,
                Disposition::Unique | Disposition::Incomplete(Incomplete::PartialModel)
            ) {
                return None;
            }
            let [symbol] = matched.records.as_slice() else {
                return None;
            };
            (
                ModelSymbolRef {
                    symbol_id: symbol.id.clone(),
                    provider: ModelProvider::from(&symbol.provenance),
                },
                (**symbol).clone(),
            )
        };
        let (member, declaration) = selected;
        let active = overlay.active_models()?;
        let selection = active.model_provider_selection();
        let ModelRefMapping::Mapped(member) = overlay
            .model_canonical_ref(&member, &selection, cancellation)
            .ok()?
        else {
            return None;
        };
        let signature = declaration.structured_signature.as_ref()?;
        if declaration.provenance.ambiguous
            || !signature.type_parameters.is_empty()
            || signature
                .parameters
                .iter()
                .enumerate()
                .any(|(index, parameter)| {
                    parameter.optional
                        || (parameter.variadic && index + 1 != signature.parameters.len())
                })
        {
            return None;
        }
        let (lowered, reuse) =
            crate::analyzer::go::type_identity_proof::go_selected_callable_result_type_identities(
                self.analyzer,
                file,
                &member,
                cancellation,
            );
        // A result count cannot carry a verdict; it joins the current captures,
        // where the lowering's ambient marks went.
        self.analyzer.join_reuse_verdict(reuse);
        if let Some((results, _)) = lowered {
            return Some(results.len());
        }
        if cancellation.is_cancelled() {
            return None;
        }
        match overlay.model_callable_results(&member, &selection, cancellation) {
            Ok(results) => results.map(|results| results.len()),
            Err(_) => None,
        }
    }
}

impl GoDefinitionProvider for AnalyzerGoDefinitionProvider<'_> {
    fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        let units: Vec<_> = match self.session {
            Some(session) => session.query_limited_rows(|limit| {
                self.analyzer
                    .declaration_candidates_by_fqn_limited(fqn, limit, || {
                        session.observe_cancellation()
                    })
            }),
            None => self.analyzer.definitions(fqn).collect(),
        };
        brokk_bifrost_core::analyzer::definition_lookup::sort_dedup_units(units)
    }

    fn record_package_identity_unavailable(&self, file: &ProjectFile) {
        self.analyzer
            .record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("Go package identity unavailable for {file:?}").into(),
            ));
    }

    fn workspace_package_status(&self, import_path: &str) -> GoWorkspacePackageStatus {
        match self.session {
            Some(session) => {
                let request = RelationalDefinitionRequest {
                    ordinal: 0,
                    language_scope: DefinitionLanguageScope::Language(Language::Go),
                    name: RelationalName::stable(package_fq_name(Language::Go, import_path)),
                    query: RelationalDefinitionQuery::PackageRelation(PackageRelationKind::Exists),
                };
                let uncancelled = CancellationToken::new();
                let cancellation = session.cancellation().unwrap_or(&uncancelled);
                let Some(outcome) = session.query(|| {
                    self.analyzer
                        .relational_definition_batch(&[request], cancellation)
                }) else {
                    return GoWorkspacePackageStatus::Unknown;
                };
                match outcome {
                    RelationalBatchOutcome::Complete(mut results) => {
                        assert_eq!(results.len(), 1, "package point query returns one result");
                        match results.remove(0).value {
                            RelationalDefinitionValue::PackageRelation(
                                PackageRelationValue::Exists(true),
                            ) => GoWorkspacePackageStatus::Present,
                            RelationalDefinitionValue::PackageRelation(
                                PackageRelationValue::Exists(false),
                            ) => {
                                let request_cancellation =
                                    go_request_cancellation(self, self.analyzer);
                                match self
                                    .analyzer
                                    .workspace_package_absence_authority_for_import(
                                        import_path,
                                        &request_cancellation,
                                    ) {
                                    Ok(true) => GoWorkspacePackageStatus::Absent,
                                    Ok(false) => GoWorkspacePackageStatus::Unknown,
                                    Err(_) => {
                                        session.observe_cancellation();
                                        GoWorkspacePackageStatus::Unknown
                                    }
                                }
                            }
                            value => panic!(
                                "package point query returned incompatible result: {value:#?}"
                            ),
                        }
                    }
                    RelationalBatchOutcome::Cancelled => {
                        session.observe_cancellation();
                        GoWorkspacePackageStatus::Unknown
                    }
                    RelationalBatchOutcome::Failed(error) => {
                        self.analyzer
                            .record_query_failure(StoreError::new(error.message()));
                        session.mark_store_failure();
                        GoWorkspacePackageStatus::Unknown
                    }
                }
            }
            None => {
                let index = self.analyzer.workspace_path_index();
                if index.exact_package_exists(import_path) {
                    GoWorkspacePackageStatus::Present
                } else if index.is_complete() {
                    GoWorkspacePackageStatus::Absent
                } else if index.only_bounded_unlisted_gaps() {
                    let cancellation = go_request_cancellation(self, self.analyzer);
                    match self
                        .analyzer
                        .workspace_package_absence_authority_for_import(import_path, &cancellation)
                    {
                        Ok(true) => GoWorkspacePackageStatus::Absent,
                        Ok(false) | Err(_) => GoWorkspacePackageStatus::Unknown,
                    }
                } else {
                    GoWorkspacePackageStatus::Unknown
                }
            }
        }
    }

    fn workspace_declaration_identities_authoritative(&self) -> bool {
        self.analyzer
            .workspace_declaration_identities_authoritative()
    }

    fn workspace_package_inventory_complete(&self) -> bool {
        self.analyzer.workspace_package_inventory_complete()
            && !go_historical_build_authority_missing(self.analyzer)
    }

    fn signature_metadata(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Vec<SignatureMetadata> {
        ResolutionSession::query_limited_rows_with_optional_session(
            self.session,
            |limit| self.analyzer.signature_metadata_limited(unit, limit),
            || analyzer.signature_metadata(unit),
        )
    }

    fn scope_step(&self) -> bool {
        brokk_bifrost_analysis::analyzer::usages::get_definition::session_scope_step(self.session())
    }

    fn session(&self) -> Option<&ResolutionSession> {
        self.session
    }

    fn nested_arity_budget(&self) -> ReceiverAnalysisBudget {
        self.native_budget
    }

    #[cfg(test)]
    fn record_arity_session(&self, session: &ResolutionSession) {
        self.arity_sessions.borrow_mut().push(session.id());
    }

    fn result_shape_execution_stopped(&self) -> bool {
        self.session
            .is_some_and(|session| !session.observe_cancellation())
    }

    fn external_import_name(&self, import_path: &str) -> Option<String> {
        crate::analyzer::go::package_identity::GoOverlayPackages::new(
            self.semantic_model_overlay.as_deref(),
        )
        .declared_package_name(import_path)
    }

    fn external_package_call_resolution(
        &self,
        import_path: &str,
        member: &str,
        parameter_count: usize,
    ) -> Option<GoModeledPackageCallResolution> {
        crate::analyzer::go::package_identity::GoOverlayPackages::new(
            self.semantic_model_overlay.as_deref(),
        )
        .package_call_resolution(import_path, member, parameter_count)
    }

    fn selected_call_result_count(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        callee: Node<'_>,
        argument_count: usize,
        session: &ResolutionSession,
    ) -> Option<usize> {
        #[cfg(test)]
        self.record_arity_session(session);
        let cancellation = go_request_cancellation(self, self.analyzer);
        if cancellation.is_cancelled() {
            return None;
        }
        if !session.observe_cancellation() {
            return None;
        }
        let key = GoNestedCallKey {
            file: file.clone(),
            callee_start: callee.start_byte(),
            callee_end: callee.end_byte(),
            argument_count,
        };
        if let Some(count) = self
            .nested_counts
            .read(&memo_attribution(self.analyzer), |memo| {
                memo.borrow().get(&key).copied()
            })
        {
            return count;
        }
        let using_nested_session = self
            .session
            .is_none_or(|outer| outer.remaining_budget().is_none());
        if !session.observe_cancellation() {
            return None;
        }
        let focused = callee.child_by_field_name("field").unwrap_or(callee);
        let site = ResolvedReferenceSite {
            path: brokk_bifrost_core::path_utils::rel_path_string(file),
            text: go_node_text(focused, source).into(),
            range: Range {
                start_byte: focused.start_byte(),
                end_byte: focused.end_byte(),
                start_line: focused.start_position().row + 1,
                end_line: focused.end_position().row + 1,
            },
            focus_start_byte: focused.start_byte(),
            focus_end_byte: focused.end_byte(),
        };
        let prepared = self.analyzer.prepared_result_shape_syntax(token, file);
        let tree = prepared
            .as_ref()
            .filter(|prepared| prepared.source() == source)
            .map(|prepared| prepared.tree());
        let answer =
            crate::analyzer::go::native_points::resolve_go_definition_with_evidence_bounded(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: self.analyzer,
                    file,
                    source,
                    tree,
                    site: &site,
                    budget: session.remaining_budget().unwrap_or(self.native_budget),
                    cancellation: Some(&cancellation),
                },
                || {},
            );
        let charged = session.charge_work(&answer.work());
        let value = match answer {
            BoundedResolution::Complete { value, .. } => value,
            BoundedResolution::Cancelled { .. } => return None,
            BoundedResolution::Unavailable { reason, .. } => {
                self.analyzer.record_query_incomplete(
                    QueryReadIncomplete::SemanticEvidenceUnavailable(reason.into()),
                );
                return None;
            }
            BoundedResolution::Exceeded { limit, .. } => {
                session.mark_exceeded(limit);
                if using_nested_session {
                    self.analyzer.record_query_incomplete(
                        QueryReadIncomplete::SemanticEvidenceUnavailable(
                            "Go call result-shape work limit exceeded".into(),
                        ),
                    );
                }
                return None;
            }
        };
        if !charged {
            if using_nested_session {
                self.analyzer.record_query_incomplete(
                    QueryReadIncomplete::SemanticEvidenceUnavailable(
                        "Go call result-shape work limit exceeded".into(),
                    ),
                );
            }
            return None;
        }
        let result = value.selected_callable_result_count.or_else(|| {
            self.selected_model_result_count_from_resolution(
                file,
                &value,
                &cancellation,
                argument_count,
            )
        });
        if !cancellation.is_cancelled() {
            self.nested_counts
                .read(&memo_attribution(self.analyzer), |memo| {
                    memo.borrow_mut().insert(key, result);
                });
        }
        result
    }

    fn external_package_member_is_published(&self, import_path: &str, member: &str) -> bool {
        crate::analyzer::go::package_identity::GoOverlayPackages::new(
            self.semantic_model_overlay.as_deref(),
        )
        .publishes_any_member_fact(import_path, member)
    }

    fn external_visible_package_member(&self, import_path: &str, member: &str) -> Option<String> {
        crate::analyzer::go::package_identity::GoOverlayPackages::new(
            self.semantic_model_overlay.as_deref(),
        )
        .visible_member(import_path, member)
        .map(|symbol| symbol.qualified_name.clone())
    }
}

fn go_smallest_named_node_covering<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
    start: usize,
    end: usize,
) -> Option<Node<'tree>> {
    brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        node,
        start,
        end,
        || support.scope_step(),
    )
}

fn go_fqn_candidates(
    support: &dyn GoDefinitionProvider,
    fqns: impl IntoIterator<Item = String>,
) -> Vec<CodeUnit> {
    brokk_bifrost_core::analyzer::definition_lookup::collect_fqn_candidates(fqns, |fqn| {
        support.fqn(fqn)
    })
}

use brokk_bifrost_analysis::analyzer::common::BudgetedKey;
use brokk_bifrost_core::retention_budget::{
    Accounted, BudgetRegion, RetentionBudget, SelfCharged, SharedAllocation,
};
use std::sync::{Mutex, OnceLock, Weak};

pub(crate) struct GoTreeCache {
    owner: u64,
    pub(crate) budget: RetentionBudget,
    region: BudgetRegion<BudgetedKey<String>, SharedAllocation<Accounted<Tree>>>,
}

fn go_tree_owners() -> &'static Mutex<HashMap<u64, Weak<GoTreeCache>>> {
    static OWNERS: OnceLock<Mutex<HashMap<u64, Weak<GoTreeCache>>>> = OnceLock::new();
    OWNERS.get_or_init(|| Mutex::new(HashMap::default()))
}

impl GoTreeCache {
    pub(crate) fn shared(budget: &RetentionBudget) -> Arc<Self> {
        let owner = budget.owner_id();
        let mut owners = go_tree_owners().lock().unwrap();
        if let Some(cache) = owners.get(&owner).and_then(Weak::upgrade) {
            return cache;
        }
        let cache = Arc::new(Self {
            owner,
            budget: budget.clone(),
            region: budget.region_with_byte_cap("go.proof.trees", 32 * 1024 * 1024),
        });
        owners.insert(owner, Arc::downgrade(&cache));
        cache
    }

    pub(crate) fn parse(&self, source: &str) -> Option<Arc<Accounted<Tree>>> {
        let key = BudgetedKey::lookup(source.to_owned());
        if let Some(hit) = self.region.get(&key).or_else(|| self.region.revive(&key)) {
            return Some(Arc::clone(hit.arc()));
        }
        let tree = brokk_bifrost_go::parse::parse_go(source)?;
        let bytes = std::mem::size_of::<Accounted<Tree>>()
            .saturating_add(2 * std::mem::size_of::<usize>())
            .saturating_add(
                tree.root_node()
                    .descendant_count()
                    .saturating_mul(80)
                    .max(source.len().saturating_mul(48)),
            );
        let value = Arc::new(Accounted::charged_with_bytes(&self.budget, tree, bytes));
        if value.allocation_charge().is_charged() {
            let owned = source.to_owned();
            let key = BudgetedKey::new(
                owned,
                std::mem::size_of::<String>().saturating_add(source.len()),
            );
            drop(
                self.region
                    .insert_shared(key, SharedAllocation::new(Arc::clone(&value))),
            );
        }
        Some(value)
    }
}

impl Drop for GoTreeCache {
    fn drop(&mut self) {
        let mut owners = go_tree_owners().lock().unwrap();
        if owners
            .get(&self.owner)
            .is_some_and(|entry| entry.strong_count() == 0 && std::ptr::eq(entry.as_ptr(), self))
        {
            owners.remove(&self.owner);
        }
    }
}

#[doc(hidden)]
pub fn parse_go_tree(source: &str) -> Option<Tree> {
    brokk_bifrost_go::parse::parse_go(source)
}

/// A parser abort is operational; a recovered tree remains ordinary syntax.
pub(crate) fn parse_go_tree_for_proof(
    analyzer: &dyn IAnalyzer,
    source: &str,
) -> Option<Arc<Accounted<Tree>>> {
    let tree = analyzer
        .analyzer_store_for_reads()
        .and_then(|store| {
            resolve_analyzer::<GoAnalyzer>(analyzer).and_then(|go| {
                (go.memo_caches.tree_cache.budget.owner_id() == store.retention_budget().owner_id())
                    .then_some(&go.memo_caches.tree_cache)
            })
        })
        .map_or_else(
            || parse_go_tree(source).map(|tree| Arc::new(Accounted::uncharged(tree))),
            |cache| cache.parse(source),
        );
    if tree.is_none() {
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "Go proof parser did not produce a tree".into(),
            ),
        );
    }
    tree
}

/// Recover the complete result inventory of a call through a function
/// value whose callee is a plain identifier bound to an explicit function type.
///
/// The call resolver may leave a function-valued binding without dispatch
/// arms because its value flow is local rather than declaration-target based.
/// This adapter has a positive proof only when the identifier's nearest visible
/// binding declares an anonymous `func(...)` type or names a function type
/// declaration, and the requested result is the unshadowed predeclared `error`.
/// Every other callee abstains.
pub(crate) fn go_function_value_result_type_identities(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    range: Range,
    cancellation: &CancellationToken,
) -> Option<Vec<Option<StructuredTypeIdentity>>> {
    let effective_cancellation = go_operation_cancellation(analyzer, Some(cancellation));
    let cancellation = effective_cancellation.as_ref().unwrap_or(cancellation);
    let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(cancellation));
    let mut reuse = brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content;
    let identities = function_value_result_type_identities(
        analyzer,
        file,
        range,
        cancellation,
        &session,
        &mut reuse,
    );
    // Result identities cannot carry a verdict; the proof's and its session's
    // join the current captures, where their ambient marks went.
    analyzer.join_reuse_verdict(reuse.join(
        brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
            &session,
        ),
    ));
    identities.map(|(_, identities)| identities)
}

fn function_value_result_type_identities(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    range: Range,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
    reuse: &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
) -> Option<(
    Option<brokk_bifrost_core::analyzer::model::CallableArity>,
    Vec<Option<StructuredTypeIdentity>>,
)> {
    use crate::analyzer::go::native_points::{GoNativePointRequest, GoNativePointRequestOpen};
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;
    use brokk_bifrost_resolution::resolution::local_identity::SelectedSemanticLocator;

    enum SelectedBinding<T> {
        Complete(Option<T>),
        Stopped,
    }
    fn charged_binding<T>(
        session: &ResolutionSession,
        answer: BoundedResolution<SelectedResolutionOperationOutcome<Option<T>>>,
        stopped: impl Fn(DerivationExecutionCause),
    ) -> SelectedBinding<T> {
        if !session.charge_work(&answer.work()) {
            let cause = match session.finish(()) {
                BoundedResolution::Cancelled { .. } => DerivationExecutionCause::Cancelled,
                BoundedResolution::Exceeded { .. } => DerivationExecutionCause::Budget,
                _ => unreachable!("refused work has stopped the bounded session"),
            };
            stopped(cause);
            return SelectedBinding::Stopped;
        }
        let cause = match answer {
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Native(value),
                ..
            } => return SelectedBinding::Complete(value),
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Cancelled(_),
                ..
            }
            | BoundedResolution::Cancelled { .. } => DerivationExecutionCause::Cancelled,
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Unavailable(_),
                ..
            }
            | BoundedResolution::Unavailable { .. } => DerivationExecutionCause::Provider,
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Stale(_),
                ..
            } => DerivationExecutionCause::Snapshot,
            BoundedResolution::Exceeded { .. } => DerivationExecutionCause::Budget,
        };
        stopped(cause);
        SelectedBinding::Stopped
    }

    if file.declaration_language() != Language::Go || range.start_byte >= range.end_byte {
        return None;
    }
    if !go_application_proof_step(analyzer, cancellation) {
        return None;
    }
    let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
        Ok(scope) => scope,
        Err(_) => {
            analyzer.mark_execution_dependent();
            reuse.join_in(
                brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    brokk_bifrost_analysis::analyzer::reuse_verdict::ExecutionCause::Other,
                ),
            );
            return None;
        }
    };
    let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
    let scope = AnalyzerQueryScope::new(analyzer);
    let syntax = go.prepared_result_shape_syntax(scope.token(), file)?;
    let source = syntax.source();
    if source.len() > 1024 * 1024 {
        analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
            "Go application type source exceeds proof bound".into(),
        ));
        return None;
    }
    let root = syntax.tree().root_node();
    let support = AnalyzerGoDefinitionProvider::bounded(
        go,
        session,
        analyzer.semantic_model_overlay_read().published(),
    );
    let mut step = || go_application_proof_step(analyzer, cancellation) && support.scope_step();
    let mut node = brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        root, range.start_byte, range.end_byte, &mut step,
    )?;
    while node.kind() != "call_expression" {
        if !step() {
            return None;
        }
        node = node.parent()?;
    }
    if node.has_error()
        || node.start_byte() != range.start_byte
        || node.end_byte() != range.end_byte
    {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "identifier" {
        return None;
    }
    let stopped = |cause| {
        analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::GoFunctionValueBindingProofStopped, cause),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        })
    };
    let mut request = match GoNativePointRequest::open_for_file(
        go,
        file,
        analyzer.semantic_model_overlay_read().published(),
        cancellation,
    ) {
        Ok(GoNativePointRequestOpen::Ready(request)) => request,
        Ok(GoNativePointRequestOpen::Cancelled) => {
            stopped(DerivationExecutionCause::Cancelled);
            return None;
        }
        Ok(GoNativePointRequestOpen::Unavailable { kind, message }) => {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("{kind}: {message}").into(),
            ));
            return None;
        }
        Err(error) => {
            analyzer.record_query_failure(error);
            return None;
        }
    };
    let locator = SelectedSemanticLocator::for_reference_range(
        "go",
        brokk_bifrost_core::path_utils::rel_path_string(file),
        function.start_byte(),
        function.end_byte(),
    );
    let answer = match request.resolve_source_declaration_candidate(
        &locator,
        session
            .remaining_budget()
            .expect("bounded application proof"),
        cancellation,
    ) {
        Ok(answer) => answer,
        Err(error) => {
            analyzer.record_query_failure(error);
            return None;
        }
    };
    // A certified lexical candidate admits further proof, not package absence.
    // Only an exact written source variable needs the full package validation.
    let candidate = match charged_binding(session, answer, stopped) {
        SelectedBinding::Complete(candidate) => candidate,
        SelectedBinding::Stopped => return None,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition;
    let (binding, type_node) = match candidate {
        Some((_, SelectedNativeDefinition::Lexical(definition)))
            if matches!(
                definition.kind,
                DeclarationKind::LocalVariable
                    | DeclarationKind::Parameter
                    | DeclarationKind::ReceiverParameter
            ) =>
        {
            if definition
                .source_file
                .as_ref()
                .is_some_and(|source| source != file)
            {
                return None;
            }
            crate::analyzer::go::type_identity_proof::explicit_binding_type_nodes(
                root,
                definition.name_range,
                &mut step,
            )?
        }
        Some((identity, SelectedNativeDefinition::Unit(unit)))
            if unit.is_field() && unit.source() == file =>
        {
            let ranges = go.ranges_limited(&unit, 2);
            if !ranges.complete {
                return None;
            }
            let mut selected: Option<(Node<'_>, Node<'_>)> = None;
            for range in &ranges.rows {
                if !step() {
                    return None;
                }
                let owner = brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
                    root, range.start_byte, range.end_byte, &mut step,
                )?;
                if owner.start_byte() != range.start_byte
                    || owner.end_byte() != range.end_byte
                    || owner.has_error()
                {
                    return None;
                }
                let declaration = match owner.kind() {
                    "var_spec" => owner,
                    "var_declaration" => {
                        let mut cursor = owner.walk();
                        let mut specification = None;
                        for child in owner.named_children(&mut cursor) {
                            if !step() {
                                return None;
                            }
                            if child.kind() == "var_spec" {
                                if brokk_bifrost_go::declarations::sole_spec_declaration_node(
                                    child,
                                    "var_spec",
                                    "var_declaration",
                                ) != owner
                                {
                                    return None;
                                }
                                specification = Some(child);
                                break;
                            }
                        }
                        specification?
                    }
                    _ => return None,
                };
                let mut cursor = declaration.walk();
                for name in declaration.children_by_field_name("name", &mut cursor) {
                    if !step() {
                        return None;
                    }
                    let binding_range = brokk_bifrost_core::analyzer::tree_walk::node_range(name);
                    if !crate::analyzer::go::type_identity_proof::selected_unit_binding_is_exact(
                        &unit,
                        file,
                        source,
                        binding_range,
                        &ranges.rows,
                    ) {
                        continue;
                    }
                    let pair =
                        crate::analyzer::go::type_identity_proof::explicit_binding_type_nodes(
                            root,
                            binding_range,
                            &mut step,
                        )?;
                    if selected.is_some_and(|(previous, _)| previous.id() != pair.0.id()) {
                        return None;
                    }
                    selected = Some(pair);
                }
            }
            let selected = selected?;
            let answer = match request.validate_source_field_candidate(
                (identity, &unit),
                &locator,
                session
                    .remaining_budget()
                    .expect("bounded application proof"),
                cancellation,
            ) {
                Ok(answer) => answer,
                Err(error) => {
                    analyzer.record_query_failure(error);
                    return None;
                }
            };
            match charged_binding(session, answer, stopped) {
                SelectedBinding::Complete(Some(())) => selected,
                SelectedBinding::Complete(None) | SelectedBinding::Stopped => return None,
            }
        }
        _ => return None,
    };
    go_declared_application_result_identities(
        analyzer,
        file,
        source,
        root,
        type_node,
        binding,
        cancellation,
        &support,
    )
}

// Both recipients resolve the written application type from their binding;
// the selected body is evidence of callable identity, not a type substitute.
#[allow(clippy::too_many_arguments)]
fn go_declared_application_result_identities(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    type_node: Node<'_>,
    binding: Node<'_>,
    cancellation: &CancellationToken,
    support: &dyn GoDefinitionProvider,
) -> Option<(
    Option<brokk_bifrost_core::analyzer::model::CallableArity>,
    Vec<Option<StructuredTypeIdentity>>,
)> {
    if !go_application_proof_step(analyzer, cancellation) || !support.scope_step() {
        return None;
    }
    if type_node.kind() == "function_type" {
        return go_application_result_identities(
            analyzer,
            file,
            cancellation,
            type_node,
            root,
            source,
            support,
        );
    }
    let mut reuse = brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content;
    let resolution = crate::analyzer::go::type_identity_proof::go_explicit_binding_application_type(
        analyzer,
        file,
        source,
        Range {
            start_byte: binding.start_byte(),
            end_byte: binding.end_byte(),
            start_line: binding.start_position().row + 1,
            end_line: binding.end_position().row + 1,
        },
        cancellation,
        &mut reuse,
    );
    // Result identities cannot carry a verdict; it joins the current captures,
    // where the proof's ambient marks went.
    analyzer.join_reuse_verdict(reuse);
    let selected = match resolution {
        BoundedResolution::Complete { value, .. } => value,
        BoundedResolution::Exceeded { limit, .. } => {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("Go explicit binding type resolution budget exceeded: {limit:?}").into(),
            ));
            return None;
        }
        BoundedResolution::Cancelled { .. } => {
            analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
            return None;
        }
        BoundedResolution::Unavailable { reason, .. } => {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                reason.into(),
            ));
            return None;
        }
    };
    let nominal = selected.nominal?;
    let Some(receipt) = selected.application_source else {
        analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
            "Go named application type lacks a selected declaration source receipt".into(),
        ));
        return None;
    };
    let type_source = receipt.source;
    let type_tree = parse_go_tree_for_proof(analyzer, &type_source)?;
    let type_root = type_tree.root_node();
    let mut step = || go_application_proof_step(analyzer, cancellation) && support.scope_step();
    let function_type = go_named_function_type_node(type_root, receipt.declaration, &mut step)?;
    if function_type.has_error() {
        return None;
    }
    go_application_result_identities(
        analyzer,
        nominal.source(),
        cancellation,
        function_type,
        type_root,
        &type_source,
        support,
    )
}

fn go_application_proof_step(analyzer: &dyn IAnalyzer, cancellation: &CancellationToken) -> bool {
    if cancellation.is_cancelled() {
        analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
        false
    } else {
        true
    }
}

/// Read the application type from the certified source and lexical declaration.
/// The declaration range is authoritative; this path never searches for a
/// replacement binder by spelling.
pub(crate) fn go_bound_function_value_result_type_identities(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    exact_source: &str,
    range: Range,
    binding: &LexicalDefinition,
    callable_range: Range,
    cancellation: &CancellationToken,
) -> Option<Vec<Option<StructuredTypeIdentity>>> {
    if file.declaration_language() != Language::Go
        || range.start_byte >= range.end_byte
        || binding
            .source_file
            .as_ref()
            .is_some_and(|source| source != file)
        || !go_application_proof_step(analyzer, cancellation)
    {
        return None;
    }
    let source = analyzer.indexed_source(file)?;
    if source != exact_source {
        return None;
    }
    if source.len() > 1024 * 1024 {
        analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
            "Go application type source exceeds proof bound".into(),
        ));
        return None;
    }
    let tree = parse_go_tree_for_proof(analyzer, &source)?;
    let root = tree.root_node();
    let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
    let effective_cancellation = go.effective_query_cancellation(Some(cancellation));
    let cancellation = effective_cancellation.as_ref().unwrap_or(cancellation);
    let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(cancellation));
    let support = AnalyzerGoDefinitionProvider::bounded(
        go,
        &session,
        analyzer.semantic_model_overlay_read().published(),
    );
    let mut step = || go_application_proof_step(analyzer, cancellation) && support.scope_step();
    let mut call = brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        root, range.start_byte, range.end_byte, &mut step,
    )?;
    while call.kind() != "call_expression" {
        if !step() {
            return None;
        }
        call = call.parent()?;
    }
    let function = call.child_by_field_name("function")?;
    if call.has_error()
        || call.start_byte() != range.start_byte
        || call.end_byte() != range.end_byte
        || function.kind() != "identifier"
        || go_node_text(function, &source) != binding.identifier
    {
        return None;
    }
    let declaration = brokk_bifrost_core::analyzer::tree_walk::node_for_exact_range_with_step(
        root,
        &binding.declaration_range,
        &mut step,
    )?;
    let binder = brokk_bifrost_core::analyzer::tree_walk::node_for_exact_range_with_step(
        declaration,
        &binding.name_range,
        &mut step,
    )?;
    if binder.kind() != "identifier"
        || go_node_text(binder, &source) != binding.identifier
        || binder.end_byte() > function.start_byte()
    {
        return None;
    }
    let initializer = brokk_bifrost_core::analyzer::tree_walk::node_for_exact_range_with_step(
        declaration,
        &callable_range,
        &mut step,
    )?;
    if initializer.kind() != "func_literal" {
        return None;
    }
    let mut owner = binder.parent()?;
    while owner.kind() != "var_spec" {
        if !step() || owner == declaration {
            return None;
        }
        owner = owner.parent()?;
    }
    if owner.start_byte() < declaration.start_byte() || owner.end_byte() > declaration.end_byte() {
        return None;
    }
    let type_node = owner.child_by_field_name("type")?;
    go_declared_application_result_identities(
        analyzer,
        file,
        &source,
        root,
        type_node,
        binder,
        cancellation,
        &support,
    )
    .map(|(_, identities)| identities)
}

fn go_application_result_identities(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    cancellation: &CancellationToken,
    function_type: Node<'_>,
    root: Node<'_>,
    source: &str,
    support: &dyn GoDefinitionProvider,
) -> Option<(
    Option<brokk_bifrost_core::analyzer::model::CallableArity>,
    Vec<Option<StructuredTypeIdentity>>,
)> {
    let mut step = || go_application_proof_step(analyzer, cancellation) && support.scope_step();
    let arity = go_callable_syntax_arity(support, function_type);
    let result_types = go_result_type_nodes_with_scope(function_type, &mut step)?;
    let mut identities = Vec::with_capacity(result_types.len());
    for result_type in result_types {
        if !go_application_proof_step(analyzer, cancellation) || !support.scope_step() {
            return None;
        }
        let identity = if go_node_text(result_type, source).trim() == "error"
            && crate::analyzer::go::type_identity_proof::go_predeclared_type_name_is_exact_bounded(
                analyzer,
                file,
                source,
                root,
                result_type,
                "error",
                || go_application_proof_step(analyzer, cancellation) && support.scope_step(),
            ) == Some(true)
        {
            brokk_bifrost_go::declarations::go_structured_type_identity_bounded(
                result_type,
                source,
                || go_application_proof_step(analyzer, cancellation) && support.scope_step(),
            )
        } else {
            None
        };
        identities.push(identity);
    }
    go_application_proof_step(analyzer, cancellation).then_some((arity, identities))
}

fn go_named_function_type_node<'tree>(
    root: Node<'tree>,
    declaration: Range,
    scope_step: &mut dyn FnMut() -> bool,
) -> Option<Node<'tree>> {
    let mut stack = vec![root];
    let mut found = None;
    while let Some(node) = stack.pop() {
        if !scope_step() {
            return None;
        }
        if node.kind() == "type_spec"
            && node.start_byte() == declaration.start_byte
            && node.end_byte() == declaration.end_byte
        {
            let type_node = node.child_by_field_name("type")?;
            if found.replace(type_node).is_some() {
                return None;
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !scope_step() {
                return None;
            }
            stack.push(child);
        }
    }
    found.filter(|type_node| type_node.kind() == "function_type")
}

struct GoCallEvidence {
    application: CallApplicationKind,
    dispatch_extensibility: Option<DispatchExtensibility>,
    exact_external_call: Option<ExactExternalCallProof>,
    external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
}

impl GoCallEvidence {
    fn record_exact_external_call(&mut self, proof: ExactExternalCallProof) {
        self.application = proof.call_application();
        self.dispatch_extensibility = proof.dispatch_extensibility();
        self.exact_external_call = Some(proof);
    }

    fn record_external_identity(&mut self, owner_fqn: &str, member: &str) {
        brokk_bifrost_analysis::analyzer::usages::get_definition::record_external_member_identity(
            &mut self.external_callee_identity,
            Language::Go,
            owner_fqn,
            member,
        );
    }
}

/// Preserve the canonical import path and member after the structured Go
/// resolver proves that a package selector crosses the workspace boundary.
///
/// The generic boundary constructor deliberately carries no reference because
/// most callers only know a source spelling. Here the import binder has already
/// mapped that spelling (including aliases) to `import_path`, and the selector
/// has identified the exact member. Keeping that evidence lets downstream
/// semantic-model lookup distinguish `os.Open` from a local value named `os`
/// without reparsing source text.
fn go_imported_member_boundary(
    site: &ResolvedReferenceSite,
    import_path: &str,
    member: &str,
    workspace_status: GoWorkspacePackageStatus,
    boundary_message: String,
    no_definition_message: impl Into<String>,
    call_evidence: &mut GoCallEvidence,
) -> DefinitionLookupOutcome {
    let mut outcome = go_workspace_package_boundary(
        import_path,
        workspace_status,
        boundary_message,
        "no_indexed_definition",
        no_definition_message,
    );
    if outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary {
        call_evidence.record_external_identity(import_path, member);
        let mut reference = site.clone();
        reference.text = format!("{import_path}.{member}");
        outcome.reference = Some(reference);
    }
    outcome
}

fn go_workspace_package_boundary(
    import_path: &str,
    workspace_status: GoWorkspacePackageStatus,
    boundary_message: String,
    no_definition_kind: impl Into<String>,
    no_definition_message: impl Into<String>,
) -> DefinitionLookupOutcome {
    match workspace_status {
        GoWorkspacePackageStatus::Present => {
            no_definition(no_definition_kind, no_definition_message)
        }
        GoWorkspacePackageStatus::Absent => boundary_unchecked(
            boundary_message,
            UnindexedClaim::external_boundary(import_path, ClaimSubjectRole::Module),
        ),
        GoWorkspacePackageStatus::Unknown => go_workspace_package_status_unknown(import_path),
    }
}

fn go_workspace_package_status_unknown(import_path: &str) -> DefinitionLookupOutcome {
    no_definition(
        "go_workspace_package_status_unknown",
        format!(
            "workspace ownership of Go import path `{import_path}` is unavailable within this bounded resolution"
        ),
    )
}

pub(crate) fn go_method_is_interface_method(
    analyzer: &dyn IAnalyzer,
    support: &dyn GoDefinitionProvider,
    method: &CodeUnit,
) -> Option<bool> {
    if !method.is_function() || !method.owner_is_type_scope() {
        return None;
    }
    let mut has_receiver = None;
    for metadata in support.signature_metadata(analyzer, method) {
        if !support.scope_step() {
            return None;
        }
        let current = metadata.extension_receiver_type_identity().is_some();
        if has_receiver.is_some_and(|previous| previous != current) {
            return None;
        }
        has_receiver = Some(current);
    }
    has_receiver.map(|has_receiver| !has_receiver)
}

fn go_package_name(
    go: &GoAnalyzer,
    support: &dyn GoDefinitionProvider,
    file: &ProjectFile,
    source: &str,
    root: Option<Node<'_>>,
) -> Option<String> {
    if !support.workspace_declaration_identities_authoritative() {
        return None;
    }
    let declared = match root {
        Some(root) => {
            if !support.scope_step() {
                return None;
            }
            brokk_bifrost_go::declarations::try_determine_go_package_name(root, source, || {
                support.scope_step()
            })?
        }
        None if support.session().is_none() => parse_go_tree(source)
            .map(|tree| {
                brokk_bifrost_go::declarations::determine_go_package_name(tree.root_node(), source)
            })
            .unwrap_or_default(),
        None => return None,
    };
    brokk_bifrost_go::packages::canonical_go_package_name_in_project(go.project(), file, &declared)
        .map_err(|_| support.record_package_identity_unavailable(file))
        .ok()
}

/// The file import names whose structured namespace has exactly one distinct
/// package identity. Invalid edits can bind one local alias to multiple paths;
/// those names remain represented by `go_definition_import_namespaces` but do
/// not carry exact package authority here.
fn go_import_paths(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &crate::analyzer::GoAnalyzer,
    file: &ProjectFile,
) -> Option<HashMap<String, String>> {
    let namespaces = go_definition_import_namespaces(support, token, go, file);
    if !namespaces.unavailable_targets.is_empty() {
        return None;
    }
    Some(
        namespaces
            .aliases
            .into_iter()
            .filter_map(|(local, packages)| {
                let [package] = packages.as_slice() else {
                    return None;
                };
                Some((local, package.clone()))
            })
            .collect(),
    )
}

/// Present a native-selected namespace without resolving names again.
pub(crate) fn go_selected_import_namespace_resolution(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    session: &ResolutionSession,
    selected: brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespace,
) -> Option<DefinitionLookupOutcome> {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespaceProvider;
    let identifier = query
        .source
        .get(query.site.focus_start_byte..query.site.focus_end_byte)?;
    let mut outcome = match selected.provider {
        GoSelectedImportNamespaceProvider::Source => no_definition(
            "workspace_package_namespace",
            format!(
                "`{identifier}` names a Go package in this workspace, not a single indexed declaration"
            ),
        ),
        GoSelectedImportNamespaceProvider::External => {
            // Only project the selected import's syntax. Its native binder has
            // already established import choice, precedence and shadowing.
            let mut import_spec =
                brokk_bifrost_core::analyzer::tree_walk::node_for_exact_range_with_step(
                    query.tree?.root_node(),
                    &Range {
                        start_byte: selected.import_start_byte,
                        end_byte: selected.import_end_byte,
                        start_line: 0,
                        end_line: 0,
                    },
                    || session.scope_step(),
                )?;
            while import_spec.kind() != "import_spec" {
                if !session.scope_step() {
                    return None;
                }
                import_spec = import_spec.parent()?;
                if import_spec.start_byte() != selected.import_start_byte
                    || import_spec.end_byte() != selected.import_end_byte
                {
                    return None;
                }
            }
            let binder = import_spec
                .child_by_field_name("name")
                .or_else(|| import_spec.child_by_field_name("path"))?;
            let range = |node: tree_sitter::Node<'_>| Range {
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                start_line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
            };
            lexical_definition_outcome(LexicalDefinition {
                source_file: None,
                identifier: identifier.to_owned(),
                kind: DeclarationKind::ImportAlias,
                name_range: range(binder),
                declaration_range: range(import_spec),
            })
        }
        GoSelectedImportNamespaceProvider::UnindexedExternal { provider_path } => {
            let go = resolve_analyzer::<GoAnalyzer>(query.analyzer)?;
            if go_historical_build_authority_missing(go) {
                return None;
            }
            if !go.workspace_package_inventory_complete()
                && go
                    .workspace_path_index()
                    .unavailable_import_targets(query.file, &provider_path)
                    .next()
                    .is_some()
            {
                query.analyzer.record_query_incomplete(
                    QueryReadIncomplete::SemanticEvidenceUnavailable(
                        format!("Go package identity unavailable for import {provider_path}")
                            .into(),
                    ),
                );
                return None;
            }
            let cancellation = session
                .cancellation()
                .cloned()
                .or_else(|| go.active_query_cancellation())
                .unwrap_or_default();
            match go.workspace_package_absence_authority_for_import(&provider_path, &cancellation) {
                Ok(true) => {}
                Ok(false) => return None,
                Err(_) => {
                    session.observe_cancellation();
                    return None;
                }
            }
            // The selected import has no source declarations and no model or
            // tool provider row, so its unindexed frontier is the
            // external-boundary proof. Answer the boundary instead of leaving
            // the unavailable native projection to stand.
            go_workspace_package_boundary(
                &provider_path,
                GoWorkspacePackageStatus::Absent,
                format!("`{provider_path}` is outside this partial Go workspace analysis"),
                "no_indexed_definition",
                format!("`{identifier}` is not indexed in Go package `{provider_path}`"),
            )
        }
    };
    outcome.reference = Some(query.site.clone());
    Some(outcome)
}

pub(crate) fn go_native_external_dot_import_call_resolution(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    go: &GoAnalyzer,
    session: &ResolutionSession,
) -> Option<(
    DefinitionLookupOutcome,
    Option<ExactExternalCallProof>,
    CallApplicationKind,
    Option<ResolverOwnedExternalCalleeIdentity>,
)> {
    let tree = query.tree?;
    let root = tree.root_node();
    let support = AnalyzerGoDefinitionProvider::bounded(
        go,
        session,
        query.analyzer.semantic_model_overlay_read().published(),
    );
    let callable = go_smallest_named_node_covering(
        &support,
        root,
        query.site.focus_start_byte,
        query.site.focus_end_byte,
    )?;
    if !matches!(callable.kind(), "identifier" | "package_identifier")
        || go_call_for_callable(&support, callable).is_none()
    {
        return None;
    }
    let name = go_node_text(callable, query.source);
    if go_nearest_visible_binding(
        &support,
        root,
        query.source,
        name,
        query.site.focus_start_byte,
    )
    .is_some()
    {
        return None;
    }
    // Go universe identifiers take precedence over dot-imported package
    // members. Local bindings were checked above because they can shadow the
    // universe; a published model member cannot.
    if !brokk_bifrost_go::declarations::go_identifier_is_exported(name)
        || brokk_bifrost_go::diagnostics::is_predeclared_go_name(name)
    {
        return None;
    }
    let query_scope = AnalyzerQueryScope::new(query.analyzer);
    let token = query_scope.token();
    let dot_imports = go_dot_import_paths(go, &support, token, query.file)?;
    if dot_imports.is_empty() {
        return None;
    }
    let mut external_imports = Vec::new();
    for package in &dot_imports {
        match go_workspace_package_status(&support, package) {
            GoWorkspacePackageStatus::Present => {}
            GoWorkspacePackageStatus::Absent => external_imports.push(package.as_str()),
            GoWorkspacePackageStatus::Unknown => return None,
        }
    }
    if external_imports.is_empty() {
        return None;
    }
    let importer_package = go_package_name(go, &support, query.file, query.source, Some(root))?;
    let package_scope_candidates =
        go_local_package_member_candidates(&support, go, query.file, &importer_package, name);
    if dot_imports.len() != 1 {
        // A package-scope member, a present workspace dot import that defines
        // `name`, or an unproved omitted file in the importer directory or any
        // present workspace dot-import package keeps resolution in workspace
        // scope rather than an external boundary.
        let present_dot_imports: Vec<String> = dot_imports
            .iter()
            .filter(|package| !external_imports.contains(&package.as_str()))
            .cloned()
            .collect();
        if !package_scope_candidates.is_empty()
            || present_dot_imports
                .iter()
                .any(|package| !go_package_member_candidates(&support, package, name).is_empty())
        {
            return None;
        }
        match go.workspace_unqualified_call_absence_authority(
            query.file,
            &present_dot_imports,
            &go_request_cancellation(&support, go),
        ) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(_) => {
                session.observe_cancellation();
                return None;
            }
        }
        return Some((
            boundary_unchecked(
                format!(
                    "dot-imported `{name}` is ambiguous across external packages {external_imports:?}"
                ),
                UnindexedClaim::external_boundary_many(external_imports, ClaimSubjectRole::Module),
            ),
            None,
            CallApplicationKind::PackageFunction,
            None,
        ));
    }

    let package = &dot_imports[0];
    let model_publishes_member = support
        .external_visible_package_member(package, name)
        .is_some();
    if !package_scope_candidates.is_empty() {
        if model_publishes_member {
            if let Some(outcome) = go_dot_import_package_scope_conflict_outcome(
                &support,
                go,
                query.file,
                &importer_package,
                name,
                &external_imports,
            ) {
                return Some((outcome, None, CallApplicationKind::PackageFunction, None));
            }
        } else {
            return None;
        }
    } else {
        match go.workspace_dir_absence_authority(query.file, &go_request_cancellation(&support, go))
        {
            Ok(true) => {}
            Ok(false) => return None,
            Err(_) => {
                session.observe_cancellation();
                return None;
            }
        }
    }
    let mut evidence = GoCallEvidence {
        application: CallApplicationKind::PackageFunction,
        dispatch_extensibility: None,
        exact_external_call: None,
        external_callee_identity: None,
    };
    if let Some(parameter_count) = go_identifier_modeled_call_argument_count(
        &support,
        token,
        go,
        query.file,
        query.source,
        root,
        query.site,
    ) && let Some(outcome) = go_model_package_call_outcome(
        &support,
        query.site,
        package,
        name,
        parameter_count,
        &mut evidence,
    ) {
        return Some((
            outcome,
            evidence.exact_external_call,
            evidence.application,
            evidence.external_callee_identity,
        ));
    }

    if let Some(outcome) =
        go_model_published_member_call_shape_outcome(&support, query.site, package, name)
    {
        evidence.record_external_identity(package, name);
        return Some((
            outcome,
            None,
            evidence.application,
            evidence.external_callee_identity,
        ));
    }
    let outcome = go_imported_member_boundary(
        query.site,
        package,
        name,
        GoWorkspacePackageStatus::Absent,
        format!("`{package}` is outside this partial Go workspace analysis"),
        format!("`{package}.{name}` has no activated exact Go call model"),
        &mut evidence,
    );
    Some((
        outcome,
        None,
        evidence.application,
        evidence.external_callee_identity,
    ))
}

pub(crate) fn go_definition_import_namespaces(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
) -> brokk_bifrost_go::imports::GoDefinitionImportNamespaces {
    use brokk_bifrost_go::imports::GoDefinitionImportNamespaces;
    if !brokk_bifrost_go::packages::go_package_identity_available_in_project(go.project(), file) {
        support.record_package_identity_unavailable(file);
        return GoDefinitionImportNamespaces {
            unavailable_targets: [file.clone()].into_iter().collect(),
            dot_imports_incomplete: true,
            ..Default::default()
        };
    }
    if go_historical_build_authority_missing(go) {
        let Some(routes) = go_candidate_import_routes(support, token, go, file) else {
            return GoDefinitionImportNamespaces {
                imports_incomplete: true,
                dot_imports_incomplete: true,
                ..Default::default()
            };
        };
        let mut namespaces = GoDefinitionImportNamespaces::default();
        for route in routes {
            if !support.scope_step() {
                namespaces.imports_incomplete = true;
                namespaces.dot_imports_incomplete = true;
                return namespaces;
            }
            if (route.unavailable || route.unknown_binding) && !route.known_external_binding {
                namespaces.imports_incomplete = true;
                namespaces.dot_imports_incomplete |= route.local == ".";
                if route.unavailable_files.is_empty() {
                    support.record_package_identity_unavailable(file);
                    namespaces.unavailable_targets.insert(file.clone());
                } else {
                    for target in &route.unavailable_files {
                        if !support.scope_step() {
                            namespaces.imports_incomplete = true;
                            namespaces.dot_imports_incomplete = true;
                            return namespaces;
                        }
                        support.record_package_identity_unavailable(target);
                        namespaces.unavailable_targets.insert(target.clone());
                    }
                }
                continue;
            }
            let packages: Vec<_> = if support.session().is_some() || route.targets.is_empty() {
                vec![route.written.clone()]
            } else {
                route
                    .targets
                    .iter()
                    .map(|(_, _, canonical)| canonical.clone())
                    .collect()
            };
            if route.local == "." {
                namespaces.dot_imports.extend(packages);
            } else if !route.local.is_empty() {
                namespaces
                    .aliases
                    .entry(route.local)
                    .or_default()
                    .extend(packages);
            }
        }
        namespaces.dot_imports.sort();
        namespaces.dot_imports.dedup();
        for packages in namespaces.aliases.values_mut() {
            packages.sort();
            packages.dedup();
        }
        return namespaces;
    }
    if support.session().is_some() {
        let mut namespaces = GoDefinitionImportNamespaces::default();
        let aliases = &mut namespaces.aliases;
        let dot_imports = &mut namespaces.dot_imports;
        let imports = support.import_infos(token, go, file);
        let incomplete_index =
            (!support.workspace_package_inventory_complete()).then(|| go.workspace_path_index());
        for import in imports {
            if import.alias.as_deref() == Some("_") {
                continue;
            }
            let dot_import = import.alias.as_deref() == Some(".");
            let Some(import_path) = (if dot_import {
                go_dot_import_path(support, &import)
            } else {
                go_structured_import_path(support, &import)
            }) else {
                continue;
            };
            if let Some(index) = incomplete_index.as_ref() {
                let mut unavailable = index
                    .unavailable_import_targets(file, &import_path)
                    .peekable();
                if unavailable.peek().is_some() {
                    namespaces.dot_imports_incomplete |= dot_import;
                    for target in unavailable {
                        support.record_package_identity_unavailable(target);
                        namespaces.unavailable_targets.insert(target.clone());
                    }
                    continue;
                }
            }
            match import.alias.as_deref() {
                Some("_") => {}
                Some(".") => dot_imports.push(import_path),
                Some(explicit) => aliases
                    .entry(explicit.to_string())
                    .or_default()
                    .push(import_path),
                None => {
                    let selected_clause = incomplete_index.as_ref().and_then(|index| {
                        index
                            .import_files(file, &import_path)
                            .first()
                            .and_then(|target| go.package_clause_of(target))
                            .filter(|clause| !clause.is_empty())
                    });
                    let local = selected_clause
                        .or_else(|| support.external_import_name(&import_path))
                        .or(import.identifier)
                        .filter(|local| !local.is_empty());
                    if let Some(local) = local {
                        aliases.entry(local).or_default().push(import_path);
                    }
                }
            }
        }
        for packages in aliases.values_mut() {
            packages.sort();
            packages.dedup();
        }
        dot_imports.sort();
        dot_imports.dedup();
        return namespaces;
    }

    let mut namespaces = go.definition_import_namespaces(token, file);
    if !namespaces.unavailable_targets.is_empty() {
        return namespaces;
    }
    let aliases = &mut namespaces.aliases;
    for import in go.import_info_of(token, file) {
        if import.alias.is_some() {
            continue;
        }
        let Some(path) = import.path.as_ref().filter(|path| {
            path.kind
                == Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::Namespace)
                && !path.segments.is_empty()
        }) else {
            continue;
        };
        let import_path = path.render_segments("/");
        let Some(declared_name) = support
            .external_import_name(&import_path)
            .filter(|name| !name.is_empty() && !matches!(name.as_str(), "_" | "."))
        else {
            continue;
        };
        for packages in aliases.values_mut() {
            packages.retain(|package| package != &import_path);
        }
        aliases.retain(|_, packages| !packages.is_empty());
        aliases.entry(declared_name).or_default().push(import_path);
    }
    for packages in aliases.values_mut() {
        packages.sort();
        packages.dedup();
    }
    namespaces
}

fn go_structured_import_path(
    support: &dyn GoDefinitionProvider,
    import: &ImportInfo,
) -> Option<String> {
    let path = import.path.as_ref()?;
    if path.kind != Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::Namespace)
        || path.segments.is_empty()
    {
        return None;
    }
    for segment in &path.segments {
        if !support.scope_step() || segment.is_empty() {
            return None;
        }
    }
    Some(path.render_segments("/"))
}

fn go_workspace_package_status(
    support: &dyn GoDefinitionProvider,
    import_path: &str,
) -> GoWorkspacePackageStatus {
    support.workspace_package_status(import_path)
}

fn go_package_member_candidates(
    support: &dyn GoDefinitionProvider,
    package: &str,
    name: &str,
) -> Vec<CodeUnit> {
    go_fqn_candidates(
        support,
        [
            format!("{package}.{name}"),
            format!(
                "{package}.{}.{name}",
                brokk_bifrost_go::packages::GO_MODULE_SCOPE_SEGMENT
            ),
        ],
    )
}

fn go_test_source(file: &ProjectFile) -> bool {
    file.rel_path()
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with("_test.go"))
}

// Keep the written import and its selected directory/clause together.  In a
// historical projection the canonical package name can collide with another
// module, so it cannot be routed as though it were a source import.
struct GoCandidateImportRoute {
    written: String,
    local: String,
    unaliased: bool,
    unaliased_basename: Option<String>,
    unknown_binding: bool,
    known_external_binding: bool,
    targets: Vec<(ProjectFile, String, String)>,
    unavailable: bool,
    unavailable_files: Vec<ProjectFile>,
}

impl GoCandidateImportRoute {
    fn usable_for_historical_dot_import(&self) -> bool {
        !self.unavailable && !self.targets.is_empty()
    }
}

fn go_routed_internal_import_allowed(
    source: &ProjectFile,
    importer_package: &str,
    route: &GoCandidateImportRoute,
) -> bool {
    if let Some(relative) =
        brokk_bifrost_go::packages::go_relative_import_directory(source, &route.written)
    {
        let Some(directory) = relative else {
            return false;
        };
        if route.targets.is_empty()
            || route
                .targets
                .iter()
                .any(|(target, _, _)| target.parent() != directory)
        {
            return false;
        }
        return brokk_bifrost_go::packages::go_relative_internal_import_allowed(source, &directory);
    }
    go_internal_import_allowed(importer_package, &route.written)
}

fn go_candidate_import_routes(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
) -> Option<Vec<GoCandidateImportRoute>> {
    let paths = go.workspace_path_index();
    let mut routes = Vec::new();
    for import in support.import_infos(token, go, file) {
        if !support.scope_step() {
            return None;
        }
        if import.alias.as_deref() == Some("_") {
            continue;
        }
        let Some(written) = go_structured_import_path(support, &import) else {
            continue;
        };
        let historical_route = if go_historical_build_authority_missing(go) {
            Some(go.historical_import_route(file, &written)?)
        } else {
            None
        };
        let (representatives, mut unavailable, unavailable_files, refused) = match historical_route
        {
            Some(route) => (
                route.representatives,
                route.uncertain,
                route.unavailable,
                route.refusal.is_some(),
            ),
            None => {
                let unavailable: Vec<_> = paths
                    .unavailable_import_targets(file, &written)
                    .cloned()
                    .collect();
                (
                    paths.import_files(file, &written),
                    !unavailable.is_empty(),
                    unavailable,
                    false,
                )
            }
        };
        let mut targets = Vec::new();
        for target in representatives {
            if !support.scope_step() {
                return None;
            }
            if let Some(clause) = go
                .package_clause_of(&target)
                .filter(|clause| !clause.is_empty())
            {
                let canonical = paths.canonical_package_name(&target, &clause);
                targets.push((target, clause, canonical));
            } else {
                unavailable = true;
            }
        }
        if !go_historical_build_authority_missing(go)
            && let Some((first, _, _)) = targets.first()
        {
            unavailable |= targets
                .iter()
                .any(|(target, _, _)| target.parent() != first.parent());
        }
        let unaliased = import.alias.is_none();
        let unaliased_basename = import
            .alias
            .is_none()
            .then(|| import.identifier.clone())
            .flatten();
        let external_name = (unaliased && targets.is_empty())
            .then(|| support.external_import_name(&written))
            .flatten()
            .filter(|name| !name.is_empty() && name != "_" && name != ".");
        // A model's name says nothing about whether an uncertain workspace
        // package can own the same import with a different declared clause.
        let known_external_binding = go_historical_build_authority_missing(go)
            && unaliased
            && !refused
            && !unavailable
            && targets.is_empty()
            && unavailable_files.is_empty()
            && external_name.is_some();
        let unknown_binding =
            unaliased && (unavailable || targets.is_empty()) && !known_external_binding;
        let local = import
            .alias
            .or_else(|| targets.first().map(|(_, clause, _)| clause.clone()))
            .or(external_name)
            .or(import.identifier);
        if local.is_some() || unaliased {
            routes.push(GoCandidateImportRoute {
                written,
                local: local.unwrap_or_default(),
                unaliased,
                unaliased_basename,
                unknown_binding,
                known_external_binding,
                targets,
                unavailable,
                unavailable_files,
            });
        }
    }
    Some(routes)
}

/// Check native-selected cross-package function targets against the same
/// historical routes used by the import and definition projections.
pub(crate) struct GoHistoricalNativeImportProof {
    pub(crate) eligible: Vec<CodeUnit>,
    pub(crate) authoritative: bool,
}

pub(crate) fn go_historical_native_import_target_authoritative(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    go: &GoAnalyzer,
    session: &ResolutionSession,
    definitions: &[CodeUnit],
) -> Option<GoHistoricalNativeImportProof> {
    if !go_historical_build_authority_missing(go)
        || definitions.is_empty()
        || definitions.iter().any(|unit| {
            !unit.is_function()
                || unit.owner_is_type_scope()
                || unit.source().parent() == query.file.parent()
        })
    {
        return None;
    }
    let tree = query.tree?;
    let support = AnalyzerGoDefinitionProvider::bounded(go, session, None);
    let selector =
        brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site);
    let qualifier = if let Some(selector) = selector {
        if selector.focus_segment != 1
            || selector.members.len() != 1
            || !matches!(selector.base.kind(), "identifier" | "package_identifier")
            || go_nearest_visible_binding(
                &support,
                tree.root_node(),
                query.source,
                go_node_text(selector.base, query.source),
                query.site.focus_start_byte,
            )
            .is_some()
        {
            return None;
        }
        Some(go_node_text(selector.base, query.source))
    } else if brokk_bifrost_go::declarations::go_identifier_is_exported(&query.site.text)
        && go_smallest_named_node_covering(
            &support,
            tree.root_node(),
            query.site.focus_start_byte,
            query.site.focus_end_byte,
        )
        .is_some_and(|node| {
            node.kind() == "identifier"
                && node.start_byte() == query.site.focus_start_byte
                && node.end_byte() == query.site.focus_end_byte
                && go_node_text(node, query.source) == query.site.text
        })
        && go_nearest_visible_binding(
            &support,
            tree.root_node(),
            query.source,
            &query.site.text,
            query.site.focus_start_byte,
        )
        .is_none()
    {
        None
    } else {
        return None;
    };
    let scope = AnalyzerQueryScope::new(go);
    let Some(routes) = go_candidate_import_routes(&support, scope.token(), go, query.file) else {
        support.record_package_identity_unavailable(query.file);
        return Some(GoHistoricalNativeImportProof {
            eligible: Vec::new(),
            authoritative: false,
        });
    };
    let mut matching = Vec::new();
    for route in &routes {
        if !support.scope_step() || (qualifier.is_some() && route.unknown_binding) {
            support.record_package_identity_unavailable(query.file);
            return Some(GoHistoricalNativeImportProof {
                eligible: Vec::new(),
                authoritative: false,
            });
        }
        if qualifier.map_or(route.local == ".", |name| route.local == name) {
            matching.push(route);
        }
    }
    if matching.is_empty() {
        return None;
    }
    if matching.len() != 1 || matching[0].unavailable {
        support.record_package_identity_unavailable(query.file);
        return Some(GoHistoricalNativeImportProof {
            eligible: Vec::new(),
            authoritative: false,
        });
    }
    let route = matching[0];
    let package = go_package_name(
        go,
        &support,
        query.file,
        query.source,
        Some(tree.root_node()),
    );
    let candidates = go_routed_package_member_candidates(&support, go, route, &query.site.text);
    let visible = package
        .as_ref()
        .is_some_and(|package| go_routed_internal_import_allowed(query.file, package, route));
    let mut eligible = Vec::new();
    for candidate in &candidates {
        if !support.scope_step() {
            break;
        }
        if visible
            && matches!(
                go.file_build_configuration(scope.token(), candidate.source())
                    .map(|config| config.constraint),
                Some(Ok(None))
            )
        {
            eligible.push(candidate.clone());
        }
    }
    let authoritative = candidates.len() == 1 && definitions == eligible.as_slice();
    if !authoritative {
        support.record_package_identity_unavailable(query.file);
    }
    Some(GoHistoricalNativeImportProof {
        eligible,
        authoritative,
    })
}

// A package clause ending in `_test` is treated specially only in test files.
// Same-clause siblings can therefore have two stored keys. Probe both keys and
// use the source directory and actual clause below to decide membership.
fn go_same_clause_member_candidates(
    support: &dyn GoDefinitionProvider,
    file: &ProjectFile,
    clause: Option<&str>,
    canonical: &str,
    name: &str,
) -> Vec<CodeUnit> {
    let mut candidates = go_package_member_candidates(support, canonical, name);
    if clause
        .and_then(|clause| clause.strip_suffix("_test"))
        .is_some_and(|base| !base.is_empty())
    {
        let is_test = go_test_source(file);
        let alternate = if is_test {
            canonical.strip_suffix("_test").map(str::to_owned)
        } else {
            Some(format!("{canonical}_test"))
        };
        if let Some(alternate) = alternate.filter(|alternate| alternate != canonical) {
            if !support.scope_step() {
                return Vec::new();
            }
            candidates.extend(go_package_member_candidates(support, &alternate, name));
        }
    }
    candidates
}

fn go_routed_package_member_candidates(
    support: &dyn GoDefinitionProvider,
    go: &GoAnalyzer,
    route: &GoCandidateImportRoute,
    name: &str,
) -> Vec<CodeUnit> {
    if route.unavailable {
        return Vec::new();
    }
    if !brokk_bifrost_go::declarations::go_identifier_is_exported(name) {
        return Vec::new();
    }
    let mut candidates = Vec::new();
    for (target, clause, canonical) in &route.targets {
        if !support.scope_step() {
            break;
        }
        for candidate in
            go_same_clause_member_candidates(support, target, Some(clause), canonical, name)
        {
            if !support.scope_step() {
                return Vec::new();
            }
            if !(go_historical_build_authority_missing(go) && go_test_source(candidate.source()))
                && candidate.source().parent() == target.parent()
                && (candidate.source() == target
                    || go.package_clause_of(candidate.source()).as_deref() == Some(clause.as_str()))
            {
                candidates.push(candidate);
            }
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn go_local_package_member_candidates(
    support: &dyn GoDefinitionProvider,
    go: &GoAnalyzer,
    file: &ProjectFile,
    package: &str,
    name: &str,
) -> Vec<CodeUnit> {
    let clause = go.package_clause_of(file);
    let caller_is_test = go_test_source(file);
    let mut candidates = Vec::new();
    for candidate in
        go_same_clause_member_candidates(support, file, clause.as_deref(), package, name)
    {
        if !support.scope_step() {
            return Vec::new();
        }
        if !caller_is_test && go_test_source(candidate.source()) {
            continue;
        }
        if candidate.source() == file
            || (candidate.source().parent() == file.parent()
                && clause.is_some()
                && go.package_clause_of(candidate.source()) == clause)
        {
            candidates.push(candidate);
        }
    }
    candidates
}

fn go_unqualified_package_member_candidates(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    package: &str,
    name: &str,
) -> Vec<CodeUnit> {
    let mut candidates = go_local_package_member_candidates(support, go, file, package, name);
    // Dot imports cannot introduce an unexported name, even when their source
    // packages are unavailable.
    if !brokk_bifrost_go::declarations::go_identifier_is_exported(name) {
        return candidates;
    }
    if support.workspace_package_inventory_complete() {
        let Some(dot_imports) = go_dot_import_paths(go, support, token, file) else {
            return Vec::new();
        };
        for path in dot_imports {
            if !support.scope_step() {
                return Vec::new();
            }
            candidates.extend(go_package_member_candidates(support, &path, name));
        }
        sort_units(&mut candidates);
        candidates.dedup();
        return candidates;
    }
    let Some(routes) = go_candidate_import_routes(support, token, go, file) else {
        return Vec::new();
    };
    for route in routes.iter().filter(|route| route.local == ".") {
        if route.unavailable
            || (go_historical_build_authority_missing(go)
                && !route.usable_for_historical_dot_import())
            || !go_routed_internal_import_allowed(file, package, route)
        {
            return Vec::new();
        }
        candidates.extend(go_routed_package_member_candidates(
            support, go, route, name,
        ));
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn go_native_external_package_member_resolution(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    go: &GoAnalyzer,
    session: &ResolutionSession,
    overlay: Option<
        Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
    >,
    selected_import: &GoSelectedExternalImport,
) -> Option<(
    DefinitionLookupOutcome,
    Option<ExactExternalCallProof>,
    CallApplicationKind,
    Option<ResolverOwnedExternalCalleeIdentity>,
)> {
    let tree = query.tree?;
    let selector =
        brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)?;
    if selector.focus_segment != 1
        || selector.members.len() != 1
        || !matches!(selector.base.kind(), "identifier" | "package_identifier")
    {
        return None;
    }
    let support = AnalyzerGoDefinitionProvider::bounded(go, session, overlay.clone());
    let scope = AnalyzerQueryScope::new(query.analyzer);
    go_selected_external_import_spec(
        query,
        &support,
        scope.token(),
        selected_import,
        tree.root_node(),
        selector.base,
    )?;
    let member = go_node_text(selector.focused_node(), query.source);
    let is_call_target = go_selector_is_call_target(&support, &selector);
    if is_call_target {
        let mut evidence = GoCallEvidence {
            application: CallApplicationKind::PackageFunction,
            dispatch_extensibility: None,
            exact_external_call: None,
            external_callee_identity: None,
        };
        let outcome = go_model_package_selector_outcome(
            &support,
            scope.token(),
            go,
            query.file,
            query.site,
            &selected_import.import_path,
            query.source,
            &selector,
            &mut evidence,
        );
        if let Some(outcome) = outcome {
            if outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary {
                return Some((
                    outcome,
                    evidence.exact_external_call,
                    evidence.application,
                    evidence.external_callee_identity,
                ));
            }
            let proven_non_callable = outcome.status == DefinitionLookupStatus::NoDefinition
                && outcome.diagnostics.iter().any(|diagnostic| {
                    diagnostic.kind == GO_MODELED_PACKAGE_CALL_NOT_APPLICABLE_DIAGNOSTIC_KIND
                });
            if proven_non_callable {
                return Some((
                    outcome,
                    None,
                    evidence.application,
                    evidence.external_callee_identity,
                ));
            }
        }
        if let Some(outcome) = go_model_published_member_call_shape_outcome(
            &support,
            query.site,
            &selected_import.import_path,
            member,
        ) {
            evidence.record_external_identity(&selected_import.import_path, member);
            return Some((
                outcome,
                None,
                evidence.application,
                evidence.external_callee_identity,
            ));
        }
        // gated upstream: Go package discovery selected this source-less
        // import instance, so the package boundary is known even when its
        // semantic pack cannot prove this member's declaration or call shape.
        let outcome = go_imported_member_boundary(
            query.site,
            &selected_import.import_path,
            member,
            GoWorkspacePackageStatus::Absent,
            format!(
                "`{}` is a selected external Go package",
                selected_import.import_path
            ),
            format!(
                "`{}.{member}` has no activated exact Go call model",
                selected_import.import_path
            ),
            &mut evidence,
        );
        return Some((
            outcome,
            None,
            evidence.application,
            evidence.external_callee_identity,
        ));
    }

    let visible_member =
        support.external_visible_package_member(&selected_import.import_path, member);
    visible_member?;
    let canonical = format!("{}.{member}", selected_import.import_path);
    let mut reference = query.site.clone();
    reference.text = canonical.clone();
    let outcome = boundary_unchecked(
        format!("`{canonical}` is declared by an activated external Go model"),
        UnindexedClaim::resolved_external(canonical, ClaimSubjectRole::Member),
    );
    let mut outcome = outcome;
    outcome.reference = Some(reference);
    Some((outcome, None, CallApplicationKind::Unknown, None))
}

pub(crate) fn go_native_source_imported_member_resolution(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    go: &GoAnalyzer,
    session: &ResolutionSession,
    source_refusals: &[brokk_bifrost_analysis::analyzer::store::go_package_context::GoSourceImportRefusal],
) -> Option<(
    DefinitionLookupOutcome,
    Option<ExactExternalCallProof>,
    CallApplicationKind,
    Option<ResolverOwnedExternalCalleeIdentity>,
)> {
    let tree = query.tree?;
    let selector =
        brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)?;
    if selector.focus_segment != 1
        || selector.members.len() != 1
        || !matches!(selector.base.kind(), "identifier" | "package_identifier")
    {
        return None;
    }
    let overlay = query.analyzer.semantic_model_overlay_read().published();
    let support = AnalyzerGoDefinitionProvider::bounded(go, session, overlay.clone());
    let alias = go_node_text(selector.base, query.source);
    if go_name_shadowed_at_with_scope(
        tree.root_node(),
        query.source,
        selector.base.start_byte(),
        alias,
        || support.scope_step(),
    ) != Some(false)
    {
        return None;
    }
    let scope = AnalyzerQueryScope::new(query.analyzer);
    let import_path = go_import_paths(&support, scope.token(), go, query.file)?.remove(alias)?;
    if go_workspace_package_status(&support, &import_path) != GoWorkspacePackageStatus::Absent {
        return None;
    }
    if let Some(refusal) = source_refusals
        .iter()
        .find(|refusal| refusal.spelling == import_path)
    {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoSourceImportRefusalReason;
        let message = match refusal.reason {
            GoSourceImportRefusalReason::RelativeImportInModuleMode => format!(
                "relative import `{import_path}` is forbidden by enclosing module manifest `{}`",
                refusal
                    .module_manifest
                    .as_deref()
                    .expect("module-mode refusal names its manifest")
            ),
            GoSourceImportRefusalReason::RelativeImportOutsideWorkspace => {
                format!("relative import `{import_path}` climbs above the workspace root")
            }
            GoSourceImportRefusalReason::SourcePackageDirectoryUnavailable => format!(
                "relative import `{import_path}` resolves to directory `{}` which holds no source package",
                refusal
                    .directory
                    .as_deref()
                    .expect("missing-package refusal has a directory")
            ),
            GoSourceImportRefusalReason::ConflictingSourcePackageNames => format!(
                "relative import `{import_path}` resolves to directory `{}` with conflicting declared package names {:?}",
                refusal
                    .directory
                    .as_deref()
                    .expect("conflicting-package refusal has a directory"),
                refusal.declared_names
            ),
        };
        // Gated upstream: selected publication records the exact local refusal.
        let mut outcome = boundary_unchecked_with_cause(
            String::new(),
            UnindexedClaim::external_boundary(&import_path, ClaimSubjectRole::Module),
            Some(ImportBoundaryCause { message }),
        );
        let mut reference = query.site.clone();
        reference.text = format!(
            "{import_path}.{}",
            go_node_text(selector.focused_node(), query.source)
        );
        outcome.reference = Some(reference);
        return Some((outcome, None, CallApplicationKind::Unknown, None));
    }
    if let Some(identity) =
        GoOverlayPackages::new(overlay.as_deref()).modeled_package_identity(&import_path)
    {
        let selected_import = GoSelectedExternalImport {
            source_spelling: import_path.clone(),
            import_path: import_path.clone(),
            package_name: identity.package_name,
            provenance: GoExternalPackageProvenance::SemanticModel {
                symbol_id: identity.symbol_id,
                pack_id: identity.pack_id,
                pack_digest: identity.pack_digest,
                record_id: identity.record_id,
            },
        };
        if let Some(resolution) = go_native_external_package_member_resolution(
            query,
            go,
            session,
            overlay.clone(),
            &selected_import,
        ) {
            return Some(resolution);
        }
    }
    let member = go_node_text(selector.focused_node(), query.source);
    let application = if go_selector_is_call_target(&support, &selector) {
        CallApplicationKind::PackageFunction
    } else {
        CallApplicationKind::Unknown
    };
    let mut evidence = GoCallEvidence {
        application,
        dispatch_extensibility: None,
        exact_external_call: None,
        external_callee_identity: None,
    };
    let outcome = go_imported_member_boundary(
        query.site,
        &import_path,
        member,
        GoWorkspacePackageStatus::Absent,
        format!("`{import_path}` is outside this partial Go workspace analysis"),
        format!("`{import_path}.{member}` has no activated exact Go call model"),
        &mut evidence,
    );
    Some((
        outcome,
        evidence.exact_external_call,
        evidence.application,
        evidence.external_callee_identity,
    ))
}

pub(crate) fn go_native_unmodeled_external_package_member_resolution(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    go: &GoAnalyzer,
    session: &ResolutionSession,
    overlay: Option<
        Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
    >,
    selected_imports: &[GoSelectedExternalImport],
) -> Option<(
    DefinitionLookupOutcome,
    Option<ExactExternalCallProof>,
    Option<ResolverOwnedExternalCalleeIdentity>,
)> {
    let tree = query.tree?;
    let selector =
        brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)?;
    if selector.focus_segment != 1
        || selector.members.len() != 1
        || !matches!(selector.base.kind(), "identifier" | "package_identifier")
    {
        return None;
    }
    let support = AnalyzerGoDefinitionProvider::bounded(go, session, overlay);
    let scope = AnalyzerQueryScope::new(query.analyzer);
    let identifier = go_node_text(selector.base, query.source);
    if go_name_shadowed_at_with_scope(
        tree.root_node(),
        query.source,
        selector.base.start_byte(),
        identifier,
        || support.scope_step(),
    ) != Some(false)
    {
        return None;
    }
    let import_path =
        go_import_paths(&support, scope.token(), go, query.file)?.remove(identifier)?;
    if selected_imports.iter().any(|selected| {
        selected.source_spelling == import_path || selected.import_path == import_path
    }) {
        return None;
    }
    if go_workspace_package_status(&support, &import_path) != GoWorkspacePackageStatus::Absent {
        return None;
    }

    let member = go_node_text(selector.focused_node(), query.source);
    let mut evidence = GoCallEvidence {
        application: CallApplicationKind::Unknown,
        dispatch_extensibility: None,
        exact_external_call: None,
        external_callee_identity: None,
    };
    let outcome = go_imported_member_boundary(
        query.site,
        &import_path,
        member,
        GoWorkspacePackageStatus::Absent,
        format!("`{import_path}` is outside this partial Go workspace analysis"),
        format!("`{import_path}.{member}` has no selected external package model"),
        &mut evidence,
    );
    Some((
        outcome,
        evidence.exact_external_call,
        evidence.external_callee_identity,
    ))
}

pub(crate) fn go_native_workspace_unqualified_call_resolution(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    session: &ResolutionSession,
) -> Option<DefinitionLookupOutcome> {
    let tree = query.tree?;
    let go = resolve_analyzer::<GoAnalyzer>(query.analyzer)?;
    let support = AnalyzerGoDefinitionProvider::bounded(
        go,
        session,
        query.analyzer.semantic_model_overlay_read().published(),
    );
    if !support.workspace_declaration_identities_authoritative()
        || !go.workspace_package_inventory_complete()
        || !go_identifier_is_call_target(&support, tree.root_node(), query.site)
        || go_nearest_visible_binding(
            &support,
            tree.root_node(),
            query.source,
            query.site.text.as_str(),
            query.site.focus_start_byte,
        )
        .is_some()
    {
        return None;
    }
    let package = go_package_name(
        go,
        &support,
        query.file,
        query.source,
        Some(tree.root_node()),
    )?;
    let scope = AnalyzerQueryScope::new(query.analyzer);
    let candidates =
        go_local_package_member_candidates(&support, go, query.file, &package, &query.site.text);
    let mut dot_candidates = Vec::new();
    // Dot imports of an inventory-complete workspace; without an inventory no
    // absence proof exists, so there is nothing to collect.
    let mut dot_imports = Vec::new();
    if brokk_bifrost_go::declarations::go_identifier_is_exported(&query.site.text)
        && support.workspace_package_inventory_complete()
    {
        dot_imports = go_dot_import_paths(go, &support, scope.token(), query.file)?;
        for path in &dot_imports {
            if !support.scope_step()
                || go_workspace_package_status(&support, path) != GoWorkspacePackageStatus::Present
            {
                return None;
            }
            dot_candidates.extend(go_package_member_candidates(
                &support,
                path,
                &query.site.text,
            ));
        }
    } else if brokk_bifrost_go::declarations::go_identifier_is_exported(&query.site.text) {
        let routes = go_candidate_import_routes(&support, scope.token(), go, query.file)?;
        for route in routes.iter().filter(|route| route.local == ".") {
            let historical = go_historical_build_authority_missing(go);
            if route.unavailable
                || (historical && !route.usable_for_historical_dot_import())
                || !go_routed_internal_import_allowed(query.file, &package, route)
                || (!historical
                    && go_workspace_package_status(&support, &route.written)
                        != GoWorkspacePackageStatus::Present)
            {
                return None;
            }
            dot_candidates.extend(go_routed_package_member_candidates(
                &support,
                go,
                route,
                &query.site.text,
            ));
        }
    }
    dot_candidates.retain(|candidate| {
        brokk_bifrost_go::declarations::go_identifier_is_exported(candidate.identifier())
    });
    sort_units(&mut dot_candidates);
    dot_candidates.dedup();
    if go_historical_build_authority_missing(go) {
        for candidate in candidates.iter().chain(&dot_candidates) {
            if !support.scope_step() {
                return None;
            }
            if candidate.source() != query.file
                && !matches!(
                    go.file_build_configuration(scope.token(), candidate.source())
                        .map(|config| config.constraint),
                    Some(Ok(None))
                )
            {
                return None;
            }
        }
    }
    if !dot_candidates.is_empty() {
        if !candidates.is_empty() {
            return None;
        }
        let [target] = dot_candidates.as_slice() else {
            return None;
        };
        return target
            .is_function()
            .then(|| candidates_outcome(dot_candidates));
    }

    if !candidates.is_empty() {
        let [target] = candidates.as_slice() else {
            return None;
        };
        return target.is_function().then(|| candidates_outcome(candidates));
    }
    // An indexed selected source can provide a positive declaration even
    // when historical module metadata is missing. That missing authority
    // still prevents proving that the unqualified name has no target.
    let cancellation = go_request_cancellation(&support, go);
    match go.workspace_unqualified_call_absence_authority(query.file, &dot_imports, &cancellation) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(_) => {
            if let Some(session) = support.session {
                session.observe_cancellation();
            }
            return None;
        }
    }
    if brokk_bifrost_go::diagnostics::is_predeclared_go_name(&query.site.text) {
        return None;
    }
    let mut outcome = no_definition(
        GO_UNQUALIFIED_CALL_NO_TARGET_DIAGNOSTIC_KIND,
        format!(
            "`{}` has no declaration in the complete Go package or dot-import scope",
            query.site.text
        ),
    );
    outcome.reference = Some(query.site.clone());
    Some(outcome)
}
fn go_selected_external_import_spec<'tree>(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    selected_import: &GoSelectedExternalImport,
    root: tree_sitter::Node<'tree>,
    base: tree_sitter::Node<'tree>,
) -> Option<tree_sitter::Node<'tree>> {
    if !selected_import.has_authoritative_provenance() {
        return None;
    }
    let identifier = go_node_text(base, query.source);
    if go_name_shadowed_at_with_scope(root, query.source, base.start_byte(), identifier, || {
        support.scope_step()
    }) != Some(false)
    {
        return None;
    }
    let go = resolve_analyzer::<GoAnalyzer>(query.analyzer)?;
    // Select the file-local namespace before filtering by provider. Filtering
    // first hides competing imports and lets each provider claim the alias.
    if go_import_paths(support, token, go, query.file)?
        .get(identifier)
        .is_none_or(|path| path != &selected_import.source_spelling)
    {
        return None;
    }
    let imports = support.import_infos(token, go, query.file);
    let mut import_start = None;
    for import in imports {
        let import_path = go_structured_import_path(support, &import);
        if import_path.as_deref() != Some(selected_import.source_spelling.as_str()) {
            continue;
        }
        let bound_name = import
            .alias
            .as_deref()
            .unwrap_or(selected_import.package_name.as_str());
        if bound_name != identifier || matches!(bound_name, "_" | ".") {
            continue;
        }
        let declaration_start = import.path.as_ref()?.declaration_start_byte;
        if import_start.replace(declaration_start).is_some() {
            return None;
        }
    }
    let import_start = import_start?;
    let path_node =
        root.named_descendant_for_byte_range(import_start, import_start.checked_add(1)?)?;
    let mut import_spec = path_node;
    while import_spec.kind() != "import_spec" {
        let parent = import_spec.parent()?;
        import_spec = parent;
    }
    (import_spec.start_byte() == import_start).then_some(import_spec)
}

#[allow(clippy::too_many_arguments)]
fn go_model_package_selector_outcome(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    site: &ResolvedReferenceSite,
    package: &str,
    source: &str,
    selector: &GoSelectorDescriptor<'_>,
    call_evidence: &mut GoCallEvidence,
) -> Option<DefinitionLookupOutcome> {
    if selector.focus_segment != 1 || selector.members.len() != 1 {
        return None;
    }
    let member = go_node_text(selector.focused_node(), source);
    let parameter_count =
        go_selector_modeled_call_argument_count(support, token, go, file, source, selector)?;
    go_model_package_call_outcome(
        support,
        site,
        package,
        member,
        parameter_count,
        call_evidence,
    )
}

fn go_model_published_member_call_shape_outcome(
    support: &dyn GoDefinitionProvider,
    site: &ResolvedReferenceSite,
    package: &str,
    member: &str,
) -> Option<DefinitionLookupOutcome> {
    support
        .external_package_member_is_published(package, member)
        .then(|| {
            let canonical_reference = format!("{package}.{member}");
            let mut outcome = no_definition(
                GO_MODELED_PACKAGE_CALL_UNPROVEN_DIAGNOSTIC_KIND,
                format!(
                    "`{canonical_reference}` is published by an activated Go model, but this call shape lacks exact applicability evidence"
                ),
            );
            let mut reference = site.clone();
            reference.text = canonical_reference;
            outcome.reference = Some(reference);
            outcome
        })
}

fn go_dot_import_package_scope_conflict_outcome(
    support: &dyn GoDefinitionProvider,
    go: &GoAnalyzer,
    file: &ProjectFile,
    importer_package: &str,
    member: &str,
    external_packages: &[&str],
) -> Option<DefinitionLookupOutcome> {
    if external_packages.len() != 1
        || go_local_package_member_candidates(support, go, file, importer_package, member)
            .is_empty()
    {
        return None;
    }
    Some(boundary_unchecked(
        format!(
            "dot-imported `{member}` conflicts with a declaration in package `{importer_package}`"
        ),
        UnindexedClaim::external_boundary_many(
            external_packages.iter().copied(),
            ClaimSubjectRole::Module,
        ),
    ))
}

fn go_model_package_call_outcome(
    support: &dyn GoDefinitionProvider,
    site: &ResolvedReferenceSite,
    package: &str,
    member: &str,
    parameter_count: usize,
    call_evidence: &mut GoCallEvidence,
) -> Option<DefinitionLookupOutcome> {
    let resolution = support.external_package_call_resolution(package, member, parameter_count)?;
    let canonical_reference = format!("{package}.{member}");
    let mut outcome = match resolution {
        GoModeledPackageCallResolution::ExactFunction => {
            let parameter_count = u32::try_from(parameter_count).ok()?;
            call_evidence.record_exact_external_call(ExactExternalCallProof::go_package_function(
                canonical_reference.clone(),
                parameter_count,
            ));
            call_evidence.record_external_identity(package, member);
            go_external_model_member_outcome(&canonical_reference)
        }
        GoModeledPackageCallResolution::DefinitelyNotApplicable => no_definition(
            GO_MODELED_PACKAGE_CALL_NOT_APPLICABLE_DIAGNOSTIC_KIND,
            format!(
                "`{canonical_reference}` is published by an activated Go model but is not an exact package function with {parameter_count} argument{}",
                if parameter_count == 1 { "" } else { "s" }
            ),
        ),
        GoModeledPackageCallResolution::Unproven => no_definition(
            GO_MODELED_PACKAGE_CALL_UNPROVEN_DIAGNOSTIC_KIND,
            format!(
                "activated Go model records for `{canonical_reference}` do not prove one applicable package function"
            ),
        ),
    };
    let mut reference = site.clone();
    // A declaration overlay may prove a package member through an alternate
    // storage spelling such as the analyzer's synthetic module-scope owner.
    // Keep the canonical import-path/member identity supplied by the
    // structured import binder for dispatch and semantic summaries.
    reference.text = canonical_reference;
    outcome.reference = Some(reference);
    Some(outcome)
}

fn go_external_model_member_outcome(target: &str) -> DefinitionLookupOutcome {
    boundary_unchecked(
        format!("`{target}` is declared by an activated external Go model"),
        UnindexedClaim::resolved_external(target.to_string(), ClaimSubjectRole::Member),
    )
}

fn go_dot_import_paths(
    go: &crate::analyzer::GoAnalyzer,
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> Option<Vec<String>> {
    let namespaces = go_definition_import_namespaces(support, token, go, file);
    (!namespaces.dot_imports_incomplete).then_some(namespaces.dot_imports)
}

fn go_dot_import_path(support: &dyn GoDefinitionProvider, import: &ImportInfo) -> Option<String> {
    (import.alias.as_deref() == Some("."))
        .then(|| go_structured_import_path(support, import))
        .flatten()
}

/// Legacy binding categories retained by the remaining shadow guards.
/// Function-value result types now use native bindings, so this walk no longer
/// retains written type nodes.
enum GoLocalBinding<'tree> {
    Type,
    Variadic,
    /// Multi-type, nil and default clauses retain the switch input's type.
    SwitchInput(Node<'tree>),
    Value(Node<'tree>),
    RangeElement,
    Opaque,
    /// A local type/type-parameter shadows the name without becoming a value.
    OpaqueType,
    /// An unsupported statement may declare either a type or a value.
    Unmodeled,
}

fn go_nearest_binding_in_scope<'tree>(
    support: &dyn GoDefinitionProvider,
    scope: Node<'tree>,
    source: &str,
    name: &str,
    byte: usize,
) -> Option<GoLocalBinding<'tree>> {
    if let Some(binding) = go_clause_binding(support, scope, source, name, byte) {
        return Some(binding);
    }
    // A function body's top-level statements share the parameter/result scope.
    // Inner blocks have no such owner and may shadow those names.
    let block = if scope.kind() == "statement_list" {
        scope.parent()
    } else {
        Some(scope)
    };
    let owner = block.and_then(|block| {
        block.parent().filter(|owner| {
            matches!(
                owner.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            ) && owner.child_by_field_name("body") == Some(block)
        })
    });
    let mut nearest = (scope.kind() == "statement_list")
        .then(|| scope.parent())
        .flatten()
        .and_then(|clause| {
            go_clause_binding(support, clause, source, name, byte)
                .map(|binding| (clause.start_byte(), binding))
        });
    if let Some(owner) = owner {
        let mut cursor = owner.walk();
        for child in owner.named_children(&mut cursor) {
            if !support.scope_step() {
                return None;
            }
            if matches!(child.kind(), "parameter_list" | "type_parameter_list")
                && let Some(binding) = go_parameter_list_binding(support, child, source, name)
            {
                nearest = Some((child.start_byte(), binding));
            }
        }

        if nearest.is_none()
            && owner.kind() == "method_declaration"
            && let Some(body) = owner.child_by_field_name("body")
            && brokk_bifrost_go::references::go_name_shadowed_at_with_scope(
                owner,
                source,
                body.start_byte(),
                name,
                || support.scope_step(),
            )?
        {
            nearest = Some((owner.start_byte(), GoLocalBinding::OpaqueType));
        }
    }
    let mut cursor = scope.walk();
    for child in scope.named_children(&mut cursor) {
        if !support.scope_step() {
            return None;
        }
        // Unlike if/switch initializers, a three-part for initializer is
        // nested in a for_clause. Inspect only that field, in the for's own
        // scope: its binding is visible in the condition, update and body,
        // but neither in its RHS nor after the enclosing statement.
        let child = if scope.kind() == "for_statement" && child.kind() == "for_clause" {
            let Some(initializer) = child.child_by_field_name("initializer") else {
                continue;
            };
            initializer
        } else {
            child
        };
        if child.end_byte() > byte {
            continue;
        }
        // A label owns no lexical scope. Keep the wrapped declaration's byte
        // range and ordinary := rules, including through nested labels.
        let mut child = child;
        while child.kind() == "labeled_statement" {
            if !support.scope_step() {
                return None;
            }
            let statement = child.child_by_field_name("statement").or_else(|| {
                // tree-sitter-go 0.25 exposes the statement as an unnamed
                // child. Select it by grammar subtype, never by source text.
                let mut cursor = child.walk();
                child
                    .named_children(&mut cursor)
                    .find(|node| go_is_statement(*node))
            });
            let Some(statement) = statement else {
                return Some(GoLocalBinding::Unmodeled);
            };
            child = statement;
        }
        let binding = match child.kind() {
            "parameter_list" | "type_parameter_list" => {
                go_parameter_list_binding(support, child, source, name)
            }
            "type_declaration" if scope.kind() == "source_file" => None,
            "type_declaration" if scope.kind() != "source_file" => {
                let mut cursor = child.walk();
                child.named_children(&mut cursor).find_map(|spec| {
                    (matches!(spec.kind(), "type_spec" | "type_alias")
                        && go_declaration_has_name(support, spec, source, name))
                    .then_some(GoLocalBinding::OpaqueType)
                })
            }
            "type_spec" | "type_alias" if !go_spec_is_package_scoped(support, child)? => {
                go_declaration_has_name(support, child, source, name)
                    .then_some(GoLocalBinding::OpaqueType)
            }
            "short_var_declaration" => {
                // A multi-name := assigns a name already declared in this scope.
                // A single-name := must introduce its only name in valid Go.
                if nearest.is_some()
                    && child
                        .child_by_field_name("left")
                        .is_some_and(|left| left.named_child_count() > 1)
                {
                    None
                } else {
                    go_short_var_binding(support, child, source, name)
                }
            }
            "var_declaration" => go_var_declaration_binding(support, child, source, name),
            "var_spec" if !go_spec_is_package_scoped(support, child)? => {
                go_var_spec_binding(support, child, source, name)
            }
            "const_declaration" if scope.kind() == "source_file" => None,
            "const_declaration" if scope.kind() != "source_file" => {
                go_const_declaration_binding(support, child, source, name)
            }
            "const_spec" if !go_spec_is_package_scoped(support, child)? => {
                go_const_spec_binding(support, child, source, name)
            }
            "range_clause" => go_range_binding(support, child, source, name),
            // These statements cannot declare in this enclosing scope. The
            // compound statements' own scopes are visited separately above.
            "assignment_statement"
            | "break_statement"
            | "continue_statement"
            | "dec_statement"
            | "defer_statement"
            | "empty_statement"
            | "expression_statement"
            | "fallthrough_statement"
            | "go_statement"
            | "goto_statement"
            | "inc_statement"
            | "return_statement"
            | "send_statement"
            | "block"
            | "expression_switch_statement"
            | "for_statement"
            | "if_statement"
            | "select_statement"
            | "type_switch_statement" => None,
            // The grammar, not a guessed list of declaration-like names,
            // defines this boundary. An unmodeled statement may bind the name
            // in either namespace, so it cannot expose an outer static type.
            _ if go_is_statement(child) => Some(GoLocalBinding::Unmodeled),
            _ => None,
        };
        if let Some(binding) = binding
            && nearest
                .as_ref()
                .is_none_or(|(start, _)| child.start_byte() > *start)
        {
            nearest = Some((child.start_byte(), binding));
        }
    }
    nearest.map(|(_, binding)| binding)
}

/// Every recognized declaration either supplies a type or an opaque shadow.
/// Unknown declaration types must never expose a same-named outer binding.
fn go_declaration_has_name(
    support: &dyn GoDefinitionProvider,
    node: Node<'_>,
    source: &str,
    name: &str,
) -> bool {
    let mut cursor = node.walk();
    for declared in node.children_by_field_name("name", &mut cursor) {
        if !support.scope_step() {
            return false;
        }
        if go_node_text(declared, source) == name {
            return true;
        }
    }
    false
}

fn go_parameter_list_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<GoLocalBinding<'tree>> {
    let mut cursor = node.walk();
    for parameter in node.named_children(&mut cursor) {
        if !support.scope_step() {
            return None;
        }
        if !go_declaration_has_name(support, parameter, source, name) {
            continue;
        }
        return Some(
            match (parameter.kind(), parameter.child_by_field_name("type")) {
                ("parameter_declaration", Some(_)) => GoLocalBinding::Type,
                ("variadic_parameter_declaration", Some(_)) => GoLocalBinding::Variadic,
                ("type_parameter_declaration", _) => GoLocalBinding::OpaqueType,
                _ => GoLocalBinding::Opaque,
            },
        );
    }
    None
}

/// Reuse the clause vocabulary used by native graph/reference scans. The
/// header alias is declared separately in each case's statement-list scope.
fn go_clause_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    scope: Node<'tree>,
    source: &str,
    name: &str,
    byte: usize,
) -> Option<GoLocalBinding<'tree>> {
    use brokk_bifrost_go::syntax as ast;
    if !ast::is_clause(scope) {
        return None;
    }
    let body = ast::clause_statement_list(scope)?;
    if byte < body.start_byte()
        || byte >= body.end_byte()
        || !ast::clause_binding_names(scope, source)
            .iter()
            .any(|declared| declared == name)
    {
        return None;
    }
    if !support.scope_step() {
        return None;
    }
    let Some(switch) = scope
        .parent()
        .filter(|parent| parent.kind() == "type_switch_statement")
    else {
        // Select receive bindings still shadow even without a proven receive type.
        return Some(GoLocalBinding::Opaque);
    };
    let mut cursor = scope.walk();
    let mut types = scope
        .children_by_field_name("type", &mut cursor)
        .filter(|node| node.is_named());
    let first = types.next();
    let second = types.next();
    if let (Some(type_node), None) = (first, second)
        && go_node_text(type_node, source) != "nil"
    {
        return Some(GoLocalBinding::Type);
    }
    // Evaluate the operand before the case-local alias exists. In particular,
    // an operand with the alias's spelling still names the enclosing binding.
    Some(
        switch
            .child_by_field_name("value")
            .map(GoLocalBinding::SwitchInput)
            .unwrap_or(GoLocalBinding::Opaque),
    )
}

fn go_range_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<GoLocalBinding<'tree>> {
    if !support.scope_step() || !brokk_bifrost_go::syntax::range_clause_is_short_declaration(node) {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let index = go_expression_list_index(support, left, source, name)?;
    Some(if index == 1 {
        GoLocalBinding::RangeElement
    } else {
        // The key/index type is not inferred here, but its declaration is exact.
        GoLocalBinding::Opaque
    })
}

/// An external method declaration selected directly at one Go call site.
pub(crate) fn modeled_method_selection_at_offset(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<String> {
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let field = tree
        .root_node()
        .named_descendant_for_byte_range(offset, offset)?;
    let selector = field.parent()?;
    if field.start_byte() != offset
        || selector.kind() != "selector_expression"
        || selector.child_by_field_name("field") != Some(field)
        || selector.has_error()
    {
        return None;
    }
    let mut callee = selector;
    while callee
        .parent()
        .is_some_and(|parent| parent.kind() == "parenthesized_expression")
    {
        callee = callee.parent()?;
    }
    let call = callee.parent()?;
    if call.kind() != "call_expression"
        || call.child_by_field_name("function") != Some(callee)
        || call.has_error()
    {
        return None;
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    let outcome = resolve_call_target_batch_with_source(
        analyzer,
        scope.token(),
        vec![DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(field.start_byte()),
            end_byte: Some(field.end_byte()),
        }],
        file.clone(),
        Arc::from(source),
        None,
    )
    .into_iter()
    .next()?;
    if outcome.truncated || outcome.structure_unavailable || outcome.unproven_link_unit {
        return None;
    }
    // Go creates this proof only after selecting one modeled method on the
    // concrete receiver. An indexed function-valued field wins member lookup
    // before that path and cannot acquire this declaration proof.
    let proof = outcome.exact_external_call?;
    (proof.call_application() == CallApplicationKind::BoundReceiver
        && proof.dispatch_extensibility() == Some(DispatchExtensibility::Closed))
    .then(|| proof.canonical_callee().to_owned())
}

/// Whether the Go allocation at `offset` binds by reference or creates an
/// inline value. A named type needs one direct, non-alias same-file shape.
pub fn allocation_binds_by_reference_at_offset(
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<bool> {
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let node = tree
        .root_node()
        .named_descendant_for_byte_range(offset, offset)?;
    let allocation = go_allocation_expression_at_offset(node, offset)?;
    if allocation.has_error() || allocation.is_missing() {
        return None;
    }
    match allocation.kind() {
        "unary_expression" => allocation
            .child_by_field_name("operator")
            .filter(|operator| go_node_text(*operator, source) == "&")
            .map(|_| true),
        "call_expression" => go_allocation_call_binding_mode(allocation, source),
        "composite_literal" => {
            if go_composite_literal_is_addressed(allocation) {
                return Some(true);
            }
            let type_node = allocation.child_by_field_name("type")?;
            go_type_binding_mode(tree.root_node(), type_node, source, allocation)
        }
        _ => None,
    }
}

/// Whether the Go allocation at `offset` boxes a reference payload when it is
/// bound into an interface wrapper: a pointer object or a channel keeps the
/// caller's reference inside the wrapper, while an inline value and a slice or
/// map header copy a descriptor the wrapper carries no reference identity for.
///
/// This is the interface-wrapper rule of the channel transport
/// (`expression_supports_channel_payload_copy`), stated for an allocation so an
/// interface-typed parameter transports exactly the payload a
/// `chan interface{}` element transports. A shape this classification cannot
/// resolve stays unknown, so the wrapper stays unnamed.
pub fn allocation_boxes_reference_payload_at_offset(
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<bool> {
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let node = tree
        .root_node()
        .named_descendant_for_byte_range(offset, offset)?;
    let allocation = go_allocation_expression_at_offset(node, offset)?;
    if allocation.has_error() || allocation.is_missing() {
        return None;
    }
    match allocation.kind() {
        // An address names the object the wrapper holds.
        "unary_expression" => allocation
            .child_by_field_name("operator")
            .filter(|operator| go_node_text(*operator, source) == "&")
            .map(|_| true),
        "call_expression" => go_allocation_call_boxes_reference_payload(allocation, source),
        // A composite literal is a value or a slice, map, or array descriptor.
        // Only its addressed form names an object the wrapper holds by
        // reference, which is what `go_composite_literal_is_addressed` proves.
        "composite_literal" => Some(go_composite_literal_is_addressed(allocation)),
        _ => None,
    }
}

/// The interface-wrapper classification of one Go allocation call. `new`
/// allocates the object its result points at, a channel is itself a reference,
/// and a slice or map result is a header whose backing storage the wrapper does
/// not name. A named allocation type stays unknown rather than guessed.
fn go_allocation_call_boxes_reference_payload(node: Node<'_>, source: &str) -> Option<bool> {
    let function = node.child_by_field_name("function")?;
    match go_node_text(function, source) {
        "new" => Some(true),
        "make" => {
            let arguments = node.child_by_field_name("arguments")?;
            match arguments.named_child(0)?.kind() {
                "channel_type" => Some(true),
                "slice_type" | "map_type" => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Prove the storage mode of one exact Go callable result declaration.
///
/// The declaration range comes from the analyzer, while the result ordinal and
/// type shape come from the parsed callable AST. A nominal result is resolved
/// only when its same-file declaration has one direct, non-alias shape; imports,
/// aliases, generic result types, type parameters, and parser recovery remain
/// unknown.
pub fn result_binds_by_reference_at_ordinal(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    declaration: &CodeUnit,
    ordinal: usize,
) -> Option<bool> {
    if !declaration.is_function()
        || declaration.is_synthetic()
        || declaration.source() != file
        || language_for_file(file) != Language::Go
    {
        return None;
    }

    // One exact indexed signature is required. Its positional identity is
    // useful for rejecting generic result identities, but a Named identity
    // alone is not enough to decide storage mode; the AST resolver below must
    // prove the named declaration's underlying shape.
    let metadata = analyzer.signature_metadata(declaration);
    let [metadata] = metadata.as_slice() else {
        return None;
    };

    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let root = tree.root_node();
    let callable = analyzer
        .ranges_of(declaration)
        .into_iter()
        .find_map(|range| {
            let node = root.named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
            (node.start_byte() == range.start_byte
                && node.end_byte() == range.end_byte
                && matches!(node.kind(), "function_declaration" | "method_declaration")
                && !node.has_error()
                && !node.is_missing())
            .then_some(node)
        })?;

    let type_node = go_result_type_node_at_ordinal(callable, ordinal)?;
    if type_node.has_error() || type_node.is_missing() {
        return None;
    }

    // A generic identity is not a closed storage proof. Direct aggregate
    // shapes such as []T remain classifiable by their outer representation;
    // a type parameter or instantiated nominal reaches the AST path and stays
    // unknown.
    if metadata
        .result_type_identity(ordinal)
        .is_some_and(|identity| identity.generic_argument_count().is_some())
    {
        return None;
    }

    go_type_binding_mode(root, type_node, source, type_node)
}

/// Whether an exact Go callable parameter copies a pointer to its caller's
/// object. Descriptor copies use the separate backing-store binding domain;
/// this fact must not equate slice views or interface wrappers with payloads.
/// Unsupported named reference types and missing type evidence remain unknown.
pub fn parameter_binds_by_reference_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<bool> {
    go_parameter_binding_mode_at_span(file, source, start, end, ordinal)
        .map(|mode| matches!(mode, GoParameterBindingMode::Reference))
}

/// Identity of a direct pointer formal whose pointee has one ordinary,
/// package-scoped declaration in this exact source file. Named pointer types,
/// aliases, generic parameters and imported pointees have no proof here.
pub(crate) fn direct_pointer_formal_pointee_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<(usize, usize)> {
    if language_for_file(file) != Language::Go || start >= end || end > source.len() {
        return None;
    }
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let callable = go_callable_at_span(root, start, end)?;
    if callable.kind() != "function_declaration"
        || callable.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let pointer = go_parameter_type_node_at_ordinal(callable, ordinal)?;
    if pointer.kind() != "pointer_type" || pointer.has_error() {
        return None;
    }
    let pointee = pointer.named_child(0)?;
    if pointee.kind() != "type_identifier" || pointee.has_error() {
        return None;
    }
    let declaration =
        go_same_file_named_type_declaration(root, go_node_text(pointee, source), source)?;
    Some((declaration.start_byte(), declaration.end_byte()))
}

/// Exact named formal and selected import qualifier for a direct imported
/// pointer. The native reader resolves the qualifier; syntax only selects it.
pub(crate) fn direct_imported_pointer_formal_at_span(
    root: Node<'_>,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<(Range, Range)> {
    let callable = go_callable_at_span(root, start, end)?;
    if callable.kind() != "function_declaration"
        || callable.has_error()
        || callable.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let (Some(binding), pointer) =
        go_parameter_binding_and_type_node_at_ordinal(callable, ordinal)?
    else {
        return None;
    };
    if pointer.kind() != "pointer_type" || pointer.has_error() {
        return None;
    }
    let pointee = pointer.named_child(0)?;
    if pointee.kind() != "qualified_type" || pointee.has_error() {
        return None;
    }
    let package = pointee.child_by_field_name("package")?;
    let _name = pointee.child_by_field_name("name")?;
    let range = |node: Node<'_>| Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row + 1,
        end_line: node.end_position().row + 1,
    };
    Some((range(binding), range(package)))
}

/// The direct result annotation's exact same-file pointee declaration.
pub(crate) fn direct_pointer_result_pointee_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<(usize, usize)> {
    if language_for_file(file) != Language::Go || start >= end || end > source.len() {
        return None;
    }
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let callable = go_callable_at_span(root, start, end)?;
    if !matches!(
        callable.kind(),
        "function_declaration" | "method_declaration"
    ) || callable.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let pointer = go_result_type_node_at_ordinal(callable, ordinal)?;
    if pointer.kind() != "pointer_type" || pointer.has_error() {
        return None;
    }
    let pointee = pointer.named_child(0)?;
    if pointee.kind() != "type_identifier" || pointee.has_error() {
        return None;
    }
    let declaration =
        go_same_file_named_type_declaration(root, go_node_text(pointee, source), source)?;
    Some((declaration.start_byte(), declaration.end_byte()))
}

pub(crate) fn direct_pointer_receiver_pointee_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
) -> Option<(usize, usize)> {
    if language_for_file(file) != Language::Go || start >= end || end > source.len() {
        return None;
    }
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let callable = go_callable_at_span(root, start, end)?;
    if callable.kind() != "method_declaration"
        || callable.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let pointer = brokk_bifrost_go::declarations::go_method_receiver_type_node(callable)?;
    if pointer.kind() != "pointer_type" || pointer.has_error() {
        return None;
    }
    let pointee = pointer.named_child(0)?;
    if pointee.kind() != "type_identifier" || pointee.has_error() {
        return None;
    }
    let declaration =
        go_same_file_named_type_declaration(root, go_node_text(pointee, source), source)?;
    Some((declaration.start_byte(), declaration.end_byte()))
}

/// Whether an exact Go callable parameter copies a descriptor that preserves
/// backing storage. Inline aggregate copies and pointers use their separate
/// identity domains; named or unavailable types remain unknown.
pub fn parameter_preserves_backing_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<bool> {
    go_parameter_binding_mode_at_span(file, source, start, end, ordinal)
        .map(|mode| matches!(mode, GoParameterBindingMode::BackingDescriptor))
}

/// Whether an exact Go callable parameter's declared type is an interface that
/// boxes one reference payload rather than copying the referenced object.
///
/// Go copies an interface argument, but the copy still holds the caller's
/// object inside the wrapper, so a compatible assertion on the formal recovers
/// that object. `Some(true)` means the declaration is available and the
/// formal's type is an interface; `Some(false)` means the declaration is
/// available and the formal is not an interface type. `None` means the type
/// shape is unavailable or ambiguous, so nothing may be transported.
pub fn parameter_boxes_reference_payload_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<bool> {
    if language_for_file(file) != Language::Go || start >= end || end > source.len() {
        return None;
    }
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let callable = go_callable_at_span(root, start, end)?;
    let type_node = go_parameter_type_node_at_ordinal(callable, ordinal)?;
    if type_node.is_missing() || type_node.has_error() {
        return None;
    }
    go_type_boxes_reference_payload(root, type_node, source, &mut HashSet::default())
}

/// Classify one Go type node as an interface whose wrapper boxes a reference
/// payload. A named type resolves through its one direct same-file
/// declaration, so a chain of local aliases-of-aliases still reaches its
/// underlying shape; a cycle, an alias that names another package, and any
/// unavailable declaration stay unknown.
fn go_type_boxes_reference_payload(
    root: Node<'_>,
    type_node: Node<'_>,
    source: &str,
    visited: &mut HashSet<usize>,
) -> Option<bool> {
    if !visited.insert(type_node.id()) {
        return None;
    }
    let type_node = go_unwrap_parenthesized_type(type_node)?;
    match type_node.kind() {
        // An empty interface and a method-bearing interface both box one
        // reference payload; the shape of the wrapper does not change what it
        // carries.
        "interface_type" => Some(true),
        "type_identifier" | "identifier" => {
            let name = go_node_text(type_node, source);
            if name.is_empty() {
                return None;
            }
            // `any` is the predeclared alias for the empty interface. A local
            // declaration of that name shadows it, so the name alone is no
            // longer an interface.
            if name == "any" && go_same_file_named_type_declaration(root, name, source).is_none() {
                return Some(true);
            }
            let declaration = go_same_file_named_type_declaration(root, name, source)?;
            let underlying = declaration.child_by_field_name("type")?;
            if underlying.is_missing() || underlying.has_error() {
                return None;
            }
            go_type_boxes_reference_payload(root, underlying, source, visited)
        }
        // A package-qualified or generic name needs cross-package or
        // type-argument resolution; the local AST alone cannot prove whether
        // the named type is an interface.
        "qualified_type" | "generic_type" => None,
        // Every other declaration shape names a concrete type that copies a
        // value or storage directly; none boxes a reference payload.
        _ => Some(false),
    }
}

/// Unwrap the parenthesized spellings of one type expression. Parentheses are
/// a spelling rather than a shape, so the underlying type node answers for it.
pub(crate) fn go_unwrap_parenthesized_type(mut type_node: Node<'_>) -> Option<Node<'_>> {
    while type_node.kind() == "parenthesized_type" {
        type_node = type_node.named_child(0)?;
    }
    (!type_node.is_missing()).then_some(type_node)
}

/// Find the one same-file direct type declaration that names `name`.
///
/// A second declaration, an alias, a generic declaration, and a declaration
/// that is not at package scope are all unavailable, so the caller keeps the
/// question open rather than guessing one shape.
fn go_same_file_named_type_declaration<'tree>(
    root: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    if name.is_empty() {
        return None;
    }
    let mut stack = vec![root];
    let mut matches = Vec::new();
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "type_spec" | "type_alias")
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "type_declaration")
            && node
                .child_by_field_name("name")
                .is_some_and(|declared| go_node_text(declared, source) == name)
        {
            matches.push(node);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    let [declaration] = matches.as_slice() else {
        return None;
    };
    if declaration.kind() == "type_alias"
        || declaration
            .parent()
            .and_then(|parent| parent.parent())
            .is_none_or(|scope| scope.kind() != "source_file")
        || declaration.child_by_field_name("type_parameters").is_some()
        || declaration.has_error()
        || declaration.is_missing()
    {
        return None;
    }
    Some(*declaration)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoParameterBindingMode {
    Reference,
    BackingDescriptor,
    ValueCopy,
}

fn go_parameter_binding_mode_at_span(
    file: &ProjectFile,
    source: &str,
    start: usize,
    end: usize,
    ordinal: usize,
) -> Option<GoParameterBindingMode> {
    if language_for_file(file) != Language::Go || start >= end || end > source.len() {
        return None;
    }
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let callable = go_callable_at_span(root, start, end)?;
    let type_node = go_parameter_type_node_at_ordinal(callable, ordinal)?;
    if type_node.is_missing() || type_node.has_error() {
        return None;
    }
    match type_node.kind() {
        "pointer_type" => Some(GoParameterBindingMode::Reference),
        "slice_type" | "map_type" | "channel_type" => {
            Some(GoParameterBindingMode::BackingDescriptor)
        }
        "struct_type"
        | "array_type"
        | "implicit_length_array_type"
        | "function_type"
        | "interface_type" => Some(GoParameterBindingMode::ValueCopy),
        // The shared named-type proof can establish an inline aggregate.
        // Its positive result also includes backing descriptors, so it is
        // insufficient to certify an ordinary pointer binding here.
        "type_identifier" | "identifier" => {
            (go_type_binding_mode(root, type_node, source, type_node) == Some(false))
                .then_some(GoParameterBindingMode::ValueCopy)
        }
        _ => None,
    }
}

/// The exact callable declaration or literal at a source span, when the span
/// bounds one whole node. Anonymous function literals are callables too, and a
/// name-based lookup cannot locate or tell them apart.
fn go_callable_at_span(root: Node<'_>, start: usize, end: usize) -> Option<Node<'_>> {
    let callable = root.named_descendant_for_byte_range(start, end)?;
    (callable.start_byte() == start
        && callable.end_byte() == end
        && matches!(
            callable.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
        && !callable.is_missing())
    .then_some(callable)
}

/// Whether one exact indexed Go callable parameter is proven to be a
/// reference-free primitive value. Only universe numeric and boolean types
/// are admitted; strings and all named, generic, imported, aggregate, and
/// recovery forms remain unknown.
pub fn parameter_is_reference_free_at_ordinal(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    declaration: &CodeUnit,
    ordinal: usize,
) -> Option<bool> {
    if !declaration.is_function()
        || declaration.is_synthetic()
        || declaration.source() != file
        || language_for_file(file) != Language::Go
    {
        return None;
    }

    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let callable = analyzer
        .ranges_of(declaration)
        .into_iter()
        .find_map(|range| {
            let node = root.named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
            (node.start_byte() == range.start_byte
                && node.end_byte() == range.end_byte
                && matches!(node.kind(), "function_declaration" | "method_declaration")
                && !node.has_error()
                && !node.is_missing())
            .then_some(node)
        })?;
    let type_node = go_parameter_type_node_at_ordinal(callable, ordinal)?;
    if type_node.has_error() || type_node.is_missing() {
        return None;
    }

    let name = match type_node.kind() {
        "type_identifier" | "identifier" => go_node_text(type_node, source),
        _ => return None,
    };
    if !go_reference_free_predeclared_name(name) {
        return None;
    }
    if go_enclosing_type_parameter_status(type_node, name, source) != Some(false) {
        return None;
    }

    let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
    if !go.workspace_declaration_identities_authoritative() {
        return None;
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    let namespaces = go.definition_import_namespaces(scope.token(), file);
    if namespaces.imports_incomplete
        || !namespaces.unavailable_targets.is_empty()
        || !namespaces.dot_imports.is_empty()
        || namespaces.aliases.contains_key(name)
    {
        return None;
    }
    if go_name_shadowed_at_with_scope(root, source, type_node.start_byte(), name, || true)
        != Some(false)
    {
        return None;
    }

    let declared_package = go.package_clause_of(file)?;
    let package = go
        .workspace_path_index()
        .canonical_package_name(file, &declared_package);
    let package_name = format!("{package}.{name}");
    let module_name = format!(
        "{package}.{}.{name}",
        brokk_bifrost_go::packages::GO_MODULE_SCOPE_SEGMENT
    );
    if go.definitions(&package_name).next().is_some()
        || go.definitions(&module_name).next().is_some()
    {
        return None;
    }
    Some(true)
}

fn go_reference_free_predeclared_name(name: &str) -> bool {
    brokk_bifrost_go::declarations::is_predeclared_go_basic_type(name) && !matches!(name, "string")
}

fn go_result_type_node_at_ordinal(callable: Node<'_>, ordinal: usize) -> Option<Node<'_>> {
    let result = callable.child_by_field_name("result")?;
    if result.kind() != "parameter_list" {
        return (ordinal == 0).then_some(result);
    }

    go_parameter_list_type_node_at_ordinal(result, ordinal)
}

fn go_parameter_type_node_at_ordinal(callable: Node<'_>, ordinal: usize) -> Option<Node<'_>> {
    let parameters = callable.child_by_field_name("parameters")?;
    go_parameter_list_type_node_at_ordinal(parameters, ordinal)
}

fn go_parameter_list_type_node_at_ordinal(
    parameter_list: Node<'_>,
    ordinal: usize,
) -> Option<Node<'_>> {
    go_parameter_list_binding_and_type_node_at_ordinal(parameter_list, ordinal).map(|(_, ty)| ty)
}

fn go_parameter_binding_and_type_node_at_ordinal(
    callable: Node<'_>,
    ordinal: usize,
) -> Option<(Option<Node<'_>>, Node<'_>)> {
    go_parameter_list_binding_and_type_node_at_ordinal(
        callable.child_by_field_name("parameters")?,
        ordinal,
    )
}

fn go_parameter_list_binding_and_type_node_at_ordinal(
    parameter_list: Node<'_>,
    ordinal: usize,
) -> Option<(Option<Node<'_>>, Node<'_>)> {
    if parameter_list.kind() != "parameter_list" {
        return None;
    }
    let mut cursor = parameter_list.walk();
    let mut next_ordinal = 0usize;
    for declaration in parameter_list.named_children(&mut cursor) {
        if !matches!(
            declaration.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        ) {
            return None;
        }
        let type_node = declaration.child_by_field_name("type")?;
        let mut names = declaration.walk();
        let width = declaration
            .children_by_field_name("name", &mut names)
            .count()
            .max(1);
        let end_ordinal = next_ordinal.checked_add(width)?;
        if ordinal < end_ordinal {
            if declaration.kind() == "variadic_parameter_declaration" {
                return None;
            }
            let mut names = declaration.walk();
            let binding = declaration
                .children_by_field_name("name", &mut names)
                .nth(ordinal - next_ordinal);
            return Some((binding, type_node));
        }
        next_ordinal = end_ordinal;
    }
    None
}

/// Find the allocation expression whose AST start is the source-mapping
/// offset. Some lowering paths retain an enclosing entry's mapping instead;
/// those stay unknown. Requiring the exact expression prevents an inner value
/// from inheriting an unrelated outer call or address-of expression.
fn go_allocation_expression_at_offset<'tree>(
    node: Node<'tree>,
    offset: usize,
) -> Option<Node<'tree>> {
    let mut cursor = Some(node);
    while let Some(current) = cursor {
        if current.start_byte() == offset
            && matches!(
                current.kind(),
                "unary_expression" | "call_expression" | "composite_literal"
            )
        {
            return Some(current);
        }
        cursor = current.parent();
    }
    None
}

fn go_composite_literal_is_addressed(node: Node<'_>) -> bool {
    let mut cursor = node.parent();
    while cursor.is_some_and(|parent| parent.kind() == "parenthesized_expression") {
        cursor = cursor.and_then(|parent| parent.parent());
    }
    cursor.is_some_and(|parent| {
        parent.kind() == "unary_expression"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "&")
    })
}

fn go_allocation_call_binding_mode(node: Node<'_>, source: &str) -> Option<bool> {
    let function = node.child_by_field_name("function")?;
    let name = go_node_text(function, source);
    match name {
        // `new(T)` creates a pointer to newly allocated T storage. The
        // semantic producer emits an Allocation row only for the builtin form.
        "new" => Some(true),
        // make's slice, map, and channel results are descriptors referring to
        // fresh backing storage, so copying the result preserves that storage.
        "make" => {
            let arguments = node.child_by_field_name("arguments")?;
            let type_node = arguments.named_child(0)?;
            go_type_binding_mode(root_node(type_node), type_node, source, node)
        }
        _ => None,
    }
}

fn go_type_binding_mode(
    root: Node<'_>,
    type_node: Node<'_>,
    source: &str,
    expression: Node<'_>,
) -> Option<bool> {
    if let Some(mode) = go_direct_type_binding_mode(type_node.kind()) {
        return Some(mode);
    }
    match type_node.kind() {
        "type_identifier" | "identifier" => {
            let name = go_node_text(type_node, source);
            go_named_type_binding_mode(root, name, source, expression)
        }
        // Qualified and generic names need package/type-argument resolution;
        // the local AST alone cannot prove their storage mode.
        _ => None,
    }
}

fn go_direct_type_binding_mode(kind: &str) -> Option<bool> {
    match kind {
        "struct_type" | "array_type" | "implicit_length_array_type" => Some(false),
        "slice_type" | "map_type" | "channel_type" | "pointer_type" => Some(true),
        _ => None,
    }
}

fn go_named_type_binding_mode(
    root: Node<'_>,
    name: &str,
    source: &str,
    expression: Node<'_>,
) -> Option<bool> {
    if name.is_empty() {
        return None;
    }
    match go_enclosing_type_parameter_status(expression, name, source) {
        Some(true) | None => return None,
        Some(false) => {}
    }
    let declaration = go_same_file_named_type_declaration(root, name, source)?;
    let type_node = declaration.child_by_field_name("type")?;
    if type_node.has_error() || type_node.is_missing() {
        return None;
    }
    go_direct_type_binding_mode(type_node.kind())
}

/// Return whether `name` is supplied by a generic context enclosing the
/// allocation expression. A receiver with a generic instantiation is kept
/// conservative because its receiver type parameters are structured in the
/// receiver list rather than in a method-level `type_parameters` field.
fn go_enclosing_type_parameter_status(
    expression: Node<'_>,
    name: &str,
    source: &str,
) -> Option<bool> {
    let mut cursor = expression.parent();
    while let Some(current) = cursor {
        if let Some(list) = current.child_by_field_name("type_parameters") {
            if list.has_error() || list.is_missing() {
                return None;
            }
            let mut list_cursor = list.walk();
            for declaration in list
                .named_children(&mut list_cursor)
                .filter(|child| child.kind() == "type_parameter_declaration")
            {
                if declaration.has_error() || declaration.is_missing() {
                    return None;
                }
                let mut names = declaration.walk();
                if declaration
                    .children_by_field_name("name", &mut names)
                    .any(|parameter| go_node_text(parameter, source) == name)
                {
                    return Some(true);
                }
            }
        }
        if current.kind() == "method_declaration"
            && let Some(receiver) = current.child_by_field_name("receiver")
        {
            if receiver.has_error() || receiver.is_missing() {
                return None;
            }
            let mut stack = vec![receiver];
            while let Some(node) = stack.pop() {
                if node.kind() == "generic_type" {
                    return Some(true);
                }
                let mut children = node.walk();
                stack.extend(node.named_children(&mut children));
            }
        }
        cursor = current.parent();
    }
    Some(false)
}

/// Whether the binding whose identifier starts at `offset` may be created on
/// every pass through a loop in one procedure invocation.
///
/// This deliberately admits only declaration positions that the Go grammar
/// identifies structurally. A reference with the same spelling, a malformed
/// path, and a declaration form without an exact supported name all remain
/// unresolved so callers do not infer singleton storage from missing syntax.
pub fn lexical_binding_repeats_at_offset(
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<bool> {
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let identifier = tree
        .root_node()
        .named_descendant_for_byte_range(offset, offset)
        .filter(|node| {
            node.kind() == "identifier"
                && node.start_byte() == offset
                && !node.is_error()
                && !node.is_missing()
        })?;
    // `_` is an identifier-shaped grammar node, but it does not introduce
    // storage. This is an exact token check, not a source-text declaration
    // fallback.
    if go_node_text(identifier, source) == "_" {
        return None;
    }
    let declaration = go_binding_declaration_for_identifier(identifier)?;
    if declaration.kind() == "parameter_declaration" {
        // Named result variables are emitted as Local values, but their
        // storage is created on entry, including in a body containing goto.
        let parameters = declaration.parent()?;
        let callable = parameters.parent()?;
        return (matches!(
            callable.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) && !callable.has_error())
        .then_some(false);
    }
    go_binding_repeats_in_enclosing_scope(declaration)
}

fn go_binding_declaration_for_identifier<'tree>(identifier: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = identifier.parent();
    while let Some(node) = current {
        if node.is_error() || node.is_missing() || node.has_error() {
            return None;
        }
        let is_exact_binding = match node.kind() {
            "short_var_declaration" => node
                .child_by_field_name("left")
                .is_some_and(|left| go_lhs_contains_identifier(left, identifier)),
            "var_spec" | "parameter_declaration" => {
                let mut cursor = node.walk();
                node.children_by_field_name("name", &mut cursor)
                    .any(|name| same_node(name, identifier))
            }
            "range_clause" => {
                brokk_bifrost_go::syntax::range_clause_is_short_declaration(node)
                    && node
                        .child_by_field_name("left")
                        .is_some_and(|left| go_lhs_contains_identifier(left, identifier))
            }
            _ => false,
        };
        if is_exact_binding {
            return Some(node);
        }
        if matches!(
            node.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            return None;
        }
        current = node.parent();
    }
    None
}

fn go_binding_repeats_in_enclosing_scope(declaration: Node<'_>) -> Option<bool> {
    let mut current = Some(declaration);
    while let Some(node) = current {
        if node.is_error() || node.is_missing() || node.has_error() {
            return None;
        }
        match node.kind() {
            "for_statement" => return Some(true),
            "function_declaration" | "method_declaration" | "func_literal" => {
                return match go_callable_contains_goto(node) {
                    Some(false) => Some(false),
                    Some(true) | None => None,
                };
            }
            _ => current = node.parent(),
        }
    }
    None
}

fn go_lhs_contains_identifier(left: Node<'_>, identifier: Node<'_>) -> bool {
    if same_node(left, identifier) {
        return true;
    }
    if left.kind() != "expression_list" {
        return false;
    }
    let mut cursor = left.walk();
    left.named_children(&mut cursor)
        .any(|child| same_node(child, identifier))
}

/// A backward `goto` can revisit a declaration even when it is outside a
/// syntactic loop. Keep that case unresolved, while excluding goto statements
/// belonging to nested callables from the enclosing callable's cardinality.
fn go_callable_contains_goto(callable: Node<'_>) -> Option<bool> {
    let mut stack = vec![callable];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            return None;
        }
        if node.kind() == "goto_statement" {
            return Some(true);
        }
        if node.id() != callable.id()
            && matches!(
                node.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            )
        {
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    Some(false)
}

/// The struct field whose declaration one offset falls inside.
///
/// A producer resolves a field only where it can type the receiver, so a
/// capture inside a spawned closure falls back to an identity interned per
/// procedure while the parent uses the field's declaration. The two then
/// describe one field differently and their accesses are declared disjoint. A
/// definition lookup cannot close that from the parent's side, because at a
/// declaration there is no reference to follow.
///
/// Returns nothing unless the offset is a field name inside a struct type and
/// exactly one declared field of that struct carries the name. Merging
/// distinct fields would turn a missed race into a reported one.
pub(crate) fn field_declaration_at_offset(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<CodeUnit> {
    let tree = parse_tree_for_language(file, Language::Go, source)?;
    let name = tree
        .root_node()
        .named_descendant_for_byte_range(offset, offset)
        .filter(|node| node.kind() == "field_identifier")?;
    let field_name = go_node_text(name, source);
    let owner_name = name
        .parent()
        .filter(|declaration| declaration.kind() == "field_declaration")?
        .parent()
        .filter(|list| list.kind() == "field_declaration_list")?
        .parent()
        .filter(|structure| structure.kind() == "struct_type")?
        .parent()
        .filter(|spec| spec.kind() == "type_spec")?
        .child_by_field_name("name")
        .map(|node| go_node_text(node, source))?;
    let declarations = analyzer.get_declarations(file);
    let mut matches = declarations.iter().filter(|unit| {
        unit.kind() == brokk_bifrost_core::analyzer::model::CodeUnitType::Field
            && unit.terminal_name() == field_name
            && unit.fq().parent().is_some_and(|owner_fq| {
                declarations
                    .iter()
                    .any(|owner| owner.fq() == &owner_fq && owner.terminal_name() == owner_name)
            })
    });
    let unit = matches.next()?.clone();
    matches.next().is_none().then_some(unit)
}

fn go_short_var_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<GoLocalBinding<'tree>> {
    if !support.scope_step() {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let index = go_expression_list_index(support, left, source, name)?;
    Some(
        node.child_by_field_name("right")
            .and_then(|right| go_expression_list_binding(support, right, index))
            .unwrap_or(GoLocalBinding::Opaque),
    )
}

fn go_var_declaration_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<GoLocalBinding<'tree>> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !support.scope_step() {
            return None;
        }
        // `var x T` holds a `var_spec` directly; `var ( ... )` wraps each spec.
        let found = if child.kind() == "var_spec" {
            go_var_spec_binding(support, child, source, name)
        } else {
            let mut inner = child.walk();
            let mut found = None;
            for spec in child.named_children(&mut inner) {
                if !support.scope_step() {
                    return None;
                }
                if spec.kind() == "var_spec"
                    && let Some(binding) = go_var_spec_binding(support, spec, source, name)
                {
                    found = Some(binding);
                    break;
                }
            }
            found
        };
        if found.is_some() {
            return found;
        }
    }
    None
}

fn go_const_declaration_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<GoLocalBinding<'tree>> {
    let mut containers = vec![node];
    while let Some(container) = containers.pop() {
        let mut cursor = container.walk();
        for child in container.named_children(&mut cursor) {
            if !support.scope_step() {
                return None;
            }
            match child.kind() {
                "const_spec" => {
                    if let Some(binding) = go_const_spec_binding(support, child, source, name) {
                        return Some(binding);
                    }
                }
                // Accepted by grammar variants that represent the parenthesized
                // form with a wrapper, rather than direct `const_spec` children.
                "const_spec_list" => containers.push(child),
                _ => {}
            }
        }
    }
    None
}

fn go_spec_is_package_scoped(support: &dyn GoDefinitionProvider, spec: Node<'_>) -> Option<bool> {
    let mut owner = spec.parent()?;
    loop {
        if !support.scope_step() {
            return None;
        }
        if matches!(
            owner.kind(),
            "const_declaration" | "var_declaration" | "type_declaration"
        ) {
            return owner.parent().map(|parent| parent.kind() == "source_file");
        }
        owner = owner.parent()?;
    }
}

fn go_const_spec_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    spec: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<GoLocalBinding<'tree>> {
    go_named_identifier_index(support, spec, source, name).map(|_| GoLocalBinding::Opaque)
}

fn go_var_spec_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    spec: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<GoLocalBinding<'tree>> {
    if !support.scope_step() {
        return None;
    }
    let index = go_named_identifier_index(support, spec, source, name)?;
    if spec.child_by_field_name("type").is_some() {
        return Some(GoLocalBinding::Type);
    }
    Some(
        spec.child_by_field_name("value")
            .and_then(|value| go_expression_list_binding(support, value, index))
            .unwrap_or(GoLocalBinding::Opaque),
    )
}

fn go_named_identifier_index(
    support: &dyn GoDefinitionProvider,
    spec: Node<'_>,
    source: &str,
    name: &str,
) -> Option<usize> {
    let mut cursor = spec.walk();
    let mut position = 0usize;
    for child in spec.named_children(&mut cursor) {
        if !support.scope_step() {
            return None;
        }
        if child.kind() != "identifier" {
            continue;
        }
        if go_node_text(child, source).trim() == name {
            return Some(position);
        }
        position += 1;
    }
    None
}

fn go_expression_list_index(
    support: &dyn GoDefinitionProvider,
    list: Node<'_>,
    source: &str,
    name: &str,
) -> Option<usize> {
    let mut cursor = list.walk();
    for (index, child) in list.named_children(&mut cursor).enumerate() {
        if !support.scope_step() {
            return None;
        }
        if go_node_text(child, source).trim() == name {
            return Some(index);
        }
    }
    None
}

fn go_expression_list_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    list: Node<'tree>,
    index: usize,
) -> Option<GoLocalBinding<'tree>> {
    if !support.scope_step() {
        return None;
    }
    if list.kind() == "expression_list" {
        let mut cursor = list.walk();
        let mut expressions = Vec::new();
        for child in list.named_children(&mut cursor) {
            if !support.scope_step() {
                return None;
            }
            expressions.push(child);
        }
        expressions.get(index).copied().map(GoLocalBinding::Value)
    } else {
        Some(GoLocalBinding::Value(list))
    }
}

fn go_first_named_child<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    if !support.scope_step() {
        return None;
    }
    let child = brokk_bifrost_core::analyzer::structural::adapter_helpers::first_named_child(node)?;
    support.scope_step().then_some(child)
}

fn go_last_named_child<'tree>(
    support: &dyn GoDefinitionProvider,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    if !support.scope_step() {
        return None;
    }
    let mut cursor = node.walk();
    let mut last = None;
    for child in node.named_children(&mut cursor) {
        if !support.scope_step() {
            return None;
        }
        last = Some(child);
    }
    last
}

struct GoCallArguments<'tree> {
    count: usize,
    has_spread: bool,
    possible_multi_result_call: Option<Node<'tree>>,
}

fn go_call_arguments<'tree>(
    support: &dyn GoDefinitionProvider,
    call: Node<'tree>,
) -> Option<GoCallArguments<'tree>> {
    if !support.scope_step() {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut count = 0usize;
    let mut has_spread = false;
    let mut sole_argument_call = None;
    let mut cursor = arguments.walk();
    for argument in arguments.named_children(&mut cursor) {
        if !support.scope_step() {
            return None;
        }
        count += 1;
        has_spread |= argument.kind() == "variadic_argument";
        let mut unwrapped = argument;
        while unwrapped.kind() == "parenthesized_expression" {
            unwrapped = go_first_named_child(support, unwrapped)?;
        }
        sole_argument_call =
            (count == 1 && unwrapped.kind() == "call_expression").then_some(unwrapped);
    }
    Some(GoCallArguments {
        count,
        has_spread,
        possible_multi_result_call: (count == 1).then_some(sole_argument_call).flatten(),
    })
}

/// Producer-proven sole-call tuples already have separate logical actual rows.
/// A remaining single written call argument needs a proven single result;
/// imported or cross-file multi-result calls keep their partition open.
pub(crate) fn go_call_argument_partition_is_complete(
    analyzer: &dyn IAnalyzer,
    shape: &brokk_bifrost_analysis::analyzer::usages::call_shape::CallShapeReport,
    cancellation: Option<&CancellationToken>,
) -> bool {
    if shape.arguments.len() != 1 {
        return true;
    }
    let Some(go) = resolve_analyzer::<GoAnalyzer>(analyzer) else {
        return false;
    };
    let effective_cancellation = go.effective_query_cancellation(cancellation);
    let session = ResolutionSession::bounded(
        ReceiverAnalysisBudget::default(),
        effective_cancellation.as_ref(),
    );
    let support = AnalyzerGoDefinitionProvider::bounded(
        go,
        &session,
        analyzer.semantic_model_overlay_read().published(),
    );
    let file = &shape.outcome.file;
    let Some(source) = analyzer.indexed_source(file) else {
        return false;
    };
    let Some(tree) = parse_tree_for_language(file, Language::Go, &source) else {
        return false;
    };
    let range = shape.outcome.range;
    let Some(call) = tree
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)
    else {
        return false;
    };
    if call.kind() != "call_expression" || call.has_error() {
        return false;
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    let complete = go_call_arguments(&support, call).is_some_and(|arguments| {
        arguments.possible_multi_result_call.is_none_or(|inner| {
            go_call_result_count(&support, scope.token(), go, file, &source, inner) == Some(1)
        })
    });
    matches!(
        session.finish(complete),
        BoundedResolution::Complete { value: true, .. }
    )
}

pub(crate) fn go_callable_modeled_argument_count(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    callable: Node<'_>,
) -> Option<usize> {
    let (count, spread) =
        go_selected_receiver_argument_shape(support, token, go, file, source, callable)?;
    (!spread).then_some(count)
}

pub(crate) fn go_selected_receiver_argument_shape(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    callable: Node<'_>,
) -> Option<(usize, bool)> {
    let call = go_call_for_callable(support, callable)?;
    go_selected_receiver_argument_shape_for_call(support, token, go, file, source, call)
}

pub(crate) fn go_selected_receiver_argument_shape_for_call(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
) -> Option<(usize, bool)> {
    let arguments = go_call_arguments(support, call)?;
    let count = match arguments.possible_multi_result_call {
        Some(inner) if !arguments.has_spread => {
            match go_call_result_count(support, token, go, file, source, inner) {
                Some(0) => return None,
                count => count?,
            }
        }
        _ => arguments.count,
    };
    Some((count, arguments.has_spread))
}

/// Resolve dependent call result shapes with a query-local worklist. Type
/// inference requests missing sole-call dependencies instead of recursively
/// entering the result-count resolver. Every worklist iteration and structured
/// lookup consumes the caller's ResolutionSession scope-work budget; exhaustion
/// is retained by that session and reported as incomplete resolution. Unknown
/// and cyclic callees stay open. Nothing survives this query.
fn go_call_result_count<'tree>(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    call: Node<'tree>,
) -> Option<usize> {
    let request_cancellation = go_request_cancellation(support, go);
    let local_session;
    let session = if let Some(session) = support
        .session()
        .filter(|session| session.remaining_budget().is_some())
    {
        session
    } else {
        local_session =
            ResolutionSession::bounded(support.nested_arity_budget(), Some(&request_cancellation));
        &local_session
    };
    let mut root = call;
    while let Some(parent) = root.parent() {
        if !support.scope_step() {
            return None;
        }
        root = parent;
    }
    let mut counts = HashMap::default();
    let mut pending = vec![call];
    let mut active = HashSet::default();
    active.insert(call.id());
    // Termination does not need a step cap: `active` holds the calls on the
    // current dependency path (a repeat is a cycle and ends in
    // `go_nested_arity_miss`) and `counts` memoizes every finished call, so each
    // call node is expanded once and re-read once per dependency it waits on.
    // A stopped query may retain no guessed result shape; its caller emits an
    // incomplete binding.
    // An unbounded session never polls in `scope_step`, so the loop observes
    // the request's own token: a deadline must stop a long chain.
    while let Some(current) = pending.last().copied() {
        if request_cancellation.is_cancelled()
            || !session.observe_cancellation()
            || !support.scope_step()
        {
            return None;
        }
        let dependencies = std::cell::RefCell::new(Vec::new());
        let argument_count = |function| {
            let call = go_call_for_callable(support, function)?;
            let arguments = go_call_arguments(support, call)?;
            if arguments.has_spread {
                return None;
            }
            match arguments.possible_multi_result_call {
                Some(inner) => match counts.get(&inner.id()) {
                    Some(count) => *count,
                    None => {
                        dependencies.borrow_mut().push(inner);
                        None
                    }
                }
                .filter(|count| *count != 0),
                None => Some(arguments.count),
            }
        };
        let result = go_resolved_call_result_count(
            support,
            token,
            go,
            file,
            source,
            root,
            current,
            &argument_count,
            session,
        );
        if !session.observe_cancellation() {
            return None;
        }
        let dependencies = dependencies.into_inner();
        if dependencies.is_empty() {
            counts.insert(current.id(), result);
            active.remove(&current.id());
            pending.pop();
        } else {
            for dependency in dependencies {
                if !active.insert(dependency.id()) {
                    // A receiver initializer may refer back to its own call.
                    return go_nested_arity_miss(support, go);
                }
                pending.push(dependency);
            }
        }
    }
    let result = counts.remove(&call.id()).flatten();
    if go_request_cancellation(support, go).is_cancelled() {
        return None;
    }
    result.or_else(|| go_nested_arity_miss(support, go))
}

fn go_nested_arity_miss(support: &dyn GoDefinitionProvider, go: &GoAnalyzer) -> Option<usize> {
    // Session and cancellation stops already report through their request.
    if !support.result_shape_execution_stopped()
        && !go_request_cancellation(support, go).is_cancelled()
    {
        go.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
            "Go nested-call result arity unavailable from selected callable".into(),
        ));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn go_resolved_call_result_count<'tree>(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    root: Node<'tree>,
    call: Node<'tree>,
    argument_count: &dyn Fn(Node<'tree>) -> Option<usize>,
    session: &ResolutionSession,
) -> Option<usize> {
    let function = call.child_by_field_name("function")?;
    let count = argument_count(function)?;
    let package = go_package_name(go, support, file, source, Some(root))?;
    let mut inferred_callable = false;
    let candidates = match function.kind() {
        "identifier" => {
            let name = go_node_text(function, source);
            if let Some(binding) =
                go_nearest_visible_binding(support, root, source, name, call.start_byte())
            {
                if let GoLocalBinding::Value(value) = &binding
                    && value.kind() == "identifier"
                    && go_nearest_visible_binding(
                        support,
                        root,
                        source,
                        go_node_text(*value, source),
                        value.start_byte(),
                    )
                    .is_none()
                    && support.scope_step()
                {
                    inferred_callable = true;
                    go_unqualified_package_member_candidates(
                        support,
                        token,
                        go,
                        file,
                        &package,
                        go_node_text(*value, source),
                    )
                } else {
                    match binding {
                        GoLocalBinding::OpaqueType if count == 1 => return Some(1),
                        GoLocalBinding::Value(value) if value.kind() == "func_literal" => {
                            if !go_callable_syntax_arity(support, value)?.accepts(count) {
                                return None;
                            }
                            return go_result_type_nodes_with_scope(value, &mut || {
                                support.scope_step()
                            })
                            .map(|results| results.len());
                        }
                        _ => {}
                    }
                    let cancellation = go_request_cancellation(support, go);
                    let range = brokk_bifrost_core::analyzer::tree_walk::node_range(call);
                    #[cfg(test)]
                    support.record_arity_session(session);
                    let mut reuse =
                        brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content;
                    let results = function_value_result_type_identities(
                        go,
                        file,
                        range,
                        &cancellation,
                        session,
                        &mut reuse,
                    );
                    go.join_reuse_verdict(reuse.join(
                    brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(session),
                ));
                    if !session.observe_cancellation() {
                        return None;
                    }
                    return match results {
                        Some((Some(arity), results)) if arity.accepts(count) => Some(results.len()),
                        Some(_) => None,
                        None => support.selected_call_result_count(
                            token, file, source, function, count, session,
                        ),
                    };
                }
            } else {
                let candidates = go_unqualified_package_member_candidates(
                    support, token, go, file, &package, name,
                );
                if candidates.is_empty() && count == 1
                && crate::analyzer::go::type_identity_proof::go_predeclared_type_name_is_exact_bounded(
                    go, file, source, root, function, name, || support.scope_step(),
                ) == Some(true)
            {
                return Some(1);
            }
                candidates
            }
        }
        "selector_expression" => {
            let receiver = go_first_named_child(support, function)?;
            let member = go_node_text(go_last_named_child(support, function)?, source);
            if matches!(receiver.kind(), "identifier" | "package_identifier")
                && go_nearest_visible_binding(
                    support,
                    root,
                    source,
                    go_node_text(receiver, source),
                    call.start_byte(),
                )
                .is_none()
            {
                if support.workspace_package_inventory_complete() {
                    let Some(import_path) = go_import_paths(support, token, go, file)?
                        .remove(go_node_text(receiver, source))
                    else {
                        return support.selected_call_result_count(
                            token, file, source, function, count, session,
                        );
                    };
                    if !brokk_bifrost_go::declarations::go_identifier_is_exported(member) {
                        return None;
                    }
                    if !go_internal_import_allowed(&package, &import_path) {
                        return None;
                    }
                    let candidates = go_package_member_candidates(support, &import_path, member);
                    if candidates.is_empty() {
                        if go_workspace_package_status(support, &import_path)
                            != GoWorkspacePackageStatus::Absent
                        {
                            return None;
                        }
                        return support.selected_call_result_count(
                            token, file, source, function, count, session,
                        );
                    }
                    candidates
                } else {
                    let routes = go_candidate_import_routes(support, token, go, file)?;
                    let receiver_name = go_node_text(receiver, source);
                    // An unknown unaliased import can bind any receiver name,
                    // including one also bound by an explicit import.
                    if routes
                        .iter()
                        .any(|route| !support.scope_step() || route.unknown_binding)
                    {
                        return None;
                    }
                    let mut matching = routes.iter().filter(|route| route.local == receiver_name);
                    let Some(route) = matching.next() else {
                        if routes.iter().any(|route| {
                            !support.scope_step()
                                || route.unaliased
                                    && route.unaliased_basename.as_deref() == Some(receiver_name)
                        }) {
                            return None;
                        }
                        return support.selected_call_result_count(
                            token, file, source, function, count, session,
                        );
                    };
                    if matching.next().is_some()
                        || route.unavailable
                        || !brokk_bifrost_go::declarations::go_identifier_is_exported(member)
                        || !go_routed_internal_import_allowed(file, &package, route)
                    {
                        return None;
                    }
                    let candidates =
                        go_routed_package_member_candidates(support, go, route, member);
                    if candidates.is_empty() {
                        if go_workspace_package_status(support, &route.written)
                            != GoWorkspacePackageStatus::Absent
                        {
                            return None;
                        }
                        return support.selected_call_result_count(
                            token, file, source, function, count, session,
                        );
                    }
                    candidates
                }
            } else {
                return support
                    .selected_call_result_count(token, file, source, function, count, session);
            }
        }
        _ => return None,
    };
    let mut selected = Vec::new();
    for candidate in &candidates {
        if !support.scope_step() {
            return None;
        }
        let configuration = go.file_build_configuration(token, candidate.source())?;
        if go_historical_build_authority_missing(go) {
            if candidate.source() != file && !matches!(configuration.constraint, Ok(None)) {
                return None;
            }
            selected.push(candidate);
            continue;
        }
        match configuration.included {
            Some(true) => selected.push(candidate),
            Some(false) => {}
            None => return None,
        }
    }
    let [candidate] = selected.as_slice() else {
        return None;
    };
    if !inferred_callable
        && count == 1
        && (candidate.is_class()
            || go
                .type_alias_provider()
                .is_some_and(|provider| provider.is_type_alias(candidate)))
    {
        return Some(1);
    }
    // A function-valued field or variable is not a resolved callable body.
    // Its declared value type must not be mistaken for the call's result.
    if !candidate.is_function() {
        return None;
    }
    let signatures = support.signature_metadata(go, candidate);
    let [signature] = signatures.as_slice() else {
        return None;
    };
    if !support.scope_step() {
        return None;
    }
    if !go_source_callable_arity(go, support, candidate, signature)?.accepts(count) {
        return None;
    }
    Some(if signature.result_type_identities().is_empty() {
        if signature.return_type_identity().is_none() && signature.return_type_text().is_some() {
            return None;
        }
        usize::from(signature.return_type_identity().is_some())
    } else {
        signature.result_type_identities().len()
    })
}

/// Source declarations may omit callable_arity, but their exact parameter AST
/// still proves grouped, unnamed and variadic formal counts. The receiver is
/// stored in a separate field and never consumes a bound method's actual.
fn go_source_callable_arity(
    analyzer: &dyn IAnalyzer,
    support: &dyn GoDefinitionProvider,
    target: &CodeUnit,
    signature: &SignatureMetadata,
) -> Option<brokk_bifrost_core::analyzer::model::CallableArity> {
    if let Some(arity) = signature.callable_arity() {
        return Some(arity);
    }
    let source = analyzer.indexed_source(target.source())?;
    let tree = parse_go_tree(&source)?;
    let ranges = analyzer.ranges_of(target);
    let [range] = ranges.as_slice() else {
        return None;
    };
    let callable = tree
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
    if !matches!(
        callable.kind(),
        "function_declaration" | "method_declaration" | "method_elem" | "func_literal"
    ) || callable.has_error()
    {
        return None;
    }
    go_callable_syntax_arity(support, callable)
}

fn go_callable_syntax_arity(
    support: &dyn GoDefinitionProvider,
    callable: Node<'_>,
) -> Option<brokk_bifrost_core::analyzer::model::CallableArity> {
    use brokk_bifrost_core::analyzer::model::CallableArity;
    if callable.has_error() || callable.is_missing() {
        return None;
    }
    let parameters = callable.child_by_field_name("parameters")?;
    let mut total = 0;
    let mut repeated = false;
    for parameter in brokk_bifrost_go::declarations::go_parameter_syntax(parameters) {
        if !support.scope_step() || repeated {
            return None;
        }
        total += parameter.name_nodes.len().max(1);
        repeated = parameter.variadic;
    }
    Some(CallableArity::new(
        total - usize::from(repeated),
        total,
        repeated,
    ))
}

/// A resolved source name is not an applicable callee when its proven actual
/// value count misses its formals. Reuse the modeled-call rejection so every
/// consumer keeps the same explicit no-callee evidence instead of rebinding it.
pub(crate) fn go_source_call_arity_rejection(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    session: &ResolutionSession,
    targets: &[CodeUnit],
    application: CallApplicationKind,
) -> Option<DefinitionLookupOutcome> {
    let [target] = targets else {
        return None;
    };
    if !target.is_function()
        || (target.owner_is_type_scope() && application != CallApplicationKind::BoundReceiver)
    {
        return None;
    }
    let go = resolve_analyzer::<GoAnalyzer>(query.analyzer)?;
    let support = AnalyzerGoDefinitionProvider::bounded(
        go,
        session,
        query.analyzer.semantic_model_overlay_read().published(),
    );
    let tree = query.tree?;
    let scope = AnalyzerQueryScope::new(query.analyzer);
    let count = if let Some(selector) =
        brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)
    {
        go_selector_modeled_call_argument_count(
            &support,
            scope.token(),
            go,
            query.file,
            query.source,
            &selector,
        )?
    } else {
        go_identifier_modeled_call_argument_count(
            &support,
            scope.token(),
            go,
            query.file,
            query.source,
            tree.root_node(),
            query.site,
        )?
    };
    let signatures = support.signature_metadata(query.analyzer, target);
    let [signature] = signatures.as_slice() else {
        return None;
    };
    let arity = go_source_callable_arity(query.analyzer, &support, target, signature)?;
    if arity.accepts(count) {
        return None;
    }
    let mut outcome = no_definition(
        GO_MODELED_PACKAGE_CALL_NOT_APPLICABLE_DIAGNOSTIC_KIND,
        format!(
            "`{}` does not accept {count} argument values: {arity:?}",
            target.fq_name()
        ),
    );
    outcome.reference = Some(query.site.clone());
    Some(outcome)
}

fn go_call_for_callable<'tree>(
    support: &dyn GoDefinitionProvider,
    callable: Node<'tree>,
) -> Option<Node<'tree>> {
    if !support.scope_step() {
        return None;
    }
    parent_if_field(callable, "call_expression", "function")
}

fn go_selector_is_call_target(
    support: &dyn GoDefinitionProvider,
    selector: &GoSelectorDescriptor<'_>,
) -> bool {
    if selector.focus_segment == 0 || selector.focus_segment != selector.members.len() {
        return false;
    }
    let Some(callable) = selector.focused_node().parent() else {
        return false;
    };
    matches!(callable.kind(), "selector_expression" | "qualified_type")
        && go_call_for_callable(support, callable).is_some()
}

fn go_identifier_is_call_target(
    support: &dyn GoDefinitionProvider,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
) -> bool {
    go_smallest_named_node_covering(support, root, site.focus_start_byte, site.focus_end_byte)
        .filter(|callable| matches!(callable.kind(), "identifier" | "package_identifier"))
        .is_some_and(|callable| go_call_for_callable(support, callable).is_some())
}

fn go_selector_modeled_call_argument_count(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    selector: &GoSelectorDescriptor<'_>,
) -> Option<usize> {
    if selector.focus_segment == 0 || selector.focus_segment != selector.members.len() {
        return None;
    }
    if !support.scope_step() {
        return None;
    }
    let callable = selector.focused_node().parent()?;
    if !matches!(callable.kind(), "selector_expression" | "qualified_type") || !support.scope_step()
    {
        return None;
    }
    go_callable_modeled_argument_count(support, token, go, file, source, callable)
}

fn go_identifier_modeled_call_argument_count(
    support: &dyn GoDefinitionProvider,
    token: QueryToken<'_>,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
) -> Option<usize> {
    let callable =
        go_smallest_named_node_covering(support, root, site.focus_start_byte, site.focus_end_byte)?;
    matches!(callable.kind(), "identifier" | "package_identifier")
        .then_some(())
        .and_then(|()| {
            go_callable_modeled_argument_count(support, token, go, file, source, callable)
        })
}

fn go_nearest_visible_binding<'tree>(
    support: &dyn GoDefinitionProvider,
    root: Node<'tree>,
    source: &str,
    name: &str,
    byte: usize,
) -> Option<GoLocalBinding<'tree>> {
    let mut selected_name = name.trim();
    let mut selected_byte = byte;
    let mut scope = go_smallest_named_node_covering(support, root, byte, byte)?;
    loop {
        if !support.scope_step() {
            return None;
        }
        if let Some(binding) =
            go_nearest_binding_in_scope(support, scope, source, selected_name, selected_byte)
        {
            if let GoLocalBinding::SwitchInput(input) = binding
                && input.kind() == "identifier"
            {
                // The case alias retains the operand's declared type, not its
                // most recent assigned value. Follow the same shared binder
                // selection at the header, preserving explicit type syntax.
                // Definition locations still come from native case binders.
                selected_name = go_node_text(input, source);
                selected_byte = input.start_byte();
                scope =
                    go_smallest_named_node_covering(support, root, selected_byte, selected_byte)?;
                continue;
            }
            return Some(binding);
        }
        scope = scope.parent()?;
    }
}

pub(crate) fn go_call_reference_candidate(node: Node<'_>) -> bool {
    match node.parent() {
        Some(parent)
            if parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(node) =>
        {
            true
        }
        Some(parent)
            if parent.kind() == "selector_expression"
                && parent.child_by_field_name("field") == Some(node) =>
        {
            parent.parent().is_some_and(|grandparent| {
                grandparent.kind() == "call_expression"
                    && grandparent.child_by_field_name("function") == Some(parent)
            })
        }
        _ => false,
    }
}

/// Box native answers across memo capture frames to bound stack usage (#11691).
type BoxedNativeDefinition =
    Box<BoundedResolution<crate::analyzer::go::native_points::GoNativeDefinitionResolution>>;

pub(crate) struct GoDefinitionBatchOperation<'a> {
    analyzer: &'a dyn IAnalyzer,
    selected_snapshot: Option<SemanticModelInput>,
    request: Option<Box<crate::analyzer::go::native_points::GoNativePointRequest<'a>>>,
    file: Option<ProjectFile>,
    open_reads: Option<brokk_bifrost_analysis::analyzer::usages::common::RequestReadState>,
    disabled: bool,
    #[cfg(test)]
    opened_operations: usize,
}

pub(crate) fn definition_batch_resolver<'a>(
    analyzer: &'a dyn IAnalyzer,
) -> Box<dyn DefinitionBatchResolver<'a> + 'a> {
    Box::new(GoDefinitionBatchOperation {
        analyzer,
        selected_snapshot: None,
        request: None,
        file: None,
        open_reads: None,
        disabled: false,
        #[cfg(test)]
        opened_operations: 0,
    })
}

impl<'a> GoDefinitionBatchOperation<'a> {
    fn resolve(
        &mut self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    ) -> Option<BoxedNativeDefinition> {
        let analyzer = self.analyzer;
        let previous = self.open_reads.take();
        let (result, reads) =
            brokk_bifrost_analysis::analyzer::usages::common::capture_mutable_memo_reads(
                brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::GoDefinition,
                analyzer,
                self,
                previous.as_ref(),
                |operation| {
                    operation.request = None;
                    operation.file = None;
                    operation.open_reads = None;
                    operation.selected_snapshot = None;
                    operation.disabled = false;
                },
                |operation| operation.resolve_with_memo(query),
            );
        if self.request.is_some() {
            self.open_reads = reads;
        }
        result
    }

    fn resolve_with_memo(
        &mut self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    ) -> Option<BoxedNativeDefinition> {
        let _model_scope = if let Some(snapshot) = &self.selected_snapshot {
            AnalyzerQueryScope::with_compatible_semantic_model_input(
                self.analyzer,
                snapshot.clone(),
            )
        } else {
            let scope = AnalyzerQueryScope::pin_selected_model_snapshot(self.analyzer);
            if scope.is_ok() {
                self.selected_snapshot = Some(SemanticModelInput::capture(self.analyzer));
            }
            scope
        };
        let _model_scope = match _model_scope {
            Ok(scope) => scope,
            Err(_) => {
                return Some(unavailable_go_definition_open_boxed(
                    query,
                    "native_stale",
                    "Go batch request conflicts with the outer model selection".into(),
                ));
            }
        };
        if let std::ops::ControlFlow::Break(early) = self.open_request(query) {
            return early;
        }
        let request = self.request.as_mut().expect("Go batch request opened");
        // Only completed candidate artifacts survive across sites. The owner
        // frontier charge belongs to this site's independent budget.
        request.begin_receiver_query(query.file);
        let result = resolve_definition_boxed(request, query);
        let release = !matches!(&*result, BoundedResolution::Complete { value, .. } if !value.outcome.diagnostics.iter().any(|diagnostic| brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure(&diagnostic.kind)));
        if release {
            self.request = None;
            self.open_reads = None;
        }
        Some(result)
    }

    /// Open the file's native request when none is retained. `Break` carries
    /// the answer for a site that cannot use one. This frame returns before
    /// the resolution runs, so its by-value results never share a frame with
    /// the deep resolver call.
    fn open_request(
        &mut self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    ) -> std::ops::ControlFlow<Option<BoxedNativeDefinition>> {
        use std::ops::ControlFlow::Break;
        if self.disabled {
            return Break(None);
        }
        if self.file.as_ref().is_some_and(|file| file != query.file) {
            self.request = None;
            self.open_reads = None;
        }
        if self.request.is_none() {
            let Some(go) = resolve_analyzer::<GoAnalyzer>(self.analyzer) else {
                return Break(None);
            };
            let cancellation = query.cancellation.cloned().unwrap_or_default();
            let opened =
                crate::analyzer::go::native_points::GoNativePointRequest::open_forward_for_file(
                    go,
                    query.file,
                    self.analyzer.semantic_model_overlay_read().published(),
                    &cancellation,
                );
            let opened = brokk_bifrost_analysis::analyzer::usages::common::memo_store_result(
                self.analyzer,
                opened,
            );
            match opened {
                Ok(crate::analyzer::go::native_points::GoNativePointRequestOpen::Ready(
                    request,
                )) => {
                    #[cfg(test)]
                    {
                        self.opened_operations += 1;
                    }
                    self.request = Some(request);
                    self.file = Some(query.file.clone());
                }
                Ok(crate::analyzer::go::native_points::GoNativePointRequestOpen::Unavailable {
                    kind,
                    message,
                }) => {
                    self.disabled = true;
                    return Break(Some(unavailable_go_definition_open_boxed(
                        query, kind, message,
                    )));
                }
                Ok(crate::analyzer::go::native_points::GoNativePointRequestOpen::Cancelled) => {
                    return Break(Some(Box::new(BoundedResolution::Cancelled {
                        work: Default::default(),
                    })));
                }
                Err(error) => {
                    self.disabled = true;
                    return Break(Some(unavailable_go_definition_open_boxed(
                        query,
                        "native_store_error",
                        error.to_string(),
                    )));
                }
            }
        }
        std::ops::ControlFlow::Continue(())
    }
}

fn unavailable_go_definition_open_boxed(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    kind: &'static str,
    message: String,
) -> BoxedNativeDefinition {
    Box::new(
        crate::analyzer::go::native_points::unavailable_go_definition_open(query, kind, message),
    )
}

/// Boxing here, rather than in `resolve_with_memo`, leaves the large result
/// out of the memo-capture frames above the resolver.
fn resolve_definition_boxed(
    request: &mut crate::analyzer::go::native_points::GoNativePointRequest<'_>,
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
) -> BoxedNativeDefinition {
    Box::new(request.resolve_definition_with_evidence(query))
}

impl<'a> DefinitionBatchResolver<'a> for GoDefinitionBatchOperation<'a> {
    // Pooled readers remain reusable across independent store reads.
    fn release_before_store_read(&mut self) {}

    fn resolve_definition_dispatch(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        _token: QueryToken<'_>,
        _context: &mut DefinitionBatchContext<'a, '_>,
        request: &DefinitionLookupRequest,
        source: &Arc<str>,
        tree: &Option<Tree>,
        site: &ResolvedReferenceSite,
        _operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
        cancellation: Option<&CancellationToken>,
        go_session: Option<&ResolutionSession>,
        _request_index: Option<usize>,
    ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
        let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer,
            file: &request.file,
            source,
            tree: tree.as_ref(),
            site,
            budget: if go_session.is_some() {
                ReceiverAnalysisBudget::default()
            } else {
                brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET
            },
            cancellation,
        };
        let native = self.resolve(query).unwrap_or_else(|| {
            Box::new(
                crate::analyzer::go::native_points::resolve_go_definition_with_evidence_bounded(
                    query,
                    || {},
                ),
            )
        });
        std::ops::ControlFlow::Continue(
            brokk_bifrost_analysis::analyzer::usages::get_definition::definition_resolution_from_bounded(
                crate::analyzer::go::native_points::map_go_definition_evidence(*native), Language::Go,
            brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver::definition_authority(&crate::analyzer::go::native_points::GoNativeRolloutPoints),
            ),
        )
    }
}

pub(crate) fn resolve_definition_call_target_batch(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: Option<&CancellationToken>,
    reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
) -> Vec<CallTargetLookupOutcome> {
    let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
        Ok(scope) => scope,
        Err(_) => {
            reuse.join_in(crate::analyzer::go::execution_dependent(analyzer));
            return Vec::new();
        }
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    context.sources.insert(file.clone(), Ok(source));
    debug_assert!(
        requests.iter().all(|request| request.file == file),
        "one call-target source batch must contain requests for that source file"
    );
    record_definition_batch_probe_reads(analyzer, &mut context, &requests);
    let mut definition_batch = definition_batch_resolver(analyzer);

    let effective_cancellation = go_operation_cancellation(analyzer, cancellation);
    let cancellation = effective_cancellation.as_ref();
    requests
        .into_iter()
        .map(|request| {
            let session =
                ResolutionSession::bounded(ReceiverAnalysisBudget::default(), cancellation);
            let resolution = resolve_one_with_evidence(
                analyzer,
                token,
                &mut context,
                request,
                None,
                cancellation,
                Some(&session),
                Some(definition_batch.as_mut()),
            );
            let (resolution, truncated) = match session.finish(()) {
                BoundedResolution::Complete { .. } => (resolution, false),
                BoundedResolution::Exceeded { limit, .. } => (
                    exceeded_budget(
                        limit,
                        format!(
                            "Go call-target resolution exceeded its {} budget",
                            limit.as_str()
                        ),
                    )
                    .into(),
                    true,
                ),
                BoundedResolution::Cancelled { .. } => (
                    cancelled("Go call-target resolution was cancelled").into(),
                    false,
                ),
                BoundedResolution::Unavailable { reason, .. } => {
                    let mut resolution = resolution;
                    resolution.outcome.status = brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Unavailable;
                    resolution.outcome.diagnostics.push(brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupDiagnostic {
                        claim: None,
                        kind: "native_input_unavailable".into(),
                        message: reason.into(),
                    });
                    (resolution, false)
                }
            };
            CallTargetLookupOutcome {
                truncated,
                ..CallTargetLookupOutcome::from_resolution(resolution)
            }
        })
        .collect()
}

#[cfg(test)]
mod bounded_tests {

    use crate::analyzer::usages::get_definition::go::*;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::Range;

    use brokk_bifrost_core::path_utils::rel_path_string;

    use brokk_bifrost_analysis::analyzer::FactSubject;
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;

    fn prepare_fixture(fixture: &AnalyzerFixture) {
        let token = CancellationToken::new();
        let outcome = fixture
            .analyzer
            .analyzer()
            .ensure_resolution_for_tool(&token, &token)
            .unwrap();
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
    }

    #[test]
    #[hardwon(
        "#17042: an unreadable selected vendor listing cannot certify a qualified target or arity"
    )]
    fn historical_unreadable_vendor_listing_keeps_qualified_proofs_open() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, ProjectBuildAuthority, ProjectFileSnapshot,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use std::collections::BTreeSet;
        use std::path::{Path, PathBuf};
        struct Historical(FileSetProject);
        impl Project for Historical {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                // The wrapped file set stands for a complete historical listing.
                Ok(
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        std::sync::Arc::new(self.all_files()?),
                        std::sync::Arc::default(),
                    ),
                )
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                if file.rel_path() == Path::new("vendorblocked/vendor/modules.txt") {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "fixture vendor listing denied",
                    ));
                }
                std::fs::read(file.abs_path()).map(ProjectFileSnapshot::disk)
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempfile::tempdir().unwrap();
        let source = "package main\nimport \"example.test/dep\"\nfunc Run() { sink(dep.F()) }\n";
        let fixtures = [
            ("vendorblocked/go.mod", "module example.test/app\ngo 1.23\n"),
            ("vendorblocked/main.go", source),
            (
                "vendorblocked/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "vendorblocked/vendor/example.test/dep/dep.go",
                "package dep\nfunc F() (int, error) { return 0, nil }\n",
            ),
        ];
        for (path, contents) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let project = Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        );
        let go = GoAnalyzer::new(Arc::new(project));
        let file = ProjectFile::new(repo.path(), "vendorblocked/main.go");
        let target = ProjectFile::new(repo.path(), "vendorblocked/vendor/example.test/dep/dep.go");
        let route = go
            .historical_import_route(&file, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert!(
            route.representatives.contains(&target),
            "source candidate remains available"
        );
        // The selected unreadable configuration excludes this source from
        // analyzed files. Direct import reads can still reparse the file;
        // bounded resolution uses the limited selected-fact path.
        assert!(!go.get_analyzed_files().contains(&file));
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let provider = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
        let scope = AnalyzerQueryScope::new(&go);
        let tree = parse_go_tree(source).unwrap();
        let start = source.find("dep.F()").unwrap();
        let call = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + "dep.F()".len())
            .unwrap();
        assert_eq!(
            go_call_result_count(&provider, scope.token(), &go, &file, source, call),
            None
        );
        let site = site_for(&file, source, "dep.F()", "F");
        let result = crate::analyzer::go::native_points::resolve_go_definition_bounded(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &go,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        );
        match result {
            BoundedResolution::Complete { value, .. } => assert_ne!(
                value.status,
                DefinitionLookupStatus::Resolved,
                "uncertain listing cannot certify a selected definition: {value:?}"
            ),
            BoundedResolution::Unavailable { .. } => {}
            other => panic!("bounded qualified lookup did not finish: {other:?}"),
        }
        drop(scope);

        // A readable but nonconfirming listing allows publication while still
        // leaving the vendor route and exact qualified proof incomplete.
        let partial_repo = tempfile::tempdir().unwrap();
        let partial_fixtures = [
            ("go.mod", "module example.test/app\ngo 1.23\n"),
            ("main.go", source),
            (
                "vendor/modules.txt",
                "# example.test/other v1.0.0\nexample.test/other\n",
            ),
            (
                "vendor/example.test/dep/dep.go",
                "package dep\nfunc F() (int, error) { return 0, nil }\n",
            ),
        ];
        for (path, contents) in partial_fixtures {
            let path = partial_repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let partial_go = GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(
                partial_repo.path(),
                partial_fixtures.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        )));
        let partial_file = ProjectFile::new(partial_repo.path(), "main.go");
        let partial_target =
            ProjectFile::new(partial_repo.path(), "vendor/example.test/dep/dep.go");
        assert!(partial_go.get_analyzed_files().contains(&partial_file));
        let partial_route = partial_go
            .historical_import_route(&partial_file, "example.test/dep")
            .unwrap();
        assert!(partial_route.uncertain);
        assert!(partial_route.representatives.contains(&partial_target));
        let partial_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let partial_provider =
            AnalyzerGoDefinitionProvider::bounded(&partial_go, &partial_session, None);
        let partial_scope = AnalyzerQueryScope::new(&partial_go);
        let partial_namespaces = go_definition_import_namespaces(
            &partial_provider,
            partial_scope.token(),
            &partial_go,
            &partial_file,
        );
        assert!(partial_namespaces.imports_incomplete);
        assert!(
            go_import_paths(
                &partial_provider,
                partial_scope.token(),
                &partial_go,
                &partial_file
            )
            .is_none()
        );
        assert_eq!(
            go_call_result_count(
                &partial_provider,
                partial_scope.token(),
                &partial_go,
                &partial_file,
                source,
                call
            ),
            None
        );
        let partial_site = site_for(&partial_file, source, "dep.F()", "F");
        let partial_result = crate::analyzer::go::native_points::resolve_go_definition_bounded(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &partial_go,
                file: &partial_file,
                source,
                tree: Some(&tree),
                site: &partial_site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        );
        match partial_result {
            BoundedResolution::Complete { value, .. } => {
                assert_ne!(value.status, DefinitionLookupStatus::Resolved, "{value:?}");
                assert!(value.definitions.is_empty(), "{value:?}");
            }
            BoundedResolution::Unavailable { .. } => {}
            other => panic!("partial qualified lookup did not finish: {other:?}"),
        }
    }

    #[test]
    #[hardwon(
        "#17042: unresolved historical aliases cannot prove predeclared error or reference-free int"
    )]
    fn historical_unresolved_aliases_keep_error_and_primitive_proofs_open() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, ProjectBuildAuthority, ProjectFileSnapshot,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use std::collections::BTreeSet;
        use std::path::{Path, PathBuf};
        struct Historical(FileSetProject);
        impl Project for Historical {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                // The wrapped file set stands for a complete historical listing.
                Ok(
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        std::sync::Arc::new(self.all_files()?),
                        std::sync::Arc::default(),
                    ),
                )
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                std::fs::read(file.abs_path()).map(ProjectFileSnapshot::disk)
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempfile::tempdir().unwrap();
        let source = "package main\nimport error \"example.test/err\"\nimport int \"example.test/number\"\nfunc Run(v int) error { return nil }\n";
        std::fs::write(repo.path().join("main.go"), source).unwrap();
        std::fs::create_dir_all(repo.path().join("other")).unwrap();
        std::fs::write(repo.path().join("other/other.go"), "package other\n").unwrap();
        let project = Historical(
            FileSetProject::new(
                repo.path(),
                [PathBuf::from("main.go"), PathBuf::from("other/other.go")],
            )
            .with_missing_revision_build_authority(),
        );
        let go = GoAnalyzer::new(Arc::new(project));
        let file = ProjectFile::new(repo.path(), "main.go");
        let scope = AnalyzerQueryScope::new(&go);
        let namespaces = go.definition_import_namespaces(scope.token(), &file);
        assert!(namespaces.imports_incomplete);
        assert!(
            namespaces.unavailable_targets.is_empty(),
            "this regression exercises the no-witness path"
        );
        assert!(!namespaces.aliases.contains_key("error"));
        assert!(!namespaces.aliases.contains_key("int"));
        let target = go
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.source() == &file && unit.identifier() == "Run")
            .unwrap();
        assert!(
            go.signature_metadata(&target)
                .iter()
                .any(|signature| signature.result_type_identity(0).is_some())
        );
        assert!(crate::analyzer::go_native_error_result_obligation(&go, &target, 0).is_none());
        assert_eq!(
            parameter_is_reference_free_at_ordinal(&go, &file, source, &target, 0),
            None
        );
        let tree = parse_go_tree(source).unwrap();
        let start = source.find("v int").unwrap() + 2;
        let type_node = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + 3)
            .unwrap();
        assert_eq!(
            crate::analyzer::go::type_identity_proof::go_predeclared_type_name_is_exact(
                &go,
                &file,
                source,
                tree.root_node(),
                type_node,
                "int"
            ),
            None
        );
        let control_source = "package main\nfunc Run(v int) error { return nil }\n";
        let control =
            AnalyzerFixture::new_for_language(Language::Go, &[("main.go", control_source)]);
        let control_go = resolve_analyzer::<GoAnalyzer>(control.analyzer.analyzer()).unwrap();
        let control_file = ProjectFile::new(control.project_root(), "main.go");
        let control_target = control_go
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.source() == &control_file && unit.identifier() == "Run")
            .unwrap();
        assert!(
            crate::analyzer::go_native_error_result_obligation(control_go, &control_target, 0)
                .is_some()
        );
        assert_eq!(
            parameter_is_reference_free_at_ordinal(
                control_go,
                &control_file,
                control_source,
                &control_target,
                0
            ),
            Some(true)
        );
    }

    #[test]
    #[hardwon("#17042: historical relative-dot calls use routed package identity")]
    fn historical_package_member_lookup_excludes_colliding_directory() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, ProjectBuildAuthority, ProjectFileSnapshot,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use std::collections::BTreeSet;
        use std::path::{Path, PathBuf};
        struct Historical(FileSetProject);
        impl Project for Historical {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                // The wrapped file set stands for a complete historical listing.
                Ok(
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        std::sync::Arc::new(self.all_files()?),
                        std::sync::Arc::default(),
                    ),
                )
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                std::fs::read(file.abs_path()).map(ProjectFileSnapshot::disk)
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempfile::tempdir().unwrap();
        let files = [
            (
                "main.go",
                "package main\nimport \"example.test/dep\"\nimport odd \"example.test/odd\"\nfunc Local() {}\nfunc Run() { dep.Foo(); Local(); Missing() }\n",
            ),
            ("nested/go.mod", "module example.test/dep\n"),
            ("nested/dep.go", "package dep\nfunc Confirmed() {}\n"),
            ("nested/other.go", "package other\nfunc Impostor() {}\n"),
            ("odd/go.mod", "module example.test/odd\n"),
            ("odd/foo.go", "package foo_test\nfunc Normal() {}\n"),
            ("odd/foo_test.go", "package foo_test\nfunc FromTest() {}\n"),
            (
                "odd/another_test.go",
                "package foo_test\nfunc PeerTest() {}\n",
            ),
            ("regular/normal.go", "package common\nfunc Regular() {}\n"),
            (
                "regular/helpers_test.go",
                "package common\nfunc TestOnly() {}\n",
            ),
            (
                "cmd/caller.go",
                "package main\nimport . \"./dep\"\nfunc Caller() { Relative() }\n",
            ),
            ("cmd/dep/dep.go", "package dep\nfunc Relative() {}\n"),
            (
                "arity/main.go",
                "package main\nimport \"./internal/lib\"\nfunc run() { sink(actual.Pair()); sink(lib.Pair()) }\n",
            ),
            (
                "arity/blocked.go",
                "package main\nimport blocked \"../private/internal/lib\"\nfunc blockedCall() { sink(blocked.Pair()) }\n",
            ),
            (
                "arity/parent.go",
                "package main\nimport parent \"../parentdep\"\nfunc parentCall() { sink(parent.Pair()) }\n",
            ),
            (
                "parentdep/dep.go",
                "package parent\nfunc Pair() (int, error) { return 0, nil }\n",
            ),
            (
                "arity/internal/lib/lib.go",
                "package actual\nfunc Pair() (int, error) { return 0, nil }\n",
            ),
            (
                "private/internal/lib/lib.go",
                "package blocked\nfunc Pair() (int, error) { return 0, nil }\n",
            ),
            ("variant/go.mod", "module example.test/variant\n"),
            (
                "variant/a_linux.go",
                "//go:build linux\n\npackage alpha\nfunc Selected() {}\n",
            ),
            (
                "variant/b_windows.go",
                "//go:build windows\n\npackage beta\nfunc Other() {}\n",
            ),
            (
                "variantcaller.go",
                "package main\nimport . \"example.test/variant\"\nfunc VariantCaller() { Selected() }\n",
            ),
            (
                "variantqualified.go",
                "package main\nimport dep \"example.test/variant\"\nfunc VariantQualified() { sink(dep.Selected()) }\n",
            ),
            (
                "vendor/example.test/solid/solid.go",
                "package solid\nfunc Stable() {}\n",
            ),
            (
                "vendor/example.test/solid/external_test.go",
                "package solid_test\nfunc Separate() {}\n",
            ),
            (
                "solidcaller.go",
                "package main\nimport . \"example.test/solid\"\nfunc SolidCaller() { Stable() }\n",
            ),
            (
                "no_dot.go",
                "package main\nimport . \"example.test/unselected\"\nfunc LocalOnly() {}\nfunc localHidden() {}\nfunc RunNoDot() { LocalOnly(); localHidden() }\n",
            ),
            ("example.test/dep/dep.go", "package dep\nfunc Foo() {}\n"),
            (
                "dot.go",
                "package main\nimport . \"example.test/vendor_dep\"\nfunc private() {}\nfunc Dot() { VendorCall(); private() }\nfunc Value() { f := VendorCall; _ = f }\nfunc Shadow() { VendorCall := func() {}; f := VendorCall; _ = f }\n",
            ),
            (
                "vendor/example.test/vendor_dep/dep.go",
                "package dep\nfunc VendorCall() {}\nfunc private() {}\n",
            ),
            (
                "collision/go.mod",
                "module vendor/example.test/vendor_dep\n",
            ),
            ("collision/dep.go", "package dep\nfunc VendorCall() {}\n"),
        ];
        for (path, source) in files {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let project = Historical(
            FileSetProject::new(repo.path(), files.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        );
        let go = GoAnalyzer::new(Arc::new(project));
        let source = ProjectFile::new(repo.path(), "main.go");
        let confirmed = ProjectFile::new(repo.path(), "nested/dep.go");
        let fallback = ProjectFile::new(repo.path(), "example.test/dep/dep.go");
        let support = AnalyzerGoDefinitionProvider::new(&go, None);
        // Source listing completeness does not establish historical build
        // metadata authority for the selected projection.
        assert!(go.workspace_package_inventory_complete());
        assert!(!go.workspace_path_index().is_complete());
        assert!(!support.workspace_package_inventory_complete());
        let source_text = files[0].1;
        let tree = parse_go_tree(source_text).expect("Go tree");
        let site = site_for(&source, source_text, "dep.Foo()", "dep");
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let selected = brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespace {
            import_start_byte: 0,
            import_end_byte: 0,
            provider: brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespaceProvider::UnindexedExternal { provider_path: "example.test/missing".into() },
        };
        assert!(
            go_selected_import_namespace_resolution(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &source,
                    source: source_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                &session,
                selected
            )
            .is_none()
        );
        for (expression, focus, expected) in
            [("Local()", "Local", true), ("Missing()", "Missing", false)]
        {
            let site = site_for(&source, source_text, expression, focus);
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let result = go_native_workspace_unqualified_call_resolution(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &source,
                    source: source_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                &session,
            );
            let finished = session.finish(result);
            let BoundedResolution::Complete { value: result, .. } = finished else {
                panic!("historical query must finish: {finished:?}");
            };
            if expected {
                let outcome = result.expect("same-directory selected declaration resolves");
                assert_eq!(outcome.status, DefinitionLookupStatus::Resolved);
                assert!(
                    outcome
                        .definitions
                        .iter()
                        .any(|unit| unit.source() == &source && unit.identifier() == "Local")
                );
            } else {
                assert!(
                    result.is_none(),
                    "missing historical metadata cannot prove absence"
                );
            }
        }
        assert_eq!(
            go.workspace_path_index()
                .canonical_package_name(&fallback, "dep"),
            "example.test/dep"
        );
        assert!(
            go_package_member_candidates(&support, "example.test/dep", "Foo")
                .iter()
                .any(|unit| unit.source() == &fallback)
        );
        let scope = AnalyzerQueryScope::new(&go);
        let routes = go_candidate_import_routes(&support, scope.token(), &go, &source).unwrap();
        let route = routes.iter().find(|route| route.local == "dep").unwrap();
        assert!(go_routed_package_member_candidates(&support, &go, route, "Foo").is_empty());
        let confirmed_candidates =
            go_routed_package_member_candidates(&support, &go, route, "Confirmed");
        assert!(
            route.unavailable,
            "different importable clauses make the route uncertain"
        );
        assert!(confirmed_candidates.is_empty());
        let local =
            go_local_package_member_candidates(&support, &go, &fallback, "example.test/dep", "Foo");
        assert!(local.iter().any(|unit| unit.source() == &fallback));
        assert!(go_routed_package_member_candidates(&support, &go, route, "Impostor").is_empty());
        assert!(
            go_local_package_member_candidates(
                &support,
                &go,
                &confirmed,
                "example.test/dep",
                "Impostor"
            )
            .is_empty()
        );
        let other = ProjectFile::new(repo.path(), "nested/other.go");
        assert!(
            go_local_package_member_candidates(
                &support,
                &go,
                &other,
                "example.test/dep",
                "Impostor"
            )
            .iter()
            .any(|unit| unit.source() == &other)
        );
        let normal = ProjectFile::new(repo.path(), "odd/foo.go");
        let test = ProjectFile::new(repo.path(), "odd/foo_test.go");
        assert!(
            go_local_package_member_candidates(
                &support,
                &go,
                &normal,
                "example.test/odd",
                "FromTest"
            )
            .is_empty(),
            "an ordinary file cannot see same-clause test declarations"
        );
        assert!(
            go_local_package_member_candidates(
                &support,
                &go,
                &test,
                "example.test/odd_test",
                "Normal"
            )
            .iter()
            .any(|unit| unit.source() == &normal)
        );
        let peer_test = ProjectFile::new(repo.path(), "odd/another_test.go");
        assert!(
            go_local_package_member_candidates(
                &support,
                &go,
                &test,
                "example.test/odd_test",
                "PeerTest"
            )
            .iter()
            .any(|unit| unit.source() == &peer_test)
        );
        let regular = ProjectFile::new(repo.path(), "regular/normal.go");
        let regular_test = ProjectFile::new(repo.path(), "regular/helpers_test.go");
        assert!(
            go_local_package_member_candidates(&support, &go, &regular, "regular", "TestOnly")
                .is_empty()
        );
        assert!(
            go_local_package_member_candidates(&support, &go, &regular_test, "regular", "TestOnly")
                .iter()
                .any(|unit| unit.source() == &regular_test)
        );
        assert!(
            go_local_package_member_candidates(&support, &go, &regular_test, "regular", "Regular")
                .iter()
                .any(|unit| unit.source() == &regular)
        );
        let odd_route = routes.iter().find(|route| route.local == "odd").unwrap();
        assert!(
            odd_route.unavailable,
            "an indeterminate competing directory keeps the module route open"
        );
        assert!(
            go_routed_package_member_candidates(&support, &go, odd_route, "FromTest").is_empty()
        );
        let isolated = tempfile::tempdir().unwrap();
        let isolated_files = [
            (
                "main.go",
                "package main\nimport . \"example.test/odd\"\nfunc Run() { FromTest(); Normal() }\n",
            ),
            ("odd/go.mod", "module example.test/odd\n"),
            ("odd/foo.go", "package foo_test\nfunc Normal() {}\n"),
            ("odd/foo_test.go", "package foo_test\nfunc FromTest() {}\n"),
            ("go.mod", "module example.test/caller\ngo 1.23\n"),
            (
                "vendor/modules.txt",
                "# example.test/other v1.0.0\nexample.test/other\n",
            ),
        ];
        for (path, contents) in isolated_files {
            let path = isolated.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let isolated_project = Historical(
            FileSetProject::new(
                isolated.path(),
                isolated_files.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        );
        let isolated_go = GoAnalyzer::new(Arc::new(isolated_project));
        crate::analyzer::go::prepare_go_for_test(&isolated_go);
        let isolated_source = ProjectFile::new(isolated.path(), "main.go");
        let isolated_target = ProjectFile::new(isolated.path(), "odd/foo_test.go");
        let isolated_support = AnalyzerGoDefinitionProvider::new(&isolated_go, None);
        let isolated_scope = AnalyzerQueryScope::new(&isolated_go);
        let isolated_routes = go_candidate_import_routes(
            &isolated_support,
            isolated_scope.token(),
            &isolated_go,
            &isolated_source,
        )
        .unwrap();
        let isolated_route = isolated_routes
            .iter()
            .find(|route| route.local == ".")
            .unwrap();
        assert!(!isolated_route.unavailable);
        assert!(
            go_routed_package_member_candidates(
                &isolated_support,
                &isolated_go,
                isolated_route,
                "FromTest"
            )
            .is_empty()
        );
        let ordinary = ProjectFile::new(isolated.path(), "odd/foo.go");
        assert!(
            go_routed_package_member_candidates(
                &isolated_support,
                &isolated_go,
                isolated_route,
                "Normal"
            )
            .iter()
            .any(|unit| unit.source() == &ordinary)
        );
        assert!(
            go_local_package_member_candidates(
                &isolated_support,
                &isolated_go,
                &ordinary,
                "example.test/odd",
                "FromTest"
            )
            .is_empty()
        );
        assert!(
            go_local_package_member_candidates(
                &isolated_support,
                &isolated_go,
                &isolated_target,
                "example.test/odd_test",
                "Normal"
            )
            .iter()
            .any(|unit| unit.source() == &ordinary)
        );
        let isolated_text = isolated_files[0].1;
        let isolated_tree = parse_go_tree(isolated_text).unwrap();
        for (name, expected) in [("FromTest", false), ("Normal", true)] {
            let expression = format!("{name}()");
            let site = site_for(&isolated_source, isolated_text, &expression, name);
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let result = go_native_workspace_unqualified_call_resolution(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &isolated_go,
                    file: &isolated_source,
                    source: isolated_text,
                    tree: Some(&isolated_tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                &session,
            );
            let finished = session.finish(result);
            let BoundedResolution::Complete { value: result, .. } = finished else {
                panic!("query did not finish: {finished:?}");
            };
            if expected {
                let outcome = result.expect("ordinary imported function resolves");
                assert_eq!(outcome.status, DefinitionLookupStatus::Resolved);
                assert!(
                    outcome
                        .definitions
                        .iter()
                        .any(|unit| unit.source() == &ordinary)
                );
            } else {
                assert!(
                    result.is_none(),
                    "imported test-only function cannot be exact"
                );
            }
        }
        let positive_site = site_for(&isolated_source, isolated_text, "Normal()", "Normal");
        let positive = crate::analyzer::go::native_points::resolve_go_definition_bounded(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &isolated_go,
                file: &isolated_source,
                source: isolated_text,
                tree: Some(&isolated_tree),
                site: &positive_site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        );
        let BoundedResolution::Complete { value, .. } = positive else {
            panic!("confirmed module lookup did not finish: {positive:?}");
        };
        assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:?}");
        assert!(
            value
                .definitions
                .iter()
                .any(|unit| unit.source() == &ordinary)
        );
        {
            // Without the selected listing, an omitted vendor package can
            // precede the observed module even when its declaration is unique.
            let omitted_repo = tempfile::tempdir().unwrap();
            for (path, contents) in isolated_files {
                if path == "vendor/modules.txt" {
                    continue;
                }
                let path = omitted_repo.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, contents).unwrap();
            }
            let omitted_go = GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(
                    omitted_repo.path(),
                    isolated_files
                        .iter()
                        .filter(|(path, _)| *path != "vendor/modules.txt")
                        .map(|(path, _)| PathBuf::from(*path)),
                )
                .with_missing_revision_build_authority(),
            )));
            let file = ProjectFile::new(omitted_repo.path(), "main.go");
            let target = ProjectFile::new(omitted_repo.path(), "odd/foo.go");
            let route = omitted_go
                .historical_import_route(&file, "example.test/odd")
                .unwrap();
            assert!(route.uncertain);
            assert!(route.representatives.contains(&target));
            let tree = parse_go_tree(isolated_text).unwrap();
            let site = site_for(&file, isolated_text, "Normal()", "Normal");
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            assert!(
                go_native_workspace_unqualified_call_resolution(
                    brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                        analyzer: &omitted_go,
                        file: &file,
                        source: isolated_text,
                        tree: Some(&tree),
                        site: &site,
                        budget: ReceiverAnalysisBudget::default(),
                        cancellation: None,
                    },
                    &session,
                )
                .is_none()
            );
            let answer = crate::analyzer::go::native_points::resolve_go_definition_bounded(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &omitted_go,
                    file: &file,
                    source: isolated_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            );
            match answer {
                BoundedResolution::Complete { value, .. } => {
                    assert_ne!(value.status, DefinitionLookupStatus::Resolved, "{value:?}");
                }
                BoundedResolution::Unavailable { .. } => {}
                other => panic!("omitted vendor lookup did not finish: {other:?}"),
            }
        }
        // Two confirmed roots for the same module path remain an open route,
        // even if only one supplies the requested member.
        let two_root_repo = tempfile::tempdir().unwrap();
        let two_root_files = [
            ("go.mod", "module example.test/caller\n"),
            (
                "dot.go",
                "package main\nimport . \"example.test/shared\"\nfunc Dot() { Unique() }\n",
            ),
            (
                "qualified.go",
                "package main\nimport dep \"example.test/shared\"\nfunc Qualified() { sink(dep.Unique()) }\n",
            ),
            ("one/go.mod", "module example.test/shared\n"),
            (
                "one/dep.go",
                "package dep\nfunc Unique() (int, error) { return 0, nil }\n",
            ),
            ("two/go.mod", "module example.test/shared\n"),
            ("two/dep.go", "package dep\nfunc Other() {}\n"),
        ];
        for (path, contents) in two_root_files {
            let path = two_root_repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let two_root_project = Historical(
            FileSetProject::new(
                two_root_repo.path(),
                two_root_files.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        );
        let two_root_go = GoAnalyzer::new(Arc::new(two_root_project));
        for (path, expression, qualified) in [
            ("dot.go", "Unique()", false),
            ("qualified.go", "dep.Unique()", true),
        ] {
            let file = ProjectFile::new(two_root_repo.path(), path);
            let source = two_root_files.iter().find(|(p, _)| *p == path).unwrap().1;
            let route = two_root_go
                .historical_import_route(&file, "example.test/shared")
                .unwrap();
            assert!(route.uncertain);
            assert_eq!(route.representatives.len(), 2);
            let tree = parse_go_tree(source).unwrap();
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let provider = AnalyzerGoDefinitionProvider::bounded(&two_root_go, &session, None);
            let scope = AnalyzerQueryScope::new(&two_root_go);
            let namespaces =
                go_definition_import_namespaces(&provider, scope.token(), &two_root_go, &file);
            assert!(namespaces.imports_incomplete);
            if qualified {
                assert!(!namespaces.aliases.contains_key("dep"));
                assert!(go_import_paths(&provider, scope.token(), &two_root_go, &file).is_none());
                let start = source.find(expression).unwrap();
                let call = tree
                    .root_node()
                    .named_descendant_for_byte_range(start, start + expression.len())
                    .unwrap();
                assert_eq!(
                    go_call_result_count(
                        &provider,
                        scope.token(),
                        &two_root_go,
                        &file,
                        source,
                        call
                    ),
                    None
                );
            } else {
                assert!(namespaces.dot_imports_incomplete);
                let site = site_for(&file, source, expression, "Unique");
                assert!(
                    go_native_workspace_unqualified_call_resolution(
                        brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                            analyzer: &two_root_go,
                            file: &file,
                            source,
                            tree: Some(&tree),
                            site: &site,
                            budget: ReceiverAnalysisBudget::default(),
                            cancellation: None
                        },
                        &session
                    )
                    .is_none()
                );
            }
        }
        // An unavailable unaliased import can bind a name unrelated to its
        // path basename, including the name of an explicit import.
        let alias_repo = tempfile::tempdir().unwrap();
        let alias_files = [
            (
                "main.go",
                "package main\nimport \"example.test/known\"\nimport \"example.test/missing\"\nimport explicit \"example.test/good\"\nfunc run() { sink(chosen.Pair()); sink(explicit.Pair()); sink(explicit.hidden()) }\n",
            ),
            (
                "vendor/example.test/known/known.go",
                "package chosen\nfunc Pair() (int, error) { return 0, nil }\n",
            ),
            (
                "vendor/example.test/good/good.go",
                "package good\nfunc Pair() (int, error) { return 0, nil }\nfunc hidden() (int, error) { return 0, nil }\n",
            ),
        ];
        for (path, contents) in alias_files {
            let path = alias_repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let alias_project = Historical(
            FileSetProject::new(
                alias_repo.path(),
                alias_files.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        );
        let alias_go = GoAnalyzer::new(Arc::new(alias_project));
        let alias_file = ProjectFile::new(alias_repo.path(), "main.go");
        let alias_source = alias_files[0].1;
        let alias_tree = parse_go_tree(alias_source).unwrap();
        for (expression, expected) in [
            ("chosen.Pair()", None),
            ("explicit.Pair()", None),
            ("explicit.hidden()", None),
        ] {
            let start = alias_source.find(expression).unwrap();
            let call = alias_tree
                .root_node()
                .named_descendant_for_byte_range(start, start + expression.len())
                .unwrap();
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let provider = AnalyzerGoDefinitionProvider::bounded(&alias_go, &session, None);
            let scope = AnalyzerQueryScope::new(&alias_go);
            let result = go_call_result_count(
                &provider,
                scope.token(),
                &alias_go,
                &alias_file,
                alias_source,
                call,
            );
            let finished = session.finish(result);
            assert!(
                matches!(finished, BoundedResolution::Complete { value, .. } if value == expected),
                "{expression}: {finished:?}"
            );
        }
        let explicit_repo = tempfile::tempdir().unwrap();
        for (path, contents) in alias_files {
            let path = explicit_repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let contents = contents.replace(
                "import \"example.test/missing\"\n",
                "import \"external.test/model\"\n",
            );
            std::fs::write(path, contents).unwrap();
        }
        // This selected package could belong to the modeled import if its
        // unavailable module metadata identified it as external.test/model.
        let candidate_path = explicit_repo.path().join("alternate/candidate.go");
        std::fs::create_dir_all(candidate_path.parent().unwrap()).unwrap();
        std::fs::write(&candidate_path, "package explicit\n").unwrap();
        let explicit_paths: Vec<_> = alias_files
            .iter()
            .map(|(path, _)| PathBuf::from(*path))
            .chain([PathBuf::from("alternate/candidate.go")])
            .collect();
        let explicit_project = Historical(
            FileSetProject::new(explicit_repo.path(), explicit_paths.clone())
                .with_missing_revision_build_authority(),
        );
        let explicit_go = GoAnalyzer::new(Arc::new(explicit_project));
        let explicit_file = ProjectFile::new(explicit_repo.path(), "main.go");
        let explicit_source = alias_source.replace(
            "import \"example.test/missing\"\n",
            "import \"external.test/model\"\n",
        );
        let explicit_tree = parse_go_tree(&explicit_source).unwrap();
        let start = explicit_source.find("explicit.Pair()").unwrap();
        let call = explicit_tree
            .root_node()
            .named_descendant_for_byte_range(start, start + "explicit.Pair()".len())
            .unwrap();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        struct ModeledName<'a>(AnalyzerGoDefinitionProvider<'a>);
        impl GoDefinitionProvider for ModeledName<'_> {
            fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
                self.0.fqn(fqn)
            }
            fn record_package_identity_unavailable(&self, file: &ProjectFile) {
                self.0.record_package_identity_unavailable(file);
            }
            fn workspace_package_status(&self, path: &str) -> GoWorkspacePackageStatus {
                self.0.workspace_package_status(path)
            }
            fn workspace_declaration_identities_authoritative(&self) -> bool {
                self.0.workspace_declaration_identities_authoritative()
            }
            fn workspace_package_inventory_complete(&self) -> bool {
                self.0.workspace_package_inventory_complete()
            }
            fn scope_step(&self) -> bool {
                self.0.scope_step()
            }
            fn session(&self) -> Option<&ResolutionSession> {
                self.0.session()
            }
            fn external_import_name(&self, path: &str) -> Option<String> {
                (path == "external.test/model").then(|| "modeled".to_owned())
            }
        }
        let provider = ModeledName(AnalyzerGoDefinitionProvider::bounded(
            &explicit_go,
            &session,
            None,
        ));
        let scope = AnalyzerQueryScope::new(&explicit_go);
        let routes =
            go_candidate_import_routes(&provider, scope.token(), &explicit_go, &explicit_file)
                .unwrap();
        let modeled = routes
            .iter()
            .find(|route| route.written == "external.test/model")
            .unwrap();
        assert!(modeled.targets.is_empty());
        assert_eq!(modeled.local, "modeled");
        assert!(modeled.unavailable);
        assert!(modeled.unknown_binding);
        assert!(!modeled.known_external_binding);
        let namespaces =
            go_definition_import_namespaces(&provider, scope.token(), &explicit_go, &explicit_file);
        assert!(namespaces.imports_incomplete);
        assert!(!namespaces.aliases.contains_key("modeled"));
        let result = go_call_result_count(
            &provider,
            scope.token(),
            &explicit_go,
            &explicit_file,
            &explicit_source,
            call,
        );
        let finished = session.finish(result);
        assert!(
            matches!(finished, BoundedResolution::Complete { value: None, .. }),
            "{finished:?}"
        );
        drop(scope);

        // With complete workspace authority the modeled external name still
        // binds its import independently of the unrelated explicit alias.
        let complete_go = GoAnalyzer::new(Arc::new(
            FileSetProject::from_listing(explicit_repo.path(), explicit_paths, vec![])
                .with_listing_certified(true),
        ));
        let complete_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let complete_provider = ModeledName(AnalyzerGoDefinitionProvider::bounded(
            &complete_go,
            &complete_session,
            None,
        ));
        let complete_scope = AnalyzerQueryScope::new(&complete_go);
        let complete_namespaces = go_definition_import_namespaces(
            &complete_provider,
            complete_scope.token(),
            &complete_go,
            &explicit_file,
        );
        assert!(!complete_namespaces.imports_incomplete);
        assert_eq!(
            complete_namespaces.aliases.get("modeled"),
            Some(&vec!["external.test/model".to_owned()])
        );
        drop(complete_scope);
        let build_repo = tempfile::tempdir().unwrap();
        let build_files = [
            (
                "cmd/main.go",
                "package main\nimport . \"./dep\"\nimport external \"external.test/unselected\"\nfunc Work() int { return 1 }\nfunc Stable() int { return 1 }\nfunc stable() int { return 1 }\nfunc Run() { Work(); Dot(); Stable(); stable(); sink(Work()); sink(Dot()) }\n",
            ),
            (
                "cmd/feature_windows.go",
                "package main\nfunc Work() int { return 2 }\n",
            ),
            (
                "cmd/dep/normal.go",
                "package dep\nfunc Dot() int { return 1 }\n",
            ),
            (
                "cmd/dep/feature_windows.go",
                "package dep\nfunc Dot() int { return 2 }\n",
            ),
        ];
        for (path, contents) in build_files {
            let path = build_repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let build_project = Historical(
            FileSetProject::new(
                build_repo.path(),
                build_files.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        );
        let build_go = GoAnalyzer::new(Arc::new(build_project));
        let build_file = ProjectFile::new(build_repo.path(), "cmd/main.go");
        let build_source = build_files[0].1;
        let build_tree = parse_go_tree(build_source).unwrap();
        let shared_route = build_go
            .historical_import_route(&build_file, "external.test/unselected")
            .unwrap();
        assert!(shared_route.uncertain);
        assert!(shared_route.unavailable.is_empty());
        let read_scope = AnalyzerQueryScope::capturing_read_incompleteness(&build_go);
        let namespace_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let namespace_provider =
            AnalyzerGoDefinitionProvider::bounded(&build_go, &namespace_session, None);
        let namespace_scope = AnalyzerQueryScope::new(&build_go);
        let namespace = go_definition_import_namespaces(
            &namespace_provider,
            namespace_scope.token(),
            &build_go,
            &build_file,
        );
        assert!(namespace.imports_incomplete);
        assert!(
            read_scope
                .captured_read_incompleteness()
                .iter()
                .any(|reason| matches!(
                    reason,
                    QueryReadIncomplete::SemanticEvidenceUnavailable(_)
                ))
        );
        drop(namespace_scope);
        drop(read_scope);
        assert!(matches!(
            namespace_session.finish(()),
            BoundedResolution::Complete { .. }
        ));
        for (name, positive) in [
            ("Work", false),
            ("Dot", false),
            ("Stable", false),
            ("stable", true),
        ] {
            let expression = format!("{name}()");
            let site = site_for(&build_file, build_source, &expression, name);
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let result = go_native_workspace_unqualified_call_resolution(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &build_go,
                    file: &build_file,
                    source: build_source,
                    tree: Some(&build_tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                &session,
            );
            if positive {
                assert_eq!(
                    result.expect("same-file function remains exact").status,
                    DefinitionLookupStatus::Resolved
                );
            } else {
                assert!(
                    result.is_none(),
                    "{name} must stay open when a sibling has unknown build admission"
                );
            }
        }
        for expression in ["Work()", "Dot()"] {
            let start = build_source.rfind(expression).unwrap();
            let call = build_tree
                .root_node()
                .named_descendant_for_byte_range(start, start + expression.len())
                .unwrap();
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let provider = AnalyzerGoDefinitionProvider::bounded(&build_go, &session, None);
            let scope = AnalyzerQueryScope::new(&build_go);
            assert_eq!(
                go_call_result_count(
                    &provider,
                    scope.token(),
                    &build_go,
                    &build_file,
                    build_source,
                    call
                ),
                None,
                "{expression}"
            );
        }
        let no_route = GoCandidateImportRoute {
            written: "example.test/missing".to_owned(),
            local: ".".to_owned(),
            unaliased: false,
            unaliased_basename: None,
            unknown_binding: false,
            known_external_binding: false,
            targets: Vec::new(),
            unavailable: false,
            unavailable_files: Vec::new(),
        };
        assert!(!no_route.usable_for_historical_dot_import());
        let mod_repo = tempfile::tempdir().unwrap();
        let mod_files = [
            ("mod/go.mod", "module example.test/mod\n"),
            (
                "mod/caller.go",
                "package main\nimport . \"./dep\"\nfunc Caller() { Refused() }\n",
            ),
            (
                "mod/qualified.go",
                "package main\nimport \"./dep\"\nfunc CallerQualified() { sink(dep.Refused()) }\n",
            ),
            (
                "mod/dep/dep.go",
                "package dep\nfunc Refused() (int, error) { return 0, nil }\n",
            ),
        ];
        for (path, source) in mod_files {
            let path = mod_repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let mod_project = Historical(
            FileSetProject::new(
                mod_repo.path(),
                mod_files.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        );
        let mod_go = GoAnalyzer::new(Arc::new(mod_project));
        assert!(
            !go.workspace_path_index()
                .historical_has_selected_module_manifest(&ProjectFile::new(
                    repo.path(),
                    "cmd/caller.go"
                ))
        );
        for path in ["mod/caller.go", "mod/dep/dep.go"] {
            assert!(
                mod_go
                    .workspace_path_index()
                    .historical_has_selected_module_manifest(&ProjectFile::new(
                        mod_repo.path(),
                        path
                    )),
                "{path}"
            );
        }

        for (path, expression, selector) in [
            ("mod/caller.go", "Refused()", false),
            ("mod/qualified.go", "dep.Refused()", true),
        ] {
            let file = ProjectFile::new(mod_repo.path(), path);
            let text = mod_files.iter().find(|(p, _)| *p == path).unwrap().1;
            let tree = parse_go_tree(text).unwrap();
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            if selector {
                let start = text.find(expression).unwrap();
                let call = tree
                    .root_node()
                    .named_descendant_for_byte_range(start, start + expression.len())
                    .unwrap();
                let provider = AnalyzerGoDefinitionProvider::bounded(&mod_go, &session, None);
                let scope = AnalyzerQueryScope::new(&mod_go);
                assert_eq!(
                    go_call_result_count(&provider, scope.token(), &mod_go, &file, text, call),
                    None
                );
            } else {
                let site = site_for(&file, text, expression, "Refused");
                assert!(
                    go_native_workspace_unqualified_call_resolution(
                        brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                            analyzer: &mod_go,
                            file: &file,
                            source: text,
                            tree: Some(&tree),
                            site: &site,
                            budget: ReceiverAnalysisBudget::default(),
                            cancellation: None
                        },
                        &session
                    )
                    .is_none()
                );
            }
        }
        let arity_file = ProjectFile::new(repo.path(), "arity/main.go");
        let arity_source = files
            .iter()
            .find(|(path, _)| *path == "arity/main.go")
            .unwrap()
            .1;
        let arity_tree = parse_go_tree(arity_source).unwrap();
        let binding_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let binding_provider = AnalyzerGoDefinitionProvider::bounded(&go, &binding_session, None);
        let binding_scope = AnalyzerQueryScope::new(&go);
        assert!(
            go_import_paths(&binding_provider, binding_scope.token(), &go, &arity_file).is_none()
        );
        for (expression, expected) in [("actual.Pair()", None), ("lib.Pair()", None)] {
            let start = arity_source.find(expression).unwrap();
            let call = arity_tree
                .root_node()
                .named_descendant_for_byte_range(start, start + expression.len())
                .unwrap();
            assert_eq!(call.kind(), "call_expression");
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let provider = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
            let scope = AnalyzerQueryScope::new(&go);
            let result = go_call_result_count(
                &provider,
                scope.token(),
                &go,
                &arity_file,
                arity_source,
                call,
            );
            let finished = session.finish(result);
            assert!(
                matches!(finished, BoundedResolution::Complete { value, .. } if value == expected),
                "{expression}: {finished:?}"
            );
        }
        {
            let file = ProjectFile::new(repo.path(), "arity/parent.go");
            let source = files
                .iter()
                .find(|(path, _)| *path == "arity/parent.go")
                .unwrap()
                .1;
            let target = ProjectFile::new(repo.path(), "parentdep/dep.go");
            let route = go.historical_import_route(&file, "../parentdep").unwrap();
            assert!(route.uncertain);
            assert!(route.representatives.contains(&target));
            let tree = parse_go_tree(source).unwrap();
            let start = source.find("parent.Pair()").unwrap();
            let call = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + "parent.Pair()".len())
                .unwrap();
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let provider = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
            let scope = AnalyzerQueryScope::new(&go);
            assert!(go_import_paths(&provider, scope.token(), &go, &file).is_none());
            assert!(
                go_call_result_count(&provider, scope.token(), &go, &file, source, call).is_none()
            );
        }
        {
            let file = ProjectFile::new(repo.path(), "arity/blocked.go");
            let source = files
                .iter()
                .find(|(path, _)| *path == "arity/blocked.go")
                .unwrap()
                .1;
            let tree = parse_go_tree(source).unwrap();
            let expression = "blocked.Pair()";
            let start = source.find(expression).unwrap();
            let call = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + expression.len())
                .unwrap();
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let provider = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
            let scope = AnalyzerQueryScope::new(&go);
            assert!(go_import_paths(&provider, scope.token(), &go, &file).is_none());
            assert!(
                go_call_result_count(&provider, scope.token(), &go, &file, source, call).is_none()
            );
        }
        for (path, expression, function, uncertain) in [
            ("variantcaller.go", "Selected()", "Selected", true),
            ("solidcaller.go", "Stable()", "Stable", true),
        ] {
            let file = ProjectFile::new(repo.path(), path);
            let source = files.iter().find(|(p, _)| *p == path).unwrap().1;
            let tree = parse_go_tree(source).unwrap();
            let site = site_for(&file, source, expression, function);
            let scope = AnalyzerQueryScope::new(&go);
            let route = go_candidate_import_routes(&support, scope.token(), &go, &file)
                .unwrap()
                .into_iter()
                .find(|route| route.local == ".")
                .unwrap();
            assert_eq!(route.unavailable, uncertain, "{path}");
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let answer = go_native_workspace_unqualified_call_resolution(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                &session,
            );
            let finished = session.finish(answer);
            let BoundedResolution::Complete { value: answer, .. } = finished else {
                panic!("query did not complete: {finished:?}");
            };
            assert!(answer.is_none(), "uncertain route cannot certify a target");
        }
        {
            // The caller's own module and its confirming vendor listing prove
            // this route; an external-test clause is a separate package.
            let owned_repo = tempfile::tempdir().unwrap();
            let owned_source = "package main\nimport . \"example.test/solid\"\nfunc Call() { Stable() }\nfunc Value() { f := Stable; _ = f }\n";
            let qualified_source = "package main\nimport dep \"example.test/solid\"\nfunc Qualified() { dep.Stable() }\n";
            let owned_files = [
                ("go.mod", "module example.test/app\ngo 1.23\n"),
                ("main.go", owned_source),
                ("qualified.go", qualified_source),
                (
                    "vendor/modules.txt",
                    "# example.test/solid v1.0.0\nexample.test/solid\n",
                ),
                (
                    "vendor/example.test/solid/solid.go",
                    "package solid\nfunc Stable() {}\n",
                ),
                (
                    "vendor/example.test/solid/external_test.go",
                    "package solid_test\nfunc Separate() {}\n",
                ),
            ];
            for (path, contents) in owned_files {
                let path = owned_repo.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, contents).unwrap();
            }
            let owned_go = GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(
                    owned_repo.path(),
                    owned_files.map(|(path, _)| PathBuf::from(path)),
                )
                .with_missing_revision_build_authority(),
            )));
            crate::analyzer::go::prepare_go_for_test(&owned_go);
            let owned_file = ProjectFile::new(owned_repo.path(), "main.go");
            let owned_target =
                ProjectFile::new(owned_repo.path(), "vendor/example.test/solid/solid.go");
            let route = owned_go
                .historical_import_route(&owned_file, "example.test/solid")
                .unwrap();
            assert!(!route.uncertain);
            assert!(route.representatives.contains(&owned_target));
            let tree = parse_go_tree(owned_source).unwrap();
            let site = site_for(&owned_file, owned_source, "Stable()", "Stable");
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let answer = go_native_workspace_unqualified_call_resolution(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &owned_go,
                    file: &owned_file,
                    source: owned_source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                &session,
            );
            let finished = session.finish(answer);
            let BoundedResolution::Complete {
                value: Some(answer),
                ..
            } = finished
            else {
                panic!("owned vendor route should resolve: {finished:?}");
            };
            assert_eq!(answer.status, DefinitionLookupStatus::Resolved);
            assert!(
                answer.definitions.iter().any(|unit| {
                    unit.source() == &owned_target && unit.identifier() == "Stable"
                })
            );
            let value_site = site_for(&owned_file, owned_source, "f := Stable", "Stable");
            let value_query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &owned_go,
                file: &owned_file,
                source: owned_source,
                tree: Some(&tree),
                site: &value_site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            };
            let value_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            assert_eq!(
                go_historical_native_import_target_authoritative(
                    value_query,
                    &owned_go,
                    &value_session,
                    &answer.definitions,
                )
                .map(|proof| proof.authoritative),
                Some(true)
            );
            let value_result = crate::analyzer::go::native_points::resolve_go_definition_bounded(
                value_query,
                || {},
            );
            let BoundedResolution::Complete { value, .. } = value_result else {
                panic!("owned function-value lookup did not finish: {value_result:?}");
            };
            assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:?}");
            assert!(
                value
                    .definitions
                    .iter()
                    .any(|unit| unit.source() == &owned_target)
            );
            // Two modules can publish the same canonical key. The confirmed
            // route certifies only the vendor declaration from this pair.
            let mixed_repo = tempfile::tempdir().unwrap();
            let mut mixed_paths = Vec::new();
            for (path, contents) in owned_files.into_iter().chain([
                ("collision/go.mod", "module vendor/example.test/solid\n"),
                ("collision/wrong.go", "package solid\nfunc Stable() {}\n"),
            ]) {
                let absolute = mixed_repo.path().join(path);
                std::fs::create_dir_all(absolute.parent().unwrap()).unwrap();
                std::fs::write(absolute, contents).unwrap();
                mixed_paths.push(PathBuf::from(path));
            }
            let mixed_go = GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(mixed_repo.path(), mixed_paths)
                    .with_missing_revision_build_authority(),
            )));
            crate::analyzer::go::prepare_go_for_test(&mixed_go);
            let mixed_file = ProjectFile::new(mixed_repo.path(), "main.go");
            let mixed_target =
                ProjectFile::new(mixed_repo.path(), "vendor/example.test/solid/solid.go");
            let wrong_target = ProjectFile::new(mixed_repo.path(), "collision/wrong.go");
            let mixed_support = AnalyzerGoDefinitionProvider::new(&mixed_go, None);
            let mixed_candidates =
                go_package_member_candidates(&mixed_support, "vendor/example.test/solid", "Stable");
            let correct = mixed_candidates
                .iter()
                .find(|unit| unit.source() == &mixed_target)
                .unwrap()
                .clone();
            let wrong = mixed_candidates
                .iter()
                .find(|unit| unit.source() == &wrong_target)
                .unwrap()
                .clone();
            let mixed_site = site_for(&mixed_file, owned_source, "f := Stable", "Stable");
            let mixed_tree = parse_go_tree(owned_source).unwrap();
            let mixed_query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &mixed_go,
                file: &mixed_file,
                source: owned_source,
                tree: Some(&mixed_tree),
                site: &mixed_site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            };
            let mixed_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let mixed_input = vec![correct.clone(), wrong.clone()];
            let proof = go_historical_native_import_target_authoritative(
                mixed_query,
                &mixed_go,
                &mixed_session,
                &mixed_input,
            )
            .unwrap();
            assert!(!proof.authoritative);
            assert_eq!(proof.eligible, vec![correct.clone()]);
            let mut mixed = crate::analyzer::go::native_points::GoNativeDefinitionResolution {
                selected_callable_result_count: Some(1),
                source_member_evidence: None,
                native_resolution: None,
                model_member_selection: None,
                outcome: candidates_outcome(mixed_input),
                call_application: CallApplicationKind::PackageFunction,
                exact_external_call: None,
                external_callee_identity: None,
            };
            mixed.outcome.status = DefinitionLookupStatus::Ambiguous;
            crate::analyzer::go::native_points::downgrade_uncertified_historical_import(
                &mut mixed,
                &mixed_file,
                &proof.eligible,
            );
            assert_eq!(mixed.outcome.status, DefinitionLookupStatus::Incomplete);
            assert_eq!(mixed.outcome.definitions, vec![correct]);
            mixed.outcome.definitions = vec![wrong];
            crate::analyzer::go::native_points::downgrade_uncertified_historical_import(
                &mut mixed,
                &mixed_file,
                &proof.eligible,
            );
            assert!(
                mixed.outcome.definitions.is_empty(),
                "route evidence must not add candidates"
            );
            let qualified_file = ProjectFile::new(owned_repo.path(), "qualified.go");
            let qualified_tree = parse_go_tree(qualified_source).unwrap();
            let qualified_site =
                site_for(&qualified_file, qualified_source, "dep.Stable()", "Stable");
            let qualified = crate::analyzer::go::native_points::resolve_go_definition_bounded(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &owned_go,
                    file: &qualified_file,
                    source: qualified_source,
                    tree: Some(&qualified_tree),
                    site: &qualified_site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            );
            let BoundedResolution::Complete { value, .. } = qualified else {
                panic!("owned qualified route should complete: {qualified:?}");
            };
            assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:?}");
            assert!(
                value
                    .definitions
                    .iter()
                    .any(|unit| unit.source() == &owned_target)
            );
        }
        let variant_file = ProjectFile::new(repo.path(), "variantqualified.go");
        let variant_source = files
            .iter()
            .find(|(path, _)| *path == "variantqualified.go")
            .unwrap()
            .1;
        let variant_tree = parse_go_tree(variant_source).unwrap();
        let variant_start = variant_source.find("dep.Selected()").unwrap();
        let variant_call = variant_tree
            .root_node()
            .named_descendant_for_byte_range(variant_start, variant_start + "dep.Selected()".len())
            .unwrap();
        let variant_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let variant_provider = AnalyzerGoDefinitionProvider::bounded(&go, &variant_session, None);
        let variant_scope = AnalyzerQueryScope::new(&go);
        assert_eq!(
            go_call_result_count(
                &variant_provider,
                variant_scope.token(),
                &go,
                &variant_file,
                variant_source,
                variant_call
            ),
            None
        );
        let relative_file = ProjectFile::new(repo.path(), "cmd/caller.go");
        let relative_source = files
            .iter()
            .find(|(path, _)| *path == "cmd/caller.go")
            .unwrap()
            .1;
        let relative_tree = parse_go_tree(relative_source).unwrap();
        let relative_site = site_for(&relative_file, relative_source, "Relative()", "Relative");
        let relative_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let result = go_native_workspace_unqualified_call_resolution(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &go,
                file: &relative_file,
                source: relative_source,
                tree: Some(&relative_tree),
                site: &relative_site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            &relative_session,
        );
        let finished = relative_session.finish(result);
        assert!(
            matches!(finished, BoundedResolution::Complete { value: None, .. }),
            "{finished:?}"
        );
        let relative_route = go.historical_import_route(&relative_file, "./dep").unwrap();
        assert!(relative_route.uncertain);
        assert!(
            relative_route
                .representatives
                .contains(&ProjectFile::new(repo.path(), "cmd/dep/dep.go"))
        );
        let no_dot_file = ProjectFile::new(repo.path(), "no_dot.go");
        let no_dot_source = files
            .iter()
            .find(|(path, _)| *path == "no_dot.go")
            .unwrap()
            .1;
        let no_dot_tree = parse_go_tree(no_dot_source).unwrap();
        let no_dot_site = site_for(&no_dot_file, no_dot_source, "LocalOnly()", "LocalOnly");
        let no_dot_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert!(
            go_native_workspace_unqualified_call_resolution(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &no_dot_file,
                    source: no_dot_source,
                    tree: Some(&no_dot_tree),
                    site: &no_dot_site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                &no_dot_session
            )
            .is_none()
        );
        let hidden_site = site_for(&no_dot_file, no_dot_source, "localHidden()", "localHidden");
        let hidden_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let hidden = go_native_workspace_unqualified_call_resolution(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &go,
                file: &no_dot_file,
                source: no_dot_source,
                tree: Some(&no_dot_tree),
                site: &hidden_site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            &hidden_session,
        )
        .expect("unresolved dot import cannot shadow an unexported local");
        assert_eq!(hidden.status, DefinitionLookupStatus::Resolved);
        assert!(
            hidden
                .definitions
                .iter()
                .any(|unit| unit.source() == &no_dot_file && unit.identifier() == "localHidden")
        );
        let dot = ProjectFile::new(repo.path(), "dot.go");
        let vendor = ProjectFile::new(repo.path(), "vendor/example.test/vendor_dep/dep.go");
        let collision = ProjectFile::new(repo.path(), "collision/dep.go");
        let unfiltered =
            go_package_member_candidates(&support, "vendor/example.test/vendor_dep", "VendorCall");
        assert!(unfiltered.iter().any(|unit| unit.source() == &vendor));
        assert!(unfiltered.iter().any(|unit| unit.source() == &collision));
        let scope = AnalyzerQueryScope::new(&go);
        let private = go_unqualified_package_member_candidates(
            &support,
            scope.token(),
            &go,
            &dot,
            "main",
            "private",
        );
        assert!(private.iter().any(|unit| unit.source() == &dot));
        assert!(!private.iter().any(|unit| unit.source() == &vendor));
        let candidates = go_unqualified_package_member_candidates(
            &support,
            scope.token(),
            &go,
            &dot,
            "main",
            "VendorCall",
        );
        assert!(candidates.is_empty(), "{candidates:?}");
        let route = go
            .historical_import_route(&dot, "example.test/vendor_dep")
            .unwrap();
        assert!(route.uncertain);
        assert!(route.representatives.contains(&vendor));
        assert!(
            !candidates.iter().any(|unit| unit.source() == &collision),
            "{candidates:?}"
        );
        // The colliding canonical key can make the native projection select
        // the other module's function. It is not a candidate for this route.
        let wrong = unfiltered
            .into_iter()
            .find(|unit| unit.source() == &collision)
            .unwrap();
        let dot_source = files.iter().find(|(path, _)| *path == "dot.go").unwrap().1;
        let dot_tree = parse_go_tree(dot_source).unwrap();
        let dot_site = site_for(&dot, dot_source, "VendorCall()", "VendorCall");
        let dot_query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer: &go,
            file: &dot,
            source: dot_source,
            tree: Some(&dot_tree),
            site: &dot_site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        };
        let read_scope = AnalyzerQueryScope::capturing_read_incompleteness(&go);
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            go_historical_native_import_target_authoritative(
                dot_query,
                &go,
                &session,
                std::slice::from_ref(&wrong)
            )
            .map(|proof| proof.authoritative),
            Some(false)
        );
        // site_for selects the final occurrence; use the unshadowed Value body
        // by including its function name in the structured fixture marker.
        let value_site = site_for(
            &dot,
            dot_source,
            "func Value() { f := VendorCall;",
            "VendorCall",
        );
        let value_query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            site: &value_site,
            ..dot_query
        };
        assert_eq!(
            go_historical_native_import_target_authoritative(
                value_query,
                &go,
                &session,
                std::slice::from_ref(&wrong),
            )
            .map(|proof| proof.authoritative),
            Some(false)
        );
        let value_result =
            crate::analyzer::go::native_points::resolve_go_definition_bounded(value_query, || {});
        match value_result {
            BoundedResolution::Complete { value, .. } => {
                assert_ne!(value.status, DefinitionLookupStatus::Resolved, "{value:?}");
                assert!(
                    !value
                        .definitions
                        .iter()
                        .any(|unit| unit.source() == &collision)
                );
            }
            BoundedResolution::Unavailable { .. } => {}
            other => panic!("function-value lookup did not finish: {other:?}"),
        }
        let shadow_site = site_for(&dot, dot_source, "f := VendorCall;", "VendorCall");
        assert_eq!(
            go_historical_native_import_target_authoritative(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    site: &shadow_site,
                    ..dot_query
                },
                &go,
                &session,
                std::slice::from_ref(&wrong),
            )
            .map(|proof| proof.authoritative),
            None
        );
        assert!(
            read_scope
                .captured_read_incompleteness()
                .iter()
                .any(|reason| matches!(
                    reason,
                    QueryReadIncomplete::SemanticEvidenceUnavailable(_)
                ))
        );
        let mut native = crate::analyzer::go::native_points::GoNativeDefinitionResolution {
            selected_callable_result_count: Some(1),
            source_member_evidence: None,
            native_resolution: None,
            model_member_selection: None,
            outcome: candidates_outcome(vec![wrong]),
            call_application: CallApplicationKind::PackageFunction,
            exact_external_call: None,
            external_callee_identity: None,
        };
        let partial = native.clone();
        crate::analyzer::go::native_points::downgrade_uncertified_historical_import(
            &mut native,
            &dot,
            &[],
        );
        assert_eq!(native.outcome.status, DefinitionLookupStatus::Incomplete);
        assert!(native.outcome.definitions.is_empty());
        assert!(
            native
                .outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "go-package-incomplete")
        );
        assert!(native.selected_callable_result_count.is_none());
        assert_eq!(native.call_application, CallApplicationKind::Unknown);
        let local = private
            .iter()
            .find(|unit| unit.source() == &dot)
            .unwrap()
            .clone();
        for status in [
            DefinitionLookupStatus::Ambiguous,
            DefinitionLookupStatus::Incomplete,
        ] {
            let mut mixed = partial.clone();
            mixed.outcome.status = status;
            mixed.outcome.definitions.push(local.clone());
            crate::analyzer::go::native_points::downgrade_uncertified_historical_import(
                &mut mixed,
                &dot,
                &[],
            );
            assert_eq!(mixed.outcome.status, DefinitionLookupStatus::Incomplete);
            assert_eq!(mixed.outcome.definitions, vec![local.clone()]);
        }
    }

    #[test]
    #[hardwon(
        "#11234: Go batch opening receipts lost typed completion and retained failed request state"
    )]
    fn go_definition_memo_completion_conformance() {
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, assert_memo_owner_conformance_for_test,
        };
        let source = Arc::<str>::from(
            "package main\nimport \"example.com/app/helper\"\nfunc use(){ helper.Target() }\n",
        );
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/app\n"),
                ("helper/helper.go", "package helper\nfunc Target(){}\n"),
                ("main.go", &source),
            ],
        );
        prepare_fixture(&fixture);
        let file = ProjectFile::new(fixture.project_root(), "main.go");
        let analyzer = fixture.analyzer.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let start = source.find("Target").unwrap();
        let request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 6),
        };
        assert_memo_owner_conformance_for_test(
            QueryMemoOwner::GoDefinition,
            analyzer,
            || GoDefinitionBatchOperation {
                analyzer,
                selected_snapshot: None,
                request: None,
                file: None,
                open_reads: None,
                disabled: false,
                opened_operations: 0,
            },
            |batch| {
                let mut context = DefinitionBatchContext::new(analyzer, scope.token());
                context
                    .sources
                    .insert(file.clone(), Ok(Arc::clone(&source)));
                let answer = resolve_one_with_evidence(
                    analyzer,
                    scope.token(),
                    &mut context,
                    request.clone(),
                    None,
                    None,
                    None,
                    Some(batch),
                );
                (answer.outcome.status, answer.outcome.definitions)
            },
            |batch| {
                if batch.request.is_none() {
                    assert!(batch.open_reads.is_none());
                    assert!(batch.file.is_none());
                    assert!(batch.selected_snapshot.is_none());
                    assert!(!batch.disabled);
                }
                batch.request.is_some() && batch.open_reads.is_some()
            },
        );
    }

    #[test]
    #[hardwon("#11234: a Go demand panicked after a soft deadline refused its prepared context")]
    fn go_demand_deadline_at_preparation_boundary_is_cancelled() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/app\n"),
                ("helper/helper.go", "package helper\nfunc Target() {}\n"),
                (
                    "main.go",
                    "package main\nimport \"example.com/app/helper\"\nfunc use(){ helper.Target() }\n",
                ),
            ],
        );
        prepare_fixture(&fixture);
        let analyzer = fixture.analyzer.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let go = resolve_analyzer::<GoAnalyzer>(analyzer).unwrap();
        let opened = crate::analyzer::go::native_points::GoNativePointRequest::open_for_file(
            go,
            &ProjectFile::new(fixture.project_root(), "main.go"),
            analyzer.semantic_model_overlay_read().published(),
            &CancellationToken::new(),
        )
        .unwrap();
        let crate::analyzer::go::native_points::GoNativePointRequestOpen::Ready(request) = opened
        else {
            panic!("Go fixture opens a native request")
        };
        request.assert_demand_deadline_at_preparation_boundary_for_test("main.go");
    }

    #[test]
    #[hardwon(
        "#9015+#11234: Go batches reuse complete context and preserve or discard memo completion"
    )]
    fn go_many_call_batch_profile() {
        let source = "package main\nimport \"example.com/app/helper\"\nfunc use() {\n    helper.Target()\n    helper.Target()\n    helper.Target()\n    helper.Target()\n    helper.Target()\n    helper.Target()\n    helper.Target()\n    helper.Target()\n}\n";
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/app\n"),
                ("helper/helper.go", "package helper\nfunc Target() {}\n"),
                ("main.go", source),
            ],
        );
        prepare_fixture(&fixture);
        let file = ProjectFile::new(fixture.project_root(), "main.go");
        let requests: Vec<_> = source
            .match_indices("Target()")
            .map(|(start_byte, _)| DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start_byte),
                end_byte: Some(start_byte + "Target".len()),
            })
            .collect();
        assert_eq!(requests.len(), 8);
        let analyzer = fixture.analyzer.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let outcomes = {
            let _profile =
                brokk_bifrost_core::cache_db::sql_profile::request_scope("go_many_call_batch");
            resolve_definition_call_target_batch(
                analyzer,
                scope.token(),
                requests.clone(),
                file.clone(),
                Arc::from(source),
                None,
                &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
            )
        };
        assert_eq!(outcomes.len(), 8);
        assert!(outcomes.iter().all(|result| {
            result.outcome.status == DefinitionLookupStatus::Resolved
                && result.outcome.definitions.len() == 1
        }));

        let mut batch = GoDefinitionBatchOperation {
            analyzer,
            selected_snapshot: None,
            request: None,
            file: None,
            open_reads: None,
            disabled: false,
            opened_operations: 0,
        };
        let mut batch_context = DefinitionBatchContext::new(analyzer, scope.token());
        let mut scalar_context = DefinitionBatchContext::new(analyzer, scope.token());
        batch_context
            .sources
            .insert(file.clone(), Ok(Arc::from(source)));
        scalar_context.sources.insert(file, Ok(Arc::from(source)));
        for request in requests {
            let ((batched, batched_reads), (scalar, scalar_reads)) = (
                brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                    resolve_one_with_evidence(
                        analyzer,
                        scope.token(),
                        &mut batch_context,
                        request.clone(),
                        None,
                        None,
                        None,
                        Some(&mut batch),
                    )
                }),
                brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                    resolve_one_with_evidence(
                        analyzer,
                        scope.token(),
                        &mut scalar_context,
                        request,
                        None,
                        None,
                        None,
                        None,
                    )
                }),
            );
            assert_eq!(batched.outcome.status, scalar.outcome.status);
            assert_eq!(batched.outcome.definitions, scalar.outcome.definitions);
            assert_eq!(
                format!(
                    "{:?}",
                    batched
                        .evidence
                        .native_resolution
                        .as_ref()
                        .map(|evidence| &evidence.completion)
                ),
                format!(
                    "{:?}",
                    scalar
                        .evidence
                        .native_resolution
                        .as_ref()
                        .map(|evidence| &evidence.completion)
                )
            );
            assert_eq!(
                format!("{:?}", batched.evidence.source_member_evidence),
                format!("{:?}", scalar.evidence.source_member_evidence)
            );
            assert_eq!(
                format!("{:?}", batched.evidence.model_member_selection),
                format!("{:?}", scalar.evidence.model_member_selection)
            );
            assert_eq!(
                format!("{:?}", batched.outcome.diagnostics),
                format!("{:?}", scalar.outcome.diagnostics)
            );
            assert_eq!(batched_reads.keys(), scalar_reads.keys());
            assert_eq!(
                batched_reads.unattributed_reads(),
                scalar_reads.unattributed_reads()
            );
            assert_eq!(
                batched_reads.execution_dependences(),
                scalar_reads.execution_dependences()
            );
        }
        assert_eq!(batch.opened_operations, 1);
        assert_eq!(
            batch
                .request
                .as_ref()
                .expect("retained Go operation")
                .prepared_file_contexts_for_test(),
            1
        );
        batch
            .request
            .as_mut()
            .expect("retained Go operation")
            .assert_rejected_context_fill_rolls_back_for_test("main.go");
        // The inner context was independently completed before the outer cut.
        // A fresh operation must reuse its snapshot and still prepare correctly.
        let go = resolve_analyzer::<GoAnalyzer>(analyzer).expect("Go fixture analyzer");
        let hits = batch
            .request
            .as_ref()
            .expect("retained request")
            .snapshot_hits_for_test();
        batch.request = None;
        batch.open_reads = None;
        let next = crate::analyzer::go::native_points::GoNativePointRequest::open_for_file(
            go,
            &ProjectFile::new(fixture.project_root(), "main.go"),
            analyzer.semantic_model_overlay_read().published(),
            &CancellationToken::new(),
        )
        .unwrap();
        let crate::analyzer::go::native_points::GoNativePointRequestOpen::Ready(mut next) = next
        else {
            panic!("fresh native request must open")
        };
        next.assert_rejected_context_fill_rolls_back_for_test("main.go");
        assert!(
            next.snapshot_hits_for_test() > hits,
            "an independently completed inner snapshot remains reusable after the outer cut"
        );
        next.assert_file_context_conformance_for_test("main.go");
        let file = ProjectFile::new(fixture.project_root(), "main.go");
        let tree = parse_go_tree(source).expect("Go source tree");
        let site = site_for(&file, source, "helper.Target()", "Target");
        let answer = next.resolve_definition_with_evidence(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer, file: &file, source, tree: Some(&tree), site: &site,
                budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                cancellation: None,
            });
        assert!(
            matches!(&answer, BoundedResolution::Complete { value, .. }
            if value.outcome.status == DefinitionLookupStatus::Resolved),
            "{answer:?}"
        );
    }

    fn site_for(
        file: &ProjectFile,
        source: &str,
        expression: &str,
        focus: &str,
    ) -> ResolvedReferenceSite {
        let expression_start = source.rfind(expression).expect("Go expression");
        let relative_focus = expression.find(focus).expect("Go focus");
        let start_byte = expression_start + relative_focus;
        let end_byte = start_byte + focus.len();
        let start_line = source[..start_byte]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
            + 1;
        ResolvedReferenceSite {
            path: rel_path_string(file),
            text: focus.to_string(),
            range: Range {
                start_byte,
                end_byte,
                start_line,
                end_line: start_line,
            },
            focus_start_byte: start_byte,
            focus_end_byte: end_byte,
        }
    }

    fn indexed_go_function_at_start(
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        marker: &str,
    ) -> CodeUnit {
        let start = source.find(marker).expect("Go function marker");
        analyzer
            .get_declarations(file)
            .into_iter()
            .find(|unit| {
                unit.is_function()
                    && analyzer
                        .ranges_of(unit)
                        .into_iter()
                        .any(|range| range.start_byte == start)
            })
            .unwrap_or_else(|| panic!("indexed function starts at {start}: {marker}"))
    }

    fn activate_selector_navigation_overlay(fixture: &AnalyzerFixture) {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogCoordinate, SemanticModelActivationControl, SemanticModelActivationEvidence,
            SemanticModelActivationRequest, SemanticModelControlAction, SemanticModelControlScope,
            SemanticModelPackSelector, SemanticModelRuntimeLimits,
        };

        let source = serde_json::to_vec(&serde_json::json!({
            "schema_version": 2,
            "pack_id": "fixture.go.selector-navigation",
            "version": "1.0.0",
            "producer": { "name": "go-selector-fixture", "version": "1.0.0" },
            "language": "go",
            "ecosystem": "go-module",
            "compatibility": { "bifrost": "*", "toolchains": [] },
            "provenance": { "source": "fixture" },
            "license": "NOASSERTION",
            "completeness": "complete",
            "safety": { "generated_code_only": false, "review_required": false },
            "shards": [{
                "id": "declarations.fixture.go.selector-navigation",
                "activation": [{ "module": { "name": "example.com/mod" } }],
                "payload": {
                    "kind": "declaration_facts",
                    "types": [
                        {
                            "id": "type.fixture.go.package",
                            "name": "example.com/mod",
                            "type_kind": "module",
                            "visibility": "package",
                            "aliases": ["mod"],
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod"
                            }
                        },
                        {
                            "id": "type.fixture.go.module-scope",
                            "name": "example.com/mod._module_",
                            "type_kind": "module",
                            "visibility": "package",
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod._module_"
                            }
                        },
                        {
                            "id": "type.fixture.go.concrete",
                            "name": "example.com/mod.Concrete",
                            "type_kind": "struct",
                            "visibility": "public",
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod.Concrete"
                            }
                        },
                        {
                            "id": "type.fixture.go.hidden",
                            "name": "example.com/mod.hidden",
                            "type_kind": "struct",
                            "visibility": "private",
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod.hidden"
                            }
                        }
                    ],
                    "members": [
                        {
                            "id": "member.fixture.go.concrete.read",
                            "owner": "type.fixture.go.concrete",
                            "name": "Read",
                            "member_kind": "method",
                            "visibility": "public",
                            "signature": { "parameters": [] },
                            "receiver": { "pointer": false },
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod.Concrete.Read"
                            }
                        },
                        {
                            "id": "member.fixture.go.hidden.read",
                            "owner": "type.fixture.go.hidden",
                            "name": "Read",
                            "member_kind": "method",
                            "visibility": "public",
                            "signature": { "parameters": [] },
                            "receiver": { "pointer": false },
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod.hidden.Read"
                            }
                        },
                        {
                            "id": "member.fixture.go.module-scope.exported-var",
                            "owner": "type.fixture.go.module-scope",
                            "name": "ExportedVar",
                            "member_kind": "field",
                            "visibility": "public",
                            "is_static": true,
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod._module_.ExportedVar"
                            }
                        },
                        {
                            "id": "member.fixture.go.module-scope.exported-const",
                            "owner": "type.fixture.go.module-scope",
                            "name": "ExportedConst",
                            "member_kind": "constant",
                            "visibility": "public",
                            "is_static": true,
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod._module_.ExportedConst"
                            }
                        },
                        {
                            "id": "member.fixture.go.package.ambiguous",
                            "owner": "type.fixture.go.package",
                            "name": "Ambiguous",
                            "member_kind": "constant",
                            "visibility": "public",
                            "is_static": true,
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod.Ambiguous"
                            }
                        },
                        {
                            "id": "member.fixture.go.module-scope.ambiguous",
                            "owner": "type.fixture.go.module-scope",
                            "name": "Ambiguous",
                            "member_kind": "constant",
                            "visibility": "public",
                            "is_static": true,
                            "locator": {
                                "kind": "artifact",
                                "path": "api.go",
                                "symbol": "example.com/mod._module_.Ambiguous"
                            }
                        }
                    ],
                    "relations": []
                }
            }]
        }))
        .expect("serialize Go selector fixture");
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
                .expect("crate version"),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "go".to_owned(),
                ecosystem: "go-module".to_owned(),
                package: None,
                module: Some(CatalogCoordinate {
                    name: "example.com/mod".to_owned(),
                    version: None,
                }),
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: vec![SemanticModelActivationControl {
                scope: SemanticModelControlScope::Workspace,
                action: SemanticModelControlAction::Enable,
                selector: SemanticModelPackSelector {
                    pack_id: "fixture.go.selector-navigation".to_owned(),
                    version: None,
                    manifest_digest: None,
                },
            }],
            limits: SemanticModelRuntimeLimits::default(),
        };
        brokk_bifrost_analysis::analyzer::usages::test_support::activate_semantic_pack(
            fixture.analyzer.analyzer(),
            "fixture.go.selector-navigation",
            &source,
            &request,
        );
    }

    #[test]
    fn internal_import_access_uses_the_canonical_import_path_prefix() {
        assert!(go_internal_import_allowed(
            "example.com/owner/consumer",
            "example.com/owner/internal/api"
        ));
        assert!(go_internal_import_allowed(
            "example.com/owner",
            "example.com/owner/internal/api"
        ));
        assert!(!go_internal_import_allowed(
            "example.com/other/consumer",
            "example.com/owner/internal/api"
        ));
        assert!(!go_internal_import_allowed(
            "example.com/ownerish/consumer",
            "example.com/owner/internal/api"
        ));
        assert!(!go_internal_import_allowed(
            "example.com/owner",
            "internal/api"
        ));
        assert!(!go_internal_import_allowed(
            "example.com/owner/consumer",
            "example.com/owner/internal/nested/internal/api"
        ));
        assert!(go_internal_import_allowed(
            "example.com/owner/internal/nested/consumer",
            "example.com/owner/internal/nested/internal/api"
        ));
    }

    #[hardwon(
        "5c5d4e214494: const and grouped-var bindings follow Go scope when shadowing imports"
    )]
    #[test]
    fn go_const_and_grouped_var_bindings_obey_spec_scope_for_import_shadowing() {
        for (label, source, marker, expected_shadow) in [
            (
                "const own initializer",
                "package main\n\nimport os \"example.com/external\"\n\nfunc use() {\n    const os = os.O_RDONLY\n    _ = os\n}\n",
                "os.O_RDONLY",
                false,
            ),
            (
                "const after spec",
                "package main\n\nimport os \"example.com/external\"\n\nfunc use() {\n    const os = 1\n    _ = os.Open\n}\n",
                "os.Open",
                true,
            ),
            (
                "earlier grouped const spec",
                "package main\n\nimport os \"example.com/external\"\n\nfunc use() {\n    const (\n        os = 1\n        later = os.Open\n    )\n    _ = later\n}\n",
                "os.Open",
                true,
            ),
            (
                "grouped local const after declaration",
                "package main\n\nimport os \"example.com/external\"\n\nfunc use() {\n    const (\n        os = 1\n        later = 2\n    )\n    _ = os.Open\n}\n",
                "os.Open",
                true,
            ),
            (
                "earlier grouped var spec",
                "package main\n\nimport os \"example.com/external\"\n\nfunc use() {\n    var (\n        os = 1\n        later = os.Open\n    )\n    _, _ = os, later\n}\n",
                "os.Open",
                true,
            ),
            (
                "package const beneath file import",
                "package main\n\nimport os \"example.com/external\"\n\nconst os = 1\n\nfunc use() {\n    _ = os.Open\n}\n",
                "os.Open",
                false,
            ),
            (
                "package grouped const later initializer",
                "package main\n\nimport os \"example.com/external\"\n\nconst (\n    os = 1\n    later = os.Open\n)\n",
                "os.Open",
                false,
            ),
            (
                "package grouped var later initializer",
                "package main\n\nimport os \"example.com/external\"\n\nvar (\n    os = 1\n    later = os.Open\n)\n",
                "os.Open",
                false,
            ),
        ] {
            let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", source)]);
            prepare_fixture(&fixture);
            let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer())
                .expect("fixture Go analyzer");
            let provider = AnalyzerGoDefinitionProvider::new(go, None);
            let tree = parse_go_tree(source).expect("Go tree");
            let byte = source.find(marker).expect("shadowing marker");
            let binding =
                go_nearest_visible_binding(&provider, tree.root_node(), source, "os", byte);
            assert_eq!(binding.is_some(), expected_shadow, "{label}");
        }
    }

    #[test]
    fn go_import_declarations_persist_structured_paths() {
        let source = r#"
package main
import (
    svc "example.com/app/service"
    . `example.com/app/model`
)
"#;
        let tree = parse_go_tree(source).expect("Go tree");
        let imports =
            brokk_bifrost_go::declarations::collect_go_import_infos(tree.root_node(), source);

        assert_eq!(imports.len(), 2);
        // A Go import path is stored one '/'-separated component per segment,
        // so consumers rejoin it with `render_segments("/")` instead of taking
        // segment zero as the whole path.
        assert_eq!(
            imports[0]
                .path
                .as_ref()
                .map(|path| path.segments.as_slice()),
            Some(
                [
                    "example.com".to_string(),
                    "app".to_string(),
                    "service".to_string()
                ]
                .as_slice()
            )
        );
        assert_eq!(
            imports[1]
                .path
                .as_ref()
                .map(|path| path.render_segments("/")),
            Some("example.com/app/model".to_string())
        );
    }

    #[test]
    fn go_incremental_edit_rebuilds_when_captured_placement_disagrees_with_baseline() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use brokk_bifrost_core::path_normalization::NormalizePath;
        use std::collections::BTreeSet;

        let temp = tempfile::tempdir().unwrap();
        // The project canonicalizes its root (macOS /var -> /private/var), and
        // the hook, build counter and manifest are keyed by that spelling.
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir(root.join("pkg")).unwrap();
        std::fs::write(root.join("go.mod"), "module example.test/a\n").unwrap();
        std::fs::write(root.join("pkg/pkg.go"), "package pkg\nfunc Kept() {}\n").unwrap();
        let manifest_path = root.join("go.mod");
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::register_after_build_enumeration_hook(
            root.clone(), Language::Go,
            Box::new(move || std::fs::write(manifest_path, "module example.test/b\n").unwrap()),
        );
        let project: Arc<dyn brokk_bifrost_core::analyzer::project::Project> =
            Arc::new(FilesystemProject::new(&root).unwrap());
        assert_eq!(project.root(), root);
        let old = GoAnalyzer::new(Arc::clone(&project));
        assert_eq!(old.get_definitions("example.test/a/pkg.Kept").len(), 1);
        let manifest = ProjectFile::new(&root, "go.mod");
        assert_eq!(
            old.package_identity_content_digest_for_test(&manifest),
            Some(brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                b"module example.test/b\n"
            )),
            "the later inventory baseline must have captured B"
        );
        let builds =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_update_count_for_test(
                &root,
            );
        manifest
            .write("module example.test/b\n// comment-only edit\n")
            .unwrap();
        let updated = old.update(&BTreeSet::from([manifest]));
        assert_eq!(
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_update_count_for_test(
                &root
            ),
            builds + 1
        );
        assert!(
            updated
                .get_definitions("example.test/a/pkg.Kept")
                .is_empty()
        );
        assert_eq!(updated.get_definitions("example.test/b/pkg.Kept").len(), 1);
        let fresh = GoAnalyzer::new(project);
        assert_eq!(
            updated.get_definitions("example.test/b/pkg.Kept"),
            fresh.get_definitions("example.test/b/pkg.Kept")
        );
        assert_eq!(old.get_definitions("example.test/a/pkg.Kept").len(), 1);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#22311: opaque omissions do not divert indexed local calls to the path index")]
    fn indexed_local_call_survives_opaque_omission() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("target")).unwrap();
        std::fs::write(root.path().join("target/hidden.go"), "package hidden\n").unwrap();
        symlink("target", root.path().join("hidden")).unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        let source = "package app\nimport \"fmt\"\nfunc LocalHelper() {}\nfunc Run() { fmt.Println(); LocalHelper() }\n";
        std::fs::write(root.path().join("main.go"), source).unwrap();
        let go = GoAnalyzer::new(Arc::new(FilesystemProject::new(root.path()).unwrap()));
        let cancellation = CancellationToken::new();
        assert!(matches!(
            go.ensure_resolution_for_tool(&cancellation, &cancellation)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let file = ProjectFile::new(root.path(), "main.go");
        let tree = parse_go_tree(source).unwrap();
        let site = site_for(&file, source, "LocalHelper()", "LocalHelper");
        let budget = ReceiverAnalysisBudget::default();
        let session = ResolutionSession::bounded_with_total_work(budget, 4096, None);
        let result = go_native_workspace_unqualified_call_resolution(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: &go,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget,
                cancellation: None,
            },
            &session,
        );
        let finished = session.finish(result);
        let BoundedResolution::Complete {
            value: Some(outcome),
            ..
        } = finished
        else {
            panic!("{finished:?}")
        };
        assert_eq!(outcome.status, DefinitionLookupStatus::Resolved);
        assert!(
            outcome
                .definitions
                .iter()
                .any(|unit| unit.identifier() == "LocalHelper")
        );
        assert_eq!(go.workspace_path_index_build_count_for_test(), 0);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#22311: opaque Go listing omissions cannot certify a missing package")]
    fn session_go_package_absence_respects_opaque_symlinks() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::os::unix::fs::symlink;

        for (name, content, expected) in [
            (
                "hidden.go",
                "package hidden\n",
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                "README.md",
                "documentation\n",
                GoWorkspacePackageStatus::Absent,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let target = root.path().join("target");
            std::fs::create_dir(&target).unwrap();
            std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
            let source_text = "package app\nimport (dep \"example.test/missing\"; \"os\")\nfunc Existing() {}\nfunc Run() { dep.Call(); Missing() }\nfunc CloseFile(file *os.File) { file.Close() }\n";
            std::fs::write(root.path().join("main.go"), source_text).unwrap();
            std::fs::write(target.join(name), content).unwrap();
            symlink("target", root.path().join("hidden")).unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let go = GoAnalyzer::new(project);
            let cancellation = CancellationToken::new();
            let ready = go
                .ensure_resolution_for_tool(&cancellation, &cancellation)
                .unwrap();
            assert!(
                matches!(
                    ready,
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ),
                "{ready:?}"
            );
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let support = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
            let (status, reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&go, || {
                    support.workspace_package_status("example.test/missing")
                });
            assert_eq!(
                status,
                expected,
                "case {name}, ready {}, listing {:?}",
                go.workspace_package_inventory_complete(),
                go.project().all_files_with_omissions().unwrap().omissions()
            );
            use brokk_bifrost_analysis::analyzer::semantic::read_ledger::WorkspaceFactFamily;
            use brokk_bifrost_analysis::analyzer::{LookupQuestion, ReadKey};
            assert!(reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::GoWorkspacePaths, language: Language::Go, subject: FactSubject::Named { name },
                    },
                    ..
                } if name.as_ref() == "listing-absence"
            )));
            assert_eq!(
                support.workspace_package_status("example.test/app"),
                GoWorkspacePackageStatus::Present
            );
            assert_eq!(go.workspace_path_index_build_count_for_test(), 0);
            if name == "hidden.go" {
                let source = ProjectFile::new(root.path(), "main.go");
                let tree = parse_go_tree(source_text).unwrap();
                let site = site_for(&source, source_text, "dep.Call()", "dep");
                let selected = brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespace {
                    import_start_byte: 0,
                    import_end_byte: 0,
                    provider: brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespaceProvider::UnindexedExternal { provider_path: "example.test/missing".into() },
                };
                let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &source,
                    source: source_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                };
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                assert!(
                    go_selected_import_namespace_resolution(query, &session, selected).is_none()
                );
                let site = site_for(&source, source_text, "Missing()", "Missing");
                let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &source,
                    source: source_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                };
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                assert!(go_native_workspace_unqualified_call_resolution(query, &session).is_none());
                let site = site_for(&source, source_text, "dep.Call()", "Call");
                let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &source,
                    source: source_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                };
                let result =
                    crate::analyzer::go::native_points::resolve_go_definition_bounded(query, || {});
                let BoundedResolution::Complete { value, .. } = result else {
                    panic!("{result:?}");
                };
                assert!(
                    value
                        .diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.kind == "go-package-incomplete"),
                    "{value:?}"
                );
                crate::analyzer::go::persist_live_go_sources_for_test(&go);
                let _catalog =
                    crate::analyzer::go::native_points::activate_receiver_models_for_test(&go);
                let site = site_for(&source, source_text, "file.Close()", "Close");
                let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &source,
                    source: source_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                };
                let result =
                    crate::analyzer::go::native_points::resolve_go_definition_with_evidence_bounded(
                        query,
                        || {},
                    );
                let BoundedResolution::Complete { value, .. } = result else {
                    panic!("{result:?}");
                };
                assert!(value.model_member_selection.is_some(), "{value:?}");
                assert!(
                    !value
                        .outcome
                        .diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.kind == "go-package-incomplete"),
                    "{value:?}"
                );
            }
            let non_session = AnalyzerGoDefinitionProvider::new(&go, None);
            assert_eq!(
                non_session.workspace_package_status("example.test/missing"),
                expected
            );
            if name == "README.md" {
                let outside = tempfile::tempdir().unwrap();
                std::fs::write(outside.path().join("hidden.go"), "package hidden\n").unwrap();
                symlink(outside.path(), root.path().join("newlink")).unwrap();
                let changed = ProjectFile::new(root.path(), "newlink");
                let updated = go.update(&std::collections::BTreeSet::from([changed.clone()]));
                let next_session =
                    ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let (next, next_reads) =
                    brokk_bifrost_analysis::analyzer::capture_query_reads(&updated, || {
                        AnalyzerGoDefinitionProvider::bounded(&updated, &next_session, None)
                            .workspace_package_status("example.test/missing")
                    });
                assert_eq!(next, GoWorkspacePackageStatus::Unknown);
                let fresh = GoAnalyzer::new(Arc::new(FilesystemProject::new(root.path()).unwrap()));
                let ready = fresh
                    .ensure_resolution_for_tool(&cancellation, &cancellation)
                    .unwrap();
                assert!(matches!(
                    ready,
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ));
                let fresh_session =
                    ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                assert_eq!(
                    AnalyzerGoDefinitionProvider::bounded(&fresh, &fresh_session, None)
                        .workspace_package_status("example.test/missing"),
                    next
                );
                let omission_keys = |ledger: &brokk_bifrost_analysis::analyzer::ReadLedger| {
                    ledger
                        .keys()
                        .into_iter()
                        .filter(|key| {
                            matches!(
                                key,
                                ReadKey::Lookup {
                                    question: LookupQuestion::WorkspaceFact {
                                        family: WorkspaceFactFamily::GoWorkspacePaths, language: Language::Go, subject: FactSubject::Named { name },
                                    },
                                    ..
                                } if name.as_ref() == "listing-absence"
                            )
                        })
                        .collect::<Vec<_>>()
                };
                assert_ne!(omission_keys(&reads), omission_keys(&next_reads));
                std::fs::remove_file(root.path().join("newlink")).unwrap();
                let restored = updated.update(&std::collections::BTreeSet::from([changed]));
                let restored_session =
                    ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                assert_eq!(
                    AnalyzerGoDefinitionProvider::bounded(&restored, &restored_session, None)
                        .workspace_package_status("example.test/missing"),
                    GoWorkspacePackageStatus::Absent
                );
                let fresh = GoAnalyzer::new(Arc::new(FilesystemProject::new(root.path()).unwrap()));
                let ready = fresh
                    .ensure_resolution_for_tool(&cancellation, &cancellation)
                    .unwrap();
                assert!(matches!(
                    ready,
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ));
                let fresh_session =
                    ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                assert_eq!(
                    AnalyzerGoDefinitionProvider::bounded(&fresh, &fresh_session, None)
                        .workspace_package_status("example.test/missing"),
                    GoWorkspacePackageStatus::Absent
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#22311: omission reads invalidate a warm negative package proof when a link appears"
    )]
    fn go_package_absence_receipt_revalidates_omissions() {
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
        };
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::os::unix::fs::symlink;

        {
            let fixture = AnalyzerFixture::new(&[
                ("go.mod", "module example.test/app\n"),
                ("main.go", "package app\nfunc Existing() {}\n"),
            ]);
            prepare_fixture(&fixture);
            let original = &fixture.analyzer;
            let go = resolve_analyzer::<GoAnalyzer>(original.analyzer()).unwrap();
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let (status, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(go, || {
                AnalyzerGoDefinitionProvider::bounded(go, &session, None)
                    .workspace_package_status("example.test/missing")
            });
            assert_eq!(status, GoWorkspacePackageStatus::Absent);
            let unchanged = original.update(&std::collections::BTreeSet::new());
            let verdict = verify_read_set(
                &unchanged,
                &ChangedFacts::between(original, &unchanged),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &reads.keys(),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            );
            assert!(verdict.is_unchanged(), "{verdict:?}");
        }
        let fixture = AnalyzerFixture::new(&[
            ("go.mod", "module example.test/app\n"),
            ("main.go", "package app\nfunc Existing() {}\n"),
        ]);
        prepare_fixture(&fixture);
        let root = fixture.project_root();
        std::fs::create_dir(root.join("docsdir")).unwrap();
        std::fs::write(root.join("docsdir/README.md"), "docs").unwrap();
        symlink("docsdir", root.join("docs")).unwrap();
        let base = fixture
            .analyzer
            .update(&std::collections::BTreeSet::from([ProjectFile::new(
                &root, "docs",
            )]));
        let go = resolve_analyzer::<GoAnalyzer>(base.analyzer()).unwrap();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let (status, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(go, || {
            AnalyzerGoDefinitionProvider::bounded(go, &session, None)
                .workspace_package_status("example.test/missing")
        });
        assert_eq!(status, GoWorkspacePackageStatus::Absent);
        let no_op = verify_read_set(
            &base,
            &ChangedFacts::between(&base, &base),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &reads.keys(),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(no_op.is_unchanged(), "{no_op:?}");
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("hidden.go"), "package hidden\n").unwrap();
        symlink(outside.path(), root.join("newlink")).unwrap();
        let changed = ProjectFile::new(&root, "newlink");
        let updated = base.update(&std::collections::BTreeSet::from([changed.clone()]));
        std::fs::remove_file(root.join("newlink")).unwrap();
        updated
            .analyzer()
            .project()
            .invalidate_cached_file_listing();
        let listing_keys: Vec<_> = reads.keys().into_iter().filter(|key| matches!(key,
            brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                question: brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                    family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::GoWorkspacePaths,
                    language: Language::Go, subject: FactSubject::Named { name },
                }, ..
            } if name.as_ref() == "listing-absence"
        )).collect();
        assert_eq!(listing_keys.len(), 1);
        let verdict = verify_read_set(
            &updated,
            &ChangedFacts::between(&base, &updated),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &listing_keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(!verdict.is_unchanged(), "{verdict:?}");
        symlink(outside.path(), root.join("newlink")).unwrap();
        let updated_go = resolve_analyzer::<GoAnalyzer>(updated.analyzer()).unwrap();
        let remembered = brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer::with_generation_membership(
            go, Arc::clone(updated.analyzer().generation_membership()),
        );
        let remembered_go = remembered.as_any().downcast_ref::<GoAnalyzer>().unwrap();
        let remembered_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(remembered_go, &remembered_session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Unknown
        );
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(updated_go, &session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Unknown
        );
        let old_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(go, &old_session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Absent
        );
        let fresh = GoAnalyzer::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        let cancellation = CancellationToken::new();
        let _ready = fresh
            .ensure_resolution_for_tool(&cancellation, &cancellation)
            .unwrap();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(&fresh, &session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Unknown
        );
        std::fs::remove_file(root.join("newlink")).unwrap();
        let restored = updated.update(&std::collections::BTreeSet::from([changed]));
        let restored_go = resolve_analyzer::<GoAnalyzer>(restored.analyzer()).unwrap();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(restored_go, &session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Absent
        );
    }

    #[test]
    #[hardwon("#22311: omission receipts verify unchanged for file-set generations")]
    fn go_absence_receipt_is_unchanged_for_file_set() {
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
        };
        use brokk_bifrost_core::analyzer::project::FileSetProject;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(
            root.path().join("main.go"),
            "package app\nfunc Existing() {}\n",
        )
        .unwrap();
        let project =
            FileSetProject::from_listing(root.path(), ["go.mod".into(), "main.go".into()], vec![])
                .with_listing_certified(true);
        let base = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(project), brokk_bifrost_analysis::test_support::no_host_jdk_config()
        ).unwrap();
        let cancel = CancellationToken::new();
        assert!(matches!(
            base.analyzer()
                .ensure_resolution_for_tool(&cancel, &cancel)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let go = resolve_analyzer::<GoAnalyzer>(base.analyzer()).unwrap();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let (status, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(go, || {
            AnalyzerGoDefinitionProvider::bounded(go, &session, None)
                .workspace_package_status("example.test/missing")
        });
        assert_eq!(status, GoWorkspacePackageStatus::Absent);
        let unchanged = base.update(&std::collections::BTreeSet::new());
        let verdict = verify_read_set(
            &unchanged,
            &ChangedFacts::between(&base, &unchanged),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &reads.keys(),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(verdict.is_unchanged(), "{verdict:?}");
    }

    #[test]
    #[hardwon("#22311: absence receipts invalidate when historical revision authority is lost")]
    fn go_absence_receipt_invalidates_missing_revision_authority() {
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
        };
        use brokk_bifrost_core::analyzer::project::FileSetProject;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(
            root.path().join("main.go"),
            "package app\nfunc Existing() {}\n",
        )
        .unwrap();
        let base_project =
            FileSetProject::from_listing(root.path(), ["go.mod".into(), "main.go".into()], vec![])
                .with_listing_certified(true);
        let base = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(base_project),
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        )
        .unwrap();
        let cancel = CancellationToken::new();
        assert!(matches!(
            base.analyzer()
                .ensure_resolution_for_tool(&cancel, &cancel)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let go = resolve_analyzer::<GoAnalyzer>(base.analyzer()).unwrap();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let (status, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(go, || {
            AnalyzerGoDefinitionProvider::bounded(go, &session, None)
                .workspace_package_status("example.test/missing")
        });
        assert_eq!(status, GoWorkspacePackageStatus::Absent);
        let listing_key = reads
            .keys()
            .into_iter()
            .find(|key| {
                matches!(
                    key,
                    brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                        question: brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                            family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::GoWorkspacePaths,
                            language: Language::Go,
                            subject: FactSubject::Named { name },
                        },
                        ..
                    } if name.as_ref() == "listing-absence"
                )
            })
            .expect("Go absence proof records its listing-absence fact");
        let historical_project =
            FileSetProject::from_listing(root.path(), ["go.mod".into(), "main.go".into()], vec![])
                .with_listing_certified(true)
                .with_missing_revision_build_authority();
        let head = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(historical_project),
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        )
        .unwrap();
        let head_go = resolve_analyzer::<GoAnalyzer>(head.analyzer()).unwrap();
        assert_eq!(
            head_go.listing_absence_safe(&CancellationToken::new()),
            Ok(Some(false))
        );
        let head_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(head_go, &head_session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Unknown
        );
        let verdict = verify_read_set(
            &head,
            &ChangedFacts::between(&base, &head),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &[listing_key],
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(!verdict.is_unchanged(), "{verdict:?}");
    }

    #[test]
    #[hardwon("#22311: a failed workspace listing cannot certify package absence")]
    fn session_go_package_absence_refuses_listing_errors() {
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, Project, SharedWorkspaceFileListing,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct ListingFailure {
            delegate: FilesystemProject,
            fail: AtomicBool,
            failures: AtomicUsize,
            listings: AtomicUsize,
        }
        impl Project for ListingFailure {
            fn root(&self) -> &std::path::Path {
                self.delegate.root()
            }
            fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
                self.delegate.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
                self.delegate.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
                self.delegate.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &std::path::Path) -> Option<ProjectFile> {
                self.delegate.file_by_rel_path(path)
            }
            fn configuration_listing_omissions_complete(&self) -> bool {
                self.delegate.configuration_listing_omissions_complete()
            }
            fn all_files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
                self.listings.fetch_add(1, Ordering::SeqCst);
                if self.fail.load(Ordering::SeqCst) {
                    self.failures.fetch_add(1, Ordering::SeqCst);
                    Err(std::io::Error::other("injected listing failure"))
                } else {
                    self.delegate.all_files_with_omissions()
                }
            }
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(
            root.path().join("main.go"),
            "package app\nfunc Existing() {}\n",
        )
        .unwrap();
        let project = Arc::new(ListingFailure {
            delegate: FilesystemProject::new(root.path()).unwrap(),
            fail: AtomicBool::new(false),
            failures: AtomicUsize::new(0),
            listings: AtomicUsize::new(0),
        });
        let go = GoAnalyzer::new(project.clone());
        let cancellation = CancellationToken::new();
        let ready = go
            .ensure_resolution_for_tool(&cancellation, &cancellation)
            .unwrap();
        assert!(matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(go.workspace_package_inventory_complete());
        use brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership;
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        project.fail.store(true, Ordering::SeqCst);
        let listing = project.all_files_with_omissions().ok();
        assert!(listing.is_none());
        let membership = GenerationWorkspaceMembership::new(
            listing,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        );
        let failed = LanguageAnalyzer::with_generation_membership(&go, membership);
        let failed_go = failed.as_any().downcast_ref::<GoAnalyzer>().unwrap();
        let provider = AnalyzerGoDefinitionProvider::bounded(failed_go, &session, None);
        assert_eq!(
            provider.workspace_package_status("example.test/app"),
            GoWorkspacePackageStatus::Present
        );
        assert_eq!(
            provider.workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Unknown
        );
        assert!(project.failures.load(Ordering::SeqCst) > 0);
        project.fail.store(false, Ordering::SeqCst);
        let before = project.listings.load(Ordering::SeqCst);
        for _ in 0..2 {
            let (status, reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&go, || {
                    AnalyzerGoDefinitionProvider::bounded(&go, &session, None)
                        .workspace_package_status("example.test/missing")
                });
            assert_eq!(status, GoWorkspacePackageStatus::Absent);
            use brokk_bifrost_analysis::analyzer::{LookupQuestion, ReadKey, WorkspaceFactFamily};
            let families = reads
                .keys()
                .iter()
                .filter_map(|key| match key {
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact { family, .. },
                        ..
                    } => Some(*family),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::Lookup { question: LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::GoWorkspacePaths, language: Language::Go, subject: FactSubject::Named { name } }, .. } if name.as_ref() == "listing-absence")));
            assert!(!families.contains(&WorkspaceFactFamily::WorkspaceFileInventory));
        }
        assert_eq!(project.listings.load(Ordering::SeqCst), before);
    }

    #[test]
    #[hardwon("#22311: session package absence requires omission certification")]
    fn session_go_absence_requires_certified_listing() {
        use brokk_bifrost_core::analyzer::project::FileSetProject;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(
            root.path().join("main.go"),
            "package app\nfunc Existing() {}\n",
        )
        .unwrap();
        for (certified, expected) in [
            (false, GoWorkspacePackageStatus::Unknown),
            (true, GoWorkspacePackageStatus::Absent),
        ] {
            let project = FileSetProject::from_listing(
                root.path(),
                ["go.mod".into(), "main.go".into()],
                vec![],
            )
            .with_listing_certified(certified);
            let go = GoAnalyzer::new(Arc::new(project));
            let cancellation = CancellationToken::new();
            assert!(matches!(
                go.ensure_resolution_for_tool(&cancellation, &cancellation)
                    .unwrap(),
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ));
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            assert_eq!(
                AnalyzerGoDefinitionProvider::bounded(&go, &session, None)
                    .workspace_package_status("example.test/missing"),
                expected
            );
        }
    }

    #[test]
    #[hardwon("#22311: a certified prefix-limited listing cannot prove whole-workspace Go absence")]
    fn session_go_absence_rejects_prefix_limited_listing() {
        use brokk_bifrost_core::analyzer::project::MultiRootProject;
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let source_text = "package app\nimport dep \"example.test/missing\"\nfunc Run() { dep.Call(); Missing() }\n";
        std::fs::write(first.join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(first.join("main.go"), source_text).unwrap();
        std::fs::write(second.join("go.mod"), "module example.test/second\n").unwrap();
        std::fs::write(second.join("other.go"), "package second\n").unwrap();
        let go = GoAnalyzer::new(Arc::new(MultiRootProject::new([first, second]).unwrap()));
        let cancellation = CancellationToken::new();
        assert!(matches!(
            go.ensure_resolution_for_tool(&cancellation, &cancellation)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let membership = go.generation_membership();
        assert!(membership.configuration_omissions_complete());
        assert!(membership.listing_covered_prefixes().is_some());
        assert!(
            brokk_bifrost_go::packages::classify_go_workspace_listing_omissions(
                go.project().root(),
                membership.listing().unwrap()
            )
            .opaque
            .is_empty()
        );
        assert_eq!(
            go.workspace_package_absence_authority(&CancellationToken::new()),
            Ok(false)
        );
        let whole = GoAnalyzer::new(Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap(),
        ));
        assert!(matches!(
            whole
                .ensure_resolution_for_tool(&cancellation, &cancellation)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let whole_membership = whole.generation_membership();
        assert!(whole_membership.configuration_omissions_complete());
        assert!(whole_membership.listing_covered_prefixes().is_none());
        let digest = |m: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership| brokk_bifrost_core::analyzer::project_reads::workspace_omission_digest(m.configuration_omissions_complete(), m.listing().unwrap().omissions());
        assert_eq!(digest(membership), digest(whole_membership));
        let (_, whole_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&whole, || {
                whole.listing_absence_safe(&CancellationToken::new())
            });
        let (_, scoped_reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(&go, || {
            go.listing_absence_safe(&CancellationToken::new())
        });
        let fact = |reads: &brokk_bifrost_analysis::analyzer::ReadLedger| {
            reads.keys().into_iter().find(|key| matches!(key, brokk_bifrost_analysis::analyzer::ReadKey::Lookup { question: brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact { family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::GoWorkspacePaths, language: Language::Go, subject: FactSubject::Named { name } }, .. } if name.as_ref() == "listing-absence")).unwrap()
        };
        assert_ne!(fact(&whole_reads), fact(&scoped_reads));
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(&go, &session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Unknown
        );
        let source = ProjectFile::new(go.project().root(), "first/main.go");
        let tree = parse_go_tree(source_text).unwrap();
        let site = site_for(&source, source_text, "dep.Call()", "dep");
        let selected = brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespace {
            import_start_byte: 0, import_end_byte: 0,
            provider: brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespaceProvider::UnindexedExternal { provider_path: "example.test/missing".into() },
        };
        let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer: &go,
            file: &source,
            source: source_text,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        };
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert!(go_selected_import_namespace_resolution(query, &session, selected).is_none());
        let site = site_for(&source, source_text, "Missing()", "Missing");
        let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer: &go,
            file: &source,
            source: source_text,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        };
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert!(go_native_workspace_unqualified_call_resolution(query, &session).is_none());
    }

    #[test]
    #[hardwon("#22311: source-scoped NotSelected listings cannot prove whole-workspace Go absence")]
    fn session_go_absence_rejects_not_selected_scope() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(
            root.path().join("main.go"),
            "package app\nfunc Existing() {}\n",
        )
        .unwrap();
        for live_sources_subset in [false, true] {
            let project = FileSetProject::from_listing(
                root.path(),
                ["go.mod".into(), "main.go".into()],
                vec![WorkspaceFileOmission {
                    path: std::path::PathBuf::new(),
                    reason: WorkspaceFileOmissionReason::NotSelected,
                    link_target: None,
                    bounded: None,
                    directory_entries: None,
                }],
            )
            .with_listing_certified(true);
            let project = if live_sources_subset {
                project.with_live_sources_subset()
            } else {
                project
            };
            let go = GoAnalyzer::new(Arc::new(project));
            let cancellation = CancellationToken::new();
            assert!(matches!(
                go.ensure_resolution_for_tool(&cancellation, &cancellation)
                    .unwrap(),
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ));
            assert_eq!(
                go.listing_absence_safe(&CancellationToken::new()),
                Ok(Some(false))
            );
            assert_eq!(
                go.workspace_package_absence_authority(&CancellationToken::new()),
                Ok(false)
            );
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let provider = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
            assert_eq!(
                provider.workspace_package_status("example.test/app"),
                GoWorkspacePackageStatus::Present
            );
            assert_eq!(
                provider.workspace_package_status("example.test/missing"),
                GoWorkspacePackageStatus::Unknown
            );
        }
    }

    #[test]
    #[hardwon("#22311: bounded revision images retain their existing session absence behavior")]
    fn session_go_absence_on_bounded_revision_image() {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;

        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let module = repo.blob(b"module example.test/app\n").unwrap();
        let main = repo.blob(b"package app\nfunc Existing() {}\n").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("go.mod", module, 0o100644).unwrap();
        builder.insert("main.go", main, 0o100644).unwrap();
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let record = BoundedTreeOmission::new(tree, vec!["go.mod".into(), "main.go".into()]);
        let resolver =
            brokk_bifrost_analysis::revision_input::image::bounded_listing::GitTreeResolver::open(
                Arc::clone(&objects),
                brokk_bifrost_analysis::revision_input::image::bounded_listing::BoundedSets {
                    tree,
                    materialized: Arc::clone(record.materialized()),
                    overlay_present: Arc::clone(record.overlay_present()),
                    overlay_absent: Arc::clone(record.overlay_absent()),
                    digest: record.digest(),
                },
            )
            .unwrap();
        let omission = WorkspaceFileOmission {
            path: std::path::PathBuf::new(),
            reason: WorkspaceFileOmissionReason::BoundedTree,
            link_target: None,
            bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
            directory_entries: None,
        };
        let project = RevisionImageProject::from_bounded_tree(
            objects,
            tree.into(),
            root.path().join("revision"),
            vec![("go.mod".into(), module), ("main.go".into(), main)],
            vec![omission],
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        let go = GoAnalyzer::new(Arc::new(project));
        let cancellation = CancellationToken::new();
        let ready = go
            .ensure_resolution_for_tool(&cancellation, &cancellation)
            .unwrap();
        assert!(matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        assert_eq!(
            AnalyzerGoDefinitionProvider::bounded(&go, &session, None)
                .workspace_package_status("example.test/missing"),
            GoWorkspacePackageStatus::Absent
        );
    }

    #[test]
    #[hardwon("#22395: the Go path digest ignored whether the bounded listing was certified")]
    fn whole_go_path_digest_binds_bounded_certification() {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let module = repo.blob(b"module example.test/app\n").unwrap();
        let main = repo.blob(b"package app\n").unwrap();
        let tree = go_tree(&repo, &[("go.mod", module), ("main.go", main)]);
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let materialized = vec!["go.mod".to_owned(), "main.go".to_owned()];
        let entries = vec![("go.mod".into(), module), ("main.go".into(), main)];
        let certified = bounded_go_image(
            root.path(),
            &objects,
            tree,
            entries.clone(),
            materialized.clone(),
        )
        .unwrap();
        let unprovable = RevisionImageProject::from_bounded_tree(
            Arc::clone(&objects),
            tree.into(),
            root.path().join("revision"),
            entries,
            vec![WorkspaceFileOmission {
                path: std::path::PathBuf::new(),
                reason: WorkspaceFileOmissionReason::BoundedTree,
                link_target: None,
                bounded: Some(Arc::new(BoundedTreeOmission::new(tree, materialized))),
                directory_entries: None,
            }],
            brokk_bifrost_core::analyzer::tree_identity::HostExternalContext::default(),
            None,
        )
        .unwrap();
        let answer = |project: &RevisionImageProject| {
            brokk_bifrost_go::packages::GoWorkspacePathIndex::build(
                project,
                |_| Some("app".to_owned()),
                &brokk_bifrost_core::hash::HashSet::default(),
                Vec::new,
            )
            .read_answer()
        };
        assert_ne!(answer(&certified), answer(&unprovable));
    }

    #[test]
    #[hardwon("#22395: bounded package absence must cover hidden sources and metadata")]
    fn bounded_package_absence_matches_session_and_index() {
        use brokk_bifrost_analysis::revision_input::image::bounded_listing::{
            BoundedSets, GitTreeResolver,
        };
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
        for (case, import, expected) in [
            (
                "unrelated",
                "example.test/missing",
                GoWorkspacePackageStatus::Absent,
            ),
            (
                "subpackage",
                "example.test/app/sub",
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                "manifest",
                "example.test/missing",
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                "vendor",
                "example.test/missing",
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                "work",
                "example.test/missing",
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                "symlink",
                "example.test/missing",
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                "gitlink",
                "example.test/missing",
                GoWorkspacePackageStatus::Unknown,
            ),
            ("rootless", "otherpkg", GoWorkspacePackageStatus::Unknown),
        ] {
            let root = tempfile::tempdir().unwrap();
            let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
            let module = repo.blob(b"module example.test/app\n").unwrap();
            let source_text = "package app\nfunc Existing() { Missing() }\n";
            let main = repo.blob(source_text.as_bytes()).unwrap();
            let helper = repo.blob(b"package sub\n").unwrap();
            let mut child = repo.treebuilder(None).unwrap();
            child
                .insert(
                    if case == "manifest" {
                        "go.mod"
                    } else {
                        "helper.go"
                    },
                    if case == "manifest" { module } else { helper },
                    0o100644,
                )
                .unwrap();
            let child = child.write().unwrap();
            let mut builder = repo.treebuilder(None).unwrap();
            if case != "rootless" {
                builder.insert("go.mod", module, 0o100644).unwrap();
            }
            builder.insert("main.go", main, 0o100644).unwrap();
            match case {
                "unrelated" => {
                    builder.insert("other", child, 0o040000).unwrap();
                    builder.insert("README.md", helper, 0o100644).unwrap();
                }
                "subpackage" | "manifest" => {
                    builder.insert("sub", child, 0o040000).unwrap();
                }
                "vendor" => {
                    builder.insert("vendor", child, 0o040000).unwrap();
                }
                "work" => {
                    builder.insert("go.work", module, 0o100644).unwrap();
                }
                "symlink" => {
                    let link = repo.blob(b"sub").unwrap();
                    builder.insert("alias", link, 0o120000).unwrap();
                    builder.insert("sub", child, 0o040000).unwrap();
                }
                "gitlink" => {
                    let sig = git2::Signature::now("test", "test@example.test").unwrap();
                    let empty = repo.treebuilder(None).unwrap().write().unwrap();
                    let commit = repo
                        .commit(
                            None,
                            &sig,
                            &sig,
                            "fixture",
                            &repo.find_tree(empty).unwrap(),
                            &[],
                        )
                        .unwrap();
                    builder.insert("dep", commit, 0o160000).unwrap();
                }
                "rootless" => {
                    builder.insert("extra.go", helper, 0o100644).unwrap();
                }
                _ => unreachable!(),
            }
            let tree = builder.write().unwrap();
            let mut entries: Vec<(std::path::PathBuf, git2::Oid)> = vec![("main.go".into(), main)];
            if case != "rootless" {
                entries.push(("go.mod".into(), module));
            }
            let materialized: Vec<String> = entries
                .iter()
                .map(|(path, _)| path.to_str().unwrap().to_owned())
                .collect();
            let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
            let record = BoundedTreeOmission::new(tree, materialized);
            let resolver = GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree,
                    materialized: Arc::clone(record.materialized()),
                    overlay_present: Arc::clone(record.overlay_present()),
                    overlay_absent: Arc::clone(record.overlay_absent()),
                    digest: record.digest(),
                },
            )
            .unwrap();
            let omission = WorkspaceFileOmission {
                path: std::path::PathBuf::new(),
                reason: WorkspaceFileOmissionReason::BoundedTree,
                link_target: None,
                bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
                directory_entries: None,
            };
            let project = RevisionImageProject::from_bounded_tree(
                objects,
                tree.into(),
                root.path().join("revision"),
                entries,
                vec![omission],
                HostExternalContext::default(),
                None,
            )
            .unwrap();
            let go = GoAnalyzer::new(Arc::new(project));
            let cancellation = CancellationToken::new();
            assert!(
                matches!(
                    go.ensure_resolution_for_tool(&cancellation, &cancellation)
                        .unwrap(),
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ),
                "{case}"
            );
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let bounded = AnalyzerGoDefinitionProvider::bounded(&go, &session, None)
                .workspace_package_status(import);
            let ordinary =
                AnalyzerGoDefinitionProvider::new(&go, None).workspace_package_status(import);
            assert_eq!(bounded, expected, "session {case}");
            assert_eq!(ordinary, expected, "index {case}");
            if matches!(case, "unrelated" | "subpackage" | "rootless") {
                let file = ProjectFile::new(go.project().root(), "main.go");
                let tree = parse_go_tree(source_text).unwrap();
                let site = site_for(&file, source_text, "Missing()", "Missing");
                let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer: &go,
                    file: &file,
                    source: source_text,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                };
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let outcome = go_native_workspace_unqualified_call_resolution(query, &session);
                assert_eq!(outcome.is_some(), case != "rootless", "unqualified {case}");
            }
        }
    }

    /// A bounded image of `tree` listing only `entries`; `record_materialized`
    /// is what the omission record claims was listed.
    fn bounded_go_image(
        root: &std::path::Path,
        objects: &Arc<brokk_bifrost_analysis::revision_input::image::RevisionObjectDatabase>,
        tree: git2::Oid,
        entries: Vec<(std::path::PathBuf, git2::Oid)>,
        record_materialized: Vec<String>,
    ) -> std::io::Result<brokk_bifrost_analysis::revision_input::image::RevisionImageProject> {
        bounded_go_image_with(
            root,
            objects,
            tree,
            entries,
            record_materialized,
            |resolver| Arc::new(resolver),
            Vec::new(),
        )
    }

    /// [`bounded_go_image`] with the resolver wrapped by `wrap` and further
    /// omission rows beside the bounded-tree row.
    fn bounded_go_image_with(
        root: &std::path::Path,
        objects: &Arc<brokk_bifrost_analysis::revision_input::image::RevisionObjectDatabase>,
        tree: git2::Oid,
        entries: Vec<(std::path::PathBuf, git2::Oid)>,
        record_materialized: Vec<String>,
        wrap: impl FnOnce(
            brokk_bifrost_analysis::revision_input::image::bounded_listing::GitTreeResolver,
        )
            -> Arc<dyn brokk_bifrost_core::analyzer::project::BoundedListingResolver>,
        extra_omissions: Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
    ) -> std::io::Result<brokk_bifrost_analysis::revision_input::image::RevisionImageProject> {
        use brokk_bifrost_analysis::revision_input::image::RevisionImageProject;
        use brokk_bifrost_analysis::revision_input::image::bounded_listing::{
            BoundedSets, GitTreeResolver,
        };
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        let record = BoundedTreeOmission::new(tree, record_materialized);
        let resolver = GitTreeResolver::open(
            Arc::clone(objects),
            BoundedSets {
                tree,
                materialized: Arc::clone(record.materialized()),
                overlay_present: Arc::clone(record.overlay_present()),
                overlay_absent: Arc::clone(record.overlay_absent()),
                digest: record.digest(),
            },
        )
        .unwrap();
        let omission = WorkspaceFileOmission {
            path: std::path::PathBuf::new(),
            reason: WorkspaceFileOmissionReason::BoundedTree,
            link_target: None,
            bounded: Some(Arc::new(record.with_resolver(wrap(resolver)))),
            directory_entries: None,
        };
        let mut omissions = vec![omission];
        omissions.extend(extra_omissions);
        RevisionImageProject::from_bounded_tree(
            Arc::clone(objects),
            tree.into(),
            root.join("revision"),
            entries,
            omissions,
            brokk_bifrost_core::analyzer::tree_identity::HostExternalContext::default(),
            None,
        )
    }

    /// A Git tree holding `files` (slash paths), built bottom-up.
    fn go_tree(repo: &git2::Repository, files: &[(&str, git2::Oid)]) -> git2::Oid {
        let mut builder = repo.treebuilder(None).unwrap();
        let mut children = std::collections::BTreeMap::<&str, Vec<(&str, git2::Oid)>>::new();
        for (path, oid) in files {
            match path.split_once('/') {
                Some((dir, rest)) => children.entry(dir).or_default().push((rest, *oid)),
                None => {
                    builder.insert(*path, *oid, 0o100644).unwrap();
                }
            }
        }
        for (dir, below) in children {
            let child = go_tree(repo, &below);
            builder.insert(dir, child, 0o040000).unwrap();
        }
        builder.write().unwrap()
    }

    /// The workspace over a bounded image of `files`, of which `listed` are
    /// materialized, with resolution ready.
    fn bounded_workspace(
        root: &std::path::Path,
        repo: &git2::Repository,
        files: &[(&str, &[u8])],
        listed: &[&str],
        wrap: impl FnOnce(
            brokk_bifrost_analysis::revision_input::image::bounded_listing::GitTreeResolver,
        )
            -> Arc<dyn brokk_bifrost_core::analyzer::project::BoundedListingResolver>,
        extra_omissions: Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
    ) -> brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer {
        use brokk_bifrost_analysis::revision_input::image::RevisionObjectDatabase;
        let blobs = files
            .iter()
            .map(|(path, bytes)| (*path, repo.blob(bytes).unwrap()))
            .collect::<Vec<_>>();
        let tree = go_tree(repo, &blobs);
        let objects = Arc::new(RevisionObjectDatabase::new(repo, &[]));
        let entries = blobs
            .iter()
            .filter(|(path, _)| listed.contains(path))
            .map(|(path, oid)| (std::path::PathBuf::from(path), *oid))
            .collect();
        let project = bounded_go_image_with(
            root,
            &objects,
            tree,
            entries,
            listed.iter().map(|path| (*path).to_owned()).collect(),
            wrap,
            extra_omissions,
        )
        .unwrap();
        let workspace =
            brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::new(project),
                Default::default(),
            )
            .unwrap();
        let token = CancellationToken::new();
        assert!(matches!(
            workspace
                .analyzer()
                .ensure_resolution_for_tool(&token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        workspace
    }

    /// The session and the ordinary (index) answer for one import.
    fn session_and_index_status(
        go: &GoAnalyzer,
        import: &str,
    ) -> (GoWorkspacePackageStatus, GoWorkspacePackageStatus) {
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        (
            AnalyzerGoDefinitionProvider::bounded(go, &session, None)
                .workspace_package_status(import),
            AnalyzerGoDefinitionProvider::new(go, None).workspace_package_status(import),
        )
    }

    #[test]
    #[hardwon(
        "#22395: an uncertified bounded listing must not prove package absence in either branch"
    )]
    fn uncertified_bounded_listing_denies_absence_in_both_branches() {
        use brokk_bifrost_analysis::revision_input::image::RevisionObjectDatabase;
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let module = repo.blob(b"module example.test/app\n").unwrap();
        let main = repo.blob(b"package app\nfunc Existing() {}\n").unwrap();
        let helper = repo.blob(b"package sub\n").unwrap();
        let mut sub = repo.treebuilder(None).unwrap();
        sub.insert("helper.go", helper, 0o100644).unwrap();
        let sub = sub.write().unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("go.mod", module, 0o100644).unwrap();
        builder.insert("main.go", main, 0o100644).unwrap();
        builder.insert("sub", sub, 0o040000).unwrap();
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let entries = || vec![("go.mod".into(), module), ("main.go".into(), main)];
        for (case, record, expected) in [
            (
                "certified",
                vec!["go.mod".to_owned(), "main.go".to_owned()],
                GoWorkspacePackageStatus::Absent,
            ),
            (
                "record disagrees with the image",
                vec!["go.mod".to_owned()],
                GoWorkspacePackageStatus::Unknown,
            ),
        ] {
            let project = bounded_go_image(root.path(), &objects, tree, entries(), record).unwrap();
            assert_eq!(
                brokk_bifrost_core::analyzer::project::Project::configuration_listing_omissions_complete(
                    &project
                ),
                case == "certified",
                "{case}"
            );
            let go = GoAnalyzer::new(Arc::new(project));
            let cancellation = CancellationToken::new();
            go.ensure_resolution_for_tool(&cancellation, &cancellation)
                .unwrap();
            assert_eq!(
                session_and_index_status(&go, "example.test/missing"),
                (expected, expected),
                "{case}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#22395: a Unix directory name with a backslash spells a package path")]
    fn bounded_absence_covers_backslash_directory_names() {
        use brokk_bifrost_analysis::revision_input::image::RevisionObjectDatabase;
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let module = repo.blob(b"module example.test/app\n").unwrap();
        let main = repo.blob(b"package app\nfunc Existing() {}\n").unwrap();
        let helper = repo.blob(b"package b\n").unwrap();
        let mut folder = repo.treebuilder(None).unwrap();
        folder.insert("helper.go", helper, 0o100644).unwrap();
        let folder = folder.write().unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("go.mod", module, 0o100644).unwrap();
        builder.insert("main.go", main, 0o100644).unwrap();
        builder.insert("a\\b", folder, 0o040000).unwrap();
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let project = bounded_go_image(
            root.path(),
            &objects,
            tree,
            vec![("go.mod".into(), module), ("main.go".into(), main)],
            vec!["go.mod".to_owned(), "main.go".to_owned()],
        )
        .unwrap();
        let go = GoAnalyzer::new(Arc::new(project));
        let cancellation = CancellationToken::new();
        go.ensure_resolution_for_tool(&cancellation, &cancellation)
            .unwrap();
        for import in ["example.test/app/a/b", "example.test/missing"] {
            assert_eq!(
                session_and_index_status(&go, import),
                (
                    GoWorkspacePackageStatus::Unknown,
                    GoWorkspacePackageStatus::Unknown
                ),
                "{import}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#22395: a whole-listing absence read set must not replay unchanged over a bounded listing"
    )]
    fn full_listing_absence_receipt_changes_over_a_bounded_listing() {
        use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
        };
        use brokk_bifrost_analysis::revision_input::image::RevisionObjectDatabase;
        let root = tempfile::tempdir().unwrap();
        let live = root.path().join("live");
        std::fs::create_dir_all(&live).unwrap();
        std::fs::write(live.join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(live.join("main.go"), "package app\nfunc Existing() {}\n").unwrap();
        let token = CancellationToken::new();
        let full = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(brokk_bifrost_core::analyzer::project::FilesystemProject::new(&live).unwrap()),
            Default::default(),
        )
        .unwrap();
        full.analyzer()
            .ensure_resolution_for_tool(&token, &token)
            .unwrap();
        let go = resolve_analyzer::<GoAnalyzer>(full.analyzer()).unwrap();
        let (safe, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(go, || {
            go.workspace_package_absence_authority_for_import(
                "example.test/app/sub",
                &CancellationToken::new(),
            )
        });
        assert_eq!(safe, Ok(true));
        let keys = reads.keys().into_iter().collect::<Vec<_>>();
        assert!(
            keys.iter().all(|key| matches!(key,
                brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                    question: brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                        subject: FactSubject::Named { name }, ..
                    }, ..
                } if name.as_ref() == "listing-absence")),
            "a full listing records only the whole-listing fact: {keys:?}"
        );
        assert_eq!(keys.len(), 1);

        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let module = repo.blob(b"module example.test/app\n").unwrap();
        let main = repo.blob(b"package app\nfunc Existing() {}\n").unwrap();
        let helper = repo.blob(b"package sub\n").unwrap();
        let mut sub = repo.treebuilder(None).unwrap();
        sub.insert("helper.go", helper, 0o100644).unwrap();
        let sub = sub.write().unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("go.mod", module, 0o100644).unwrap();
        builder.insert("main.go", main, 0o100644).unwrap();
        builder.insert("sub", sub, 0o040000).unwrap();
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let bounded = bounded_go_image(
            root.path(),
            &objects,
            tree,
            vec![("go.mod".into(), module), ("main.go".into(), main)],
            vec!["go.mod".to_owned(), "main.go".to_owned()],
        )
        .unwrap();
        let next =
            WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(bounded), Default::default())
                .unwrap();
        next.analyzer()
            .ensure_resolution_for_tool(&token, &token)
            .unwrap();
        let verdict = verify_read_set(
            &next,
            &ChangedFacts::between(&full, &next),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(!verdict.is_unchanged(), "{verdict:?}");
    }

    #[test]
    #[hardwon("#22395: bounded absence receipts revalidate against omitted Go inputs")]
    fn bounded_absence_receipt_revalidates_tree_changes() {
        use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
        };
        use brokk_bifrost_analysis::revision_input::image::bounded_listing::{
            BoundedSets, GitTreeResolver,
        };
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let module = repo.blob(b"module example.test/app\n").unwrap();
        let main = repo.blob(b"package app\nfunc Existing() {}\n").unwrap();
        let source = repo.blob(b"package sub\n").unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let make = |case: &str| {
            let mut builder = repo.treebuilder(None).unwrap();
            builder.insert("go.mod", module, 0o100644).unwrap();
            builder.insert("main.go", main, 0o100644).unwrap();
            let mut child = repo.treebuilder(None).unwrap();
            if case == "manifest" {
                child.insert("go.mod", module, 0o100644).unwrap();
            } else {
                child.insert("helper.go", source, 0o100644).unwrap();
            }
            let child = child.write().unwrap();
            if case != "clean" {
                builder
                    .insert(
                        if case == "unrelated" { "other" } else { "sub" },
                        child,
                        0o040000,
                    )
                    .unwrap();
            }
            let tree = builder.write().unwrap();
            let record = BoundedTreeOmission::new(tree, vec!["go.mod".into(), "main.go".into()]);
            let resolver = GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree,
                    materialized: Arc::clone(record.materialized()),
                    overlay_present: Arc::clone(record.overlay_present()),
                    overlay_absent: Arc::clone(record.overlay_absent()),
                    digest: record.digest(),
                },
            )
            .unwrap();
            let omission = WorkspaceFileOmission {
                path: std::path::PathBuf::new(),
                reason: WorkspaceFileOmissionReason::BoundedTree,
                link_target: None,
                bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
                directory_entries: None,
            };
            let project = RevisionImageProject::from_bounded_tree(
                Arc::clone(&objects),
                tree.into(),
                root.path().join("revision"),
                vec![("go.mod".into(), module), ("main.go".into(), main)],
                vec![omission],
                HostExternalContext::default(),
                None,
            )
            .unwrap();
            let workspace =
                WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), Default::default())
                    .unwrap();
            let token = CancellationToken::new();
            assert!(matches!(
                workspace
                    .analyzer()
                    .ensure_resolution_for_tool(&token, &token)
                    .unwrap(),
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ));
            workspace
        };
        let base = make("clean");
        let go = resolve_analyzer::<GoAnalyzer>(base.analyzer()).unwrap();
        let (safe, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(go, || {
            go.workspace_package_absence_authority_for_import(
                "example.test/app/sub",
                &CancellationToken::new(),
            )
        });
        assert_eq!(safe, Ok(true));
        let keys = reads.keys().into_iter().filter(|key| matches!(key,
            brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                question: brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                    family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::GoWorkspacePaths,
                    language: Language::Go, subject: FactSubject::Named { name },
                }, ..
            } if name.as_ref() == "listing-absence" || name.as_ref() == "bounded-import-absence:example.test/app/sub"
        )).collect::<Vec<_>>();
        assert_eq!(keys.len(), 2);
        for (case, unchanged) in [("unrelated", true), ("source", false), ("manifest", false)] {
            let next = make(case);
            let verdict = verify_read_set(
                &next,
                &ChangedFacts::between(&base, &next),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            );
            assert_eq!(verdict.is_unchanged(), unchanged, "{case}: {verdict:?}");
        }
    }

    const GO_MOD: &[u8] = b"module example.test/app\n";
    const MAIN_GO: &[u8] = b"package app\nfunc Existing() {}\n";

    /// The recorded `bounded-*` and `listing-absence` fact names.
    fn absence_fact_names(
        keys: &[brokk_bifrost_analysis::analyzer::ReadKey],
    ) -> std::collections::BTreeSet<String> {
        keys.iter()
            .filter_map(|key| match key {
                brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                    question:
                        brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                            family:
                                brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::GoWorkspacePaths,
                            subject: FactSubject::Named { name },
                            ..
                        },
                    ..
                } => Some(name.to_string()),
                _ => None,
            })
            .collect()
    }

    #[test]
    #[hardwon(
        "#22395: a bounded dot-import absence receipt revalidates the import's candidate directories"
    )]
    fn bounded_dot_import_absence_receipt_revalidates_candidate_directories() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
        };
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let existing: &[u8] = b"package sub\nfunc Exported() {}\n";
        let listed = ["go.mod", "main.go", "sub/existing.go"];
        let make = |case: &str| {
            let mut files = vec![
                ("go.mod", GO_MOD),
                ("main.go", MAIN_GO),
                ("sub/existing.go", existing),
            ];
            let mut listed = listed.to_vec();
            match case {
                "alias" => {
                    files.push(("alt/go.mod", b"module example.test/app/sub\n"));
                    files.push(("alt/helper.go", b"package sub\n"));
                    listed.push("alt/go.mod");
                }
                "unrelated" => files.push(("other/helper.go", b"package other\n")),
                _ => (),
            }
            bounded_workspace(
                root.path(),
                &repo,
                &files,
                &listed,
                |resolver| Arc::new(resolver),
                Vec::new(),
            )
        };
        let dot_imports = ["example.test/app/sub".to_owned()];
        let authority = |workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer| {
            let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
            let file = ProjectFile::new(go.project().root(), "main.go");
            QueryReadReceipt::capture_deferred(go, || {
                go.workspace_unqualified_call_absence_authority(
                    &file,
                    &dot_imports,
                    &CancellationToken::new(),
                )
            })
        };
        let base = make("clean");
        let (safe, receipt) = authority(&base);
        assert_eq!(safe, Ok(true));
        let keys = receipt.captured_keys_for_test();
        let names = absence_fact_names(&keys);
        assert!(
            names.contains("bounded-import-absence:example.test/app/sub")
                && names.contains("bounded-dir-absence:"),
            "{names:?}"
        );
        for (case, unchanged) in [("unrelated", true), ("alias", false)] {
            let next = make(case);
            let verdict = verify_read_set(
                &next,
                &ChangedFacts::between(&base, &next),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            );
            assert_eq!(verdict.is_unchanged(), unchanged, "{case}: {verdict:?}");
            assert_eq!(authority(&next).0, Ok(unchanged), "{case}");
        }
    }

    #[test]
    #[hardwon(
        "#22395: an omitted local Go source blocks an external dot-import proof of the importer's directory"
    )]
    fn omitted_local_source_blocks_dot_import_directory_proof() {
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        for (case, hidden, expected) in [("clean", false, true), ("omitted sibling", true, false)] {
            let mut files = vec![("go.mod", GO_MOD), ("main.go", MAIN_GO)];
            if hidden {
                files.push(("hidden.go", b"package app\nfunc Ext() {}\n"));
            }
            let workspace = bounded_workspace(
                root.path(),
                &repo,
                &files,
                &["go.mod", "main.go"],
                |resolver| Arc::new(resolver),
                Vec::new(),
            );
            let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
            let file = ProjectFile::new(go.project().root(), "main.go");
            let token = CancellationToken::new();
            assert_eq!(
                go.workspace_dir_absence_authority(&file, &token),
                Ok(expected),
                "{case}"
            );
            assert_eq!(
                go.workspace_unqualified_call_absence_authority(
                    &file,
                    &["example.test/ext".to_owned()],
                    &token
                ),
                Ok(expected),
                "{case}"
            );
        }
    }

    #[test]
    #[hardwon("#22395: a not-selected omission denies bounded absence in both branches")]
    fn certified_bounded_listing_with_not_selected_omission_is_unknown_in_both_branches() {
        use brokk_bifrost_core::analyzer::project::{
            WorkspaceFileOmission, WorkspaceFileOmissionReason as Reason,
        };
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let not_selected = || WorkspaceFileOmission {
            path: "unselected".into(),
            reason: Reason::NotSelected,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        for (case, extra, expected) in [
            ("certified", Vec::new(), GoWorkspacePackageStatus::Absent),
            (
                "with a not-selected row",
                vec![not_selected()],
                GoWorkspacePackageStatus::Unknown,
            ),
        ] {
            let workspace = bounded_workspace(
                root.path(),
                &repo,
                &[("go.mod", GO_MOD), ("main.go", MAIN_GO)],
                &["go.mod", "main.go"],
                |resolver| Arc::new(resolver),
                extra,
            );
            let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
            assert_eq!(
                session_and_index_status(go, "example.test/missing"),
                (expected, expected),
                "{case}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#22395: a cancelled bounded absence proof records Cancelled, no absence fact, and poisons nothing"
    )]
    fn cancelled_bounded_absence_proof_records_cancelled_and_poisons_nothing() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let workspace = bounded_workspace(
            root.path(),
            &repo,
            &[("go.mod", GO_MOD), ("main.go", MAIN_GO)],
            &["go.mod", "main.go"],
            |resolver| Arc::new(resolver),
            Vec::new(),
        );
        let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let (answer, receipt) = QueryReadReceipt::capture_deferred(go, || {
            go.workspace_package_absence_authority_for_import("example.test/missing", &cancelled)
        });
        assert_eq!(answer, Err(crate::analyzer::go::BoundedAbsenceCancelled));
        let reasons = receipt.incomplete_reasons();
        assert!(
            reasons.contains(&QueryReadIncomplete::Cancelled),
            "{reasons:?}"
        );
        assert!(
            !reasons.iter().any(|reason| matches!(
                reason,
                QueryReadIncomplete::SemanticEvidenceUnavailable(_)
            )),
            "{reasons:?}"
        );
        let names = absence_fact_names(&receipt.captured_keys_for_test());
        assert!(
            names.is_empty(),
            "a stopped proof records no fact: {names:?}"
        );
        // The stop is not retained: the next uncancelled call answers like a
        // fresh analyzer.
        let token = CancellationToken::new();
        assert_eq!(
            go.workspace_package_absence_authority_for_import("example.test/missing", &token),
            Ok(true)
        );
        assert_eq!(
            session_and_index_status(go, "example.test/missing"),
            (
                GoWorkspacePackageStatus::Absent,
                GoWorkspacePackageStatus::Absent
            )
        );
    }

    #[test]
    #[hardwon("#22395: a transient object read error is not retained as a bounded absence answer")]
    fn transient_object_read_error_does_not_poison_bounded_absence() {
        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
        let workspace = bounded_workspace(
            root.path(),
            &repo,
            &[
                ("go.mod", GO_MOD),
                ("main.go", MAIN_GO),
                ("sub/helper.go", b"package sub\n"),
            ],
            &["go.mod", "main.go"],
            |resolver| Arc::new(resolver),
            Vec::new(),
        );
        // The tree that holds `helper.go`: its loose object goes away and
        // comes back, as a transient object database failure would.
        let mut sub_tree = None;
        repo.odb()
            .unwrap()
            .foreach(|oid| {
                if let Ok(tree) = repo.find_tree(*oid)
                    && tree.get_name("helper.go").is_some()
                {
                    sub_tree = Some(*oid);
                }
                true
            })
            .unwrap();
        let hex = sub_tree
            .expect("the sub tree is in the repository")
            .to_string();
        let loose = repo.path().join("objects").join(&hex[..2]).join(&hex[2..]);
        let parked = root.path().join("parked-object");
        std::fs::rename(&loose, &parked).unwrap();
        let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
        let token = CancellationToken::new();
        let failed =
            go.workspace_package_absence_authority_for_import("example.test/app/x", &token);
        std::fs::rename(&parked, &loose).unwrap();
        assert_eq!(failed, Ok(false), "the unreadable tree denies the proof");
        // `helper.go` is an omitted Go source of the root's `sub` package only;
        // `example.test/app/x` has no candidate directory that holds it, so the
        // restored object database must now prove the import absent.
        assert_eq!(
            go.workspace_package_absence_authority_for_import("example.test/app/x", &token),
            Ok(true),
            "the transient failure was retained"
        );
    }

    #[test]
    #[hardwon("#22395: resolverless bounded listings and opaque omissions deny absence")]
    fn session_go_absence_distinguishes_bounded_and_opaque_omissions() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason as Reason,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(
            root.path().join("main.go"),
            "package app\nfunc Existing() {}\n",
        )
        .unwrap();
        let omission = |reason| WorkspaceFileOmission {
            path: "hidden".into(),
            reason,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        for (rows, expected) in [
            (
                vec![omission(Reason::WalkError)],
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                vec![omission(Reason::BoundedTree)],
                GoWorkspacePackageStatus::Unknown,
            ),
            (
                vec![omission(Reason::BoundedTree), omission(Reason::WalkError)],
                GoWorkspacePackageStatus::Unknown,
            ),
        ] {
            let project = FileSetProject::from_listing(
                root.path(),
                ["go.mod".into(), "main.go".into()],
                rows,
            )
            .with_listing_certified(true);
            let go = GoAnalyzer::new(Arc::new(project));
            let cancellation = CancellationToken::new();
            let ready = go
                .ensure_resolution_for_tool(&cancellation, &cancellation)
                .unwrap();
            assert!(matches!(
                ready,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ));
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let result = AnalyzerGoDefinitionProvider::bounded(&go, &session, None)
                .workspace_package_status("example.test/missing");
            assert_eq!(result, expected);
        }
    }

    #[hardwon(
        "5c5d4e214494: go.mod edits reproject package identity and invalidate cached resolution state"
    )]
    #[test]
    fn go_mod_update_reprojects_workspace_package_identity() {
        let fixture = AnalyzerFixture::new(&[
            ("go.mod", "module example.com/old\n"),
            ("pkg/pkg.go", "package pkg\n\nfunc Kept() {}\n"),
        ]);
        let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer())
            .expect("fixture Go analyzer");
        let go_mod = ProjectFile::new(fixture.project_root(), "go.mod");
        let full_updates =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_update_count_for_test(
                &fixture.project_root(),
            );
        go_mod.write("go 1.26\n").unwrap();
        let invalid = go.update(&std::collections::BTreeSet::from([go_mod.clone()]));
        for (import_path, expected) in [
            ("example.com/old/pkg", GoWorkspacePackageStatus::Unknown),
            ("example.com/new/pkg", GoWorkspacePackageStatus::Unknown),
        ] {
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let status = AnalyzerGoDefinitionProvider::bounded(&invalid, &session, None)
                .workspace_package_status(import_path);
            assert!(matches!(
                session.finish(status),
                BoundedResolution::Complete { value, .. } if value == expected
            ));
        }
        assert_eq!(invalid.workspace_path_index_build_count_for_test(), 0);

        go_mod.write("module example.com/new\n").unwrap();
        let updated = invalid.update(&std::collections::BTreeSet::from([go_mod.clone()]));
        assert_eq!(
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_update_count_for_test(
                &fixture.project_root()
            ),
            full_updates + 2,
            "losing and then changing the module path must each rebuild"
        );

        for (import_path, expected) in [
            ("example.com/new/pkg", GoWorkspacePackageStatus::Present),
            ("example.com/old/pkg", GoWorkspacePackageStatus::Absent),
        ] {
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let status = AnalyzerGoDefinitionProvider::bounded(&updated, &session, None)
                .workspace_package_status(import_path);
            assert!(matches!(
                session.finish(status),
                BoundedResolution::Complete { value, .. } if value == expected
            ));
        }
        assert_eq!(
            updated.workspace_path_index_build_count_for_test(),
            0,
            "module-path reprojection must retain exact relational authority"
        );

        // A require-only edit keeps the module path, so it rekeys no
        // declaration: the update stays incremental, moves the byte baseline
        // that content-keyed caches and overlay authority read, and publishes
        // what a fresh build of the edited tree publishes.
        go_mod
            .write("module example.com/new\n\nrequire example.com/dep v1.2.3\n")
            .unwrap();
        let required = updated.update(&std::collections::BTreeSet::from([go_mod]));
        assert_eq!(
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_update_count_for_test(
                &fixture.project_root()
            ),
            full_updates + 2,
            "a require-only go.mod edit must not rebuild the workspace"
        );
        assert_ne!(
            required.workspace_content_identity(),
            updated.workspace_content_identity()
        );
        // The workspace content identity folds the analyzer configuration, so
        // the fresh build must use the configuration the fixture was built
        // with rather than a default that may differ (#13813).
        let fresh_config = fixture
            .analyzer
            .config()
            .expect("fixture workspace has a build configuration")
            .clone();
        let fresh_workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            std::sync::Arc::new(brokk_bifrost_core::analyzer::project::FilesystemProject::new(fixture.project_root()).unwrap()),
            fresh_config,
        )
        .expect("fresh workspace");
        let fresh =
            resolve_analyzer::<GoAnalyzer>(fresh_workspace.analyzer()).expect("fresh Go analyzer");
        assert_eq!(
            required.workspace_content_identity(),
            fresh.workspace_content_identity()
        );
        let definition_names = |go: &GoAnalyzer| {
            go.get_definitions("example.com/new/pkg.Kept")
                .iter()
                .map(|unit| (unit.fq_name(), unit.source().clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(definition_names(&required).len(), 1);
        assert_eq!(definition_names(&required), definition_names(fresh));
        for import_path in ["example.com/new/pkg", "example.com/old/pkg"] {
            let status = |go: &GoAnalyzer| {
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let status = AnalyzerGoDefinitionProvider::bounded(go, &session, None)
                    .workspace_package_status(import_path);
                match session.finish(status) {
                    BoundedResolution::Complete { value, .. } => value,
                    other => panic!("{import_path} must resolve completely: {other:?}"),
                }
            };
            assert_eq!(status(&required), status(fresh), "{import_path}");
        }
    }

    #[hardwon(
        "c51b249c4f34: parameter binding uses exact callable spans and preserves descriptor copies"
    )]
    #[test]
    fn go_parameter_binding_uses_exact_callable_spans_and_preserves_descriptor_copies() {
        let source = r#"package main
type Cell struct{}
type Other struct{}
func Values(first, second *Cell, value Cell, slice []int, mapping map[int]int, channel chan int, callback func(), boxed interface{}, array [1]int, unknown Missing) {}
func (Cell) Same(value *Cell) {}
func (Other) Same(value Cell) {}
func init() {
    _ = func(value *Cell) {}
    _ = func(value Cell) {}
}
"#;
        let file = ProjectFile::new(std::env::temp_dir(), "parameter-binding.go");
        let tree = parse_tree_for_language(&file, Language::Go, source).expect("Go fixture parses");
        let mut pending = vec![tree.root_node()];
        let mut callables = Vec::new();
        while let Some(node) = pending.pop() {
            if matches!(
                node.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            ) {
                callables.push(node);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        callables.sort_by_key(Node::start_byte);
        let expected = [
            vec![
                Some(true),
                Some(true),
                Some(false),
                Some(false),
                Some(false),
                Some(false),
                Some(false),
                Some(false),
                Some(false),
                None,
            ],
            vec![Some(true)],
            vec![Some(false)],
            vec![],
            vec![Some(true)],
            vec![Some(false)],
        ];
        let backing_expected = [
            vec![
                Some(false),
                Some(false),
                Some(false),
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(false),
                Some(false),
                None,
            ],
            vec![Some(false)],
            vec![Some(false)],
            vec![],
            vec![Some(false)],
            vec![Some(false)],
        ];
        assert_eq!(callables.len(), expected.len());
        assert_eq!(callables.len(), backing_expected.len());
        for ((callable, expected), backing_expected) in
            callables.into_iter().zip(expected).zip(backing_expected)
        {
            for (ordinal, (expected, backing_expected)) in expected
                .into_iter()
                .chain([None])
                .zip(backing_expected.into_iter().chain([None]))
                .enumerate()
            {
                assert_eq!(
                    parameter_binds_by_reference_at_span(
                        &file,
                        source,
                        callable.start_byte(),
                        callable.end_byte(),
                        ordinal
                    ),
                    expected,
                    "exact callable {:?}, ordinal {ordinal}",
                    callable.range()
                );
                assert_eq!(
                    parameter_preserves_backing_at_span(
                        &file,
                        source,
                        callable.start_byte(),
                        callable.end_byte(),
                        ordinal
                    ),
                    backing_expected,
                    "exact callable {:?}, backing ordinal {ordinal}",
                    callable.range()
                );
            }
            assert_eq!(
                parameter_binds_by_reference_at_span(
                    &file,
                    source,
                    callable.start_byte(),
                    callable.end_byte() - 1,
                    0
                ),
                None
            );
            assert_eq!(
                parameter_preserves_backing_at_span(
                    &file,
                    source,
                    callable.start_byte(),
                    callable.end_byte() - 1,
                    0
                ),
                None
            );
        }
        let recovery = "package main\nfunc broken(value *Cell) { @ }";
        assert_eq!(
            parameter_binds_by_reference_at_span(&file, recovery, 13, recovery.len(), 0),
            None
        );
        assert_eq!(
            parameter_preserves_backing_at_span(&file, recovery, 13, recovery.len(), 0),
            None
        );
    }

    #[hardwon(
        "18b213945166: parameter references use exact result ordinals and do not treat shadowed primitives as builtins"
    )]
    #[test]
    fn go_parameter_reference_free_uses_exact_ordinals_and_unshadowed_primitives() {
        let source = r#"package main

type Cell struct{}
type Alias = int
type Box[T any] struct{}
type Left struct{}
type Right struct{}

func Values(first, second int, flag bool, text string, pointer *Cell, slice []int, values map[int]int, channel chan int, callback func(), boxed interface{}, aggregate struct{}, array [1]int) {}
func AliasParameter(value Alias) {}
func Variadic(values ...int) {}
func Generic[T any](value T) {}
func (box Box[T]) GenericReceiver(value int) {}
func (Left) Build(value int) {}
func (Right) Build(value *Cell) {}
"#;
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[("go.mod", "module example.com/app\n"), ("main.go", source)],
        );
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "main.go");

        let values = indexed_go_function_at_start(analyzer, &file, source, "func Values(");
        for (ordinal, expected) in [
            (0, Some(true)), // first
            (1, Some(true)), // second, grouped with first
            (2, Some(true)), // bool
            (3, None),       // string
            (4, None),       // pointer
            (5, None),       // slice
            (6, None),       // map
            (7, None),       // channel
            (8, None),       // function
            (9, None),       // interface
            (10, None),      // struct
            (11, None),      // array
            (12, None),      // out of range
        ] {
            assert_eq!(
                parameter_is_reference_free_at_ordinal(analyzer, &file, source, &values, ordinal,),
                expected,
                "Values parameter ordinal {ordinal}",
            );
        }

        for (marker, expected, reason) in [
            ("func AliasParameter(", None, "named alias"),
            ("func Variadic(", None, "variadic parameter"),
            ("func Generic[", None, "type parameter"),
            (
                "func (box Box[T]) GenericReceiver(",
                None,
                "generic receiver",
            ),
        ] {
            let function = indexed_go_function_at_start(analyzer, &file, source, marker);
            assert_eq!(
                parameter_is_reference_free_at_ordinal(analyzer, &file, source, &function, 0),
                expected,
                "{reason}",
            );
        }

        let left = indexed_go_function_at_start(analyzer, &file, source, "func (Left) Build(");
        let right = indexed_go_function_at_start(analyzer, &file, source, "func (Right) Build(");
        assert_eq!(
            parameter_is_reference_free_at_ordinal(analyzer, &file, source, &left, 0),
            Some(true),
            "the exact Left.Build declaration has a primitive parameter",
        );
        assert_eq!(
            parameter_is_reference_free_at_ordinal(analyzer, &file, source, &right, 0),
            None,
            "the exact Right.Build declaration has a pointer parameter",
        );

        let shadowed_source = r#"package main

type Cell struct{}
type int *Cell

func Shadowed(value int) {}
"#;
        let shadowed_fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/app\n"),
                ("main.go", shadowed_source),
            ],
        );
        let shadowed_analyzer = shadowed_fixture.analyzer.analyzer();
        let shadowed_file = ProjectFile::new(shadowed_fixture.project_root(), "main.go");
        let shadowed = indexed_go_function_at_start(
            shadowed_analyzer,
            &shadowed_file,
            shadowed_source,
            "func Shadowed(",
        );
        assert_eq!(
            parameter_is_reference_free_at_ordinal(
                shadowed_analyzer,
                &shadowed_file,
                shadowed_source,
                &shadowed,
                0,
            ),
            None,
            "a package declaration shadowing int must stay unknown",
        );
    }

    #[hardwon(
        "78664013705a: unsupported and recovered result types abstain without guessed receiver identity"
    )]
    #[test]
    fn go_result_binding_abstains_on_aliases_generics_type_parameters_and_recovery() {
        let source = r#"package main

type NamedSlice []byte
type Alias = []byte
type GenericBox[T any] struct{}

func AliasResult() Alias { return nil }
func NamedSliceResult() NamedSlice { return nil }
func GenericResult() GenericBox[int] { return GenericBox[int]{} }
func GenericPointer() *GenericBox[int] { return nil }
func GenericSlice() []GenericBox[int] { return nil }
func TypeParameterShadow[Shadow any]() Shadow {
    var zero Shadow
    return zero
}
func (box GenericBox[T]) GenericReceiver() NamedSlice { return nil }
func Recovery() *NamedSlice {
    @@@
    return nil
}
"#;
        let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", source)]);
        prepare_fixture(&fixture);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "main.go");

        for (marker, expected, reason) in [
            ("func AliasResult()", None, "type alias"),
            ("func NamedSliceResult()", Some(true), "direct named slice"),
            ("func GenericResult()", None, "instantiated generic nominal"),
            (
                "func GenericPointer()",
                Some(true),
                "pointer outer shape remains known with a generic element",
            ),
            (
                "func GenericSlice()",
                Some(true),
                "slice outer shape remains known with a generic element",
            ),
            ("func TypeParameterShadow", None, "type parameter shadowing"),
            (
                "func (box GenericBox[T]) GenericReceiver()",
                None,
                "generic receiver",
            ),
            ("func Recovery()", None, "parser recovery"),
        ] {
            let function = indexed_go_function_at_start(analyzer, &file, source, marker);
            assert_eq!(
                result_binds_by_reference_at_ordinal(analyzer, &file, source, &function, 0),
                expected,
                "{reason}",
            );
        }
    }

    #[hardwon("78664013705a: result binding follows the selected Go return ordinal")]
    #[test]
    fn go_result_binding_modes_follow_exact_result_ordinals() {
        let source = r#"package main

type NamedStruct struct{}

func Shapes() (*NamedStruct, struct{}, [2]byte, []byte, map[string]int, chan int) {
    return nil, struct{}{}, [2]byte{}, nil, nil, nil
}
func NamedValue() NamedStruct { return NamedStruct{} }
func Scalar() int { return 0 }
func Grouped() (first, second []byte, third [2]byte, fourth, fifth struct{}) {
    return nil, nil, [2]byte{}, struct{}{}, struct{}{}
}
"#;
        let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", source)]);
        prepare_fixture(&fixture);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "main.go");

        let shapes = indexed_go_function_at_start(analyzer, &file, source, "func Shapes()");
        for (ordinal, expected) in [
            (0, Some(true)),  // pointer
            (1, Some(false)), // struct
            (2, Some(false)), // array
            (3, Some(true)),  // slice
            (4, Some(true)),  // map
            (5, Some(true)),  // channel
            (6, None),        // out of range
        ] {
            assert_eq!(
                result_binds_by_reference_at_ordinal(analyzer, &file, source, &shapes, ordinal,),
                expected,
                "Shapes result ordinal {ordinal}",
            );
        }

        let named = indexed_go_function_at_start(analyzer, &file, source, "func NamedValue()");
        assert_eq!(
            result_binds_by_reference_at_ordinal(analyzer, &file, source, &named, 0),
            Some(false),
            "a direct same-file named struct is inline",
        );

        let scalar = indexed_go_function_at_start(analyzer, &file, source, "func Scalar()");
        assert_eq!(
            result_binds_by_reference_at_ordinal(analyzer, &file, source, &scalar, 0),
            None,
            "a scalar result has no proven reference or inline aggregate shape",
        );
        assert_eq!(
            result_binds_by_reference_at_ordinal(analyzer, &file, source, &scalar, 1),
            None,
            "a scalar result has no ordinal one",
        );

        let grouped = indexed_go_function_at_start(analyzer, &file, source, "func Grouped()");
        for (ordinal, expected) in [
            (0, Some(true)),  // first
            (1, Some(true)),  // second, grouped with first
            (2, Some(false)), // third
            (3, Some(false)), // fourth
            (4, Some(false)), // fifth, grouped with fourth
            (5, None),        // out of range
        ] {
            assert_eq!(
                result_binds_by_reference_at_ordinal(analyzer, &file, source, &grouped, ordinal,),
                expected,
                "Grouped result ordinal {ordinal}",
            );
        }
    }

    #[hardwon("78664013705a: same-named methods use the exact declaration identity")]
    #[test]
    fn go_result_binding_uses_exact_same_named_method_declaration() {
        let source = r#"package main

type Left struct{}
type Right struct{}

func (Left) Build() []byte { return nil }
func (Right) Build() struct{} { return struct{}{} }
"#;
        let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", source)]);
        prepare_fixture(&fixture);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "main.go");
        let left = indexed_go_function_at_start(analyzer, &file, source, "func (Left) Build()");
        let right = indexed_go_function_at_start(analyzer, &file, source, "func (Right) Build()");

        assert_eq!(
            result_binds_by_reference_at_ordinal(analyzer, &file, source, &left, 0),
            Some(true),
            "the Left.Build declaration returns a slice",
        );
        assert_eq!(
            result_binds_by_reference_at_ordinal(analyzer, &file, source, &right, 0),
            Some(false),
            "the Right.Build declaration returns a struct",
        );
    }

    #[hardwon(
        "43a2c41d9d02: partial Go snapshots preserve valid declarations and keep missing packages unknown"
    )]
    #[test]
    fn partial_go_workspace_snapshot_keeps_valid_declarations_and_unknown_absence() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/app\n"),
                ("valid/valid.go", "package valid\n\nfunc Kept() {}\n"),
                ("broken/broken.go", "\0not parseable source"),
            ],
        );
        let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer())
            .expect("fixture Go analyzer");
        let valid_file = ProjectFile::new(fixture.project_root(), "valid/valid.go");
        let definitions = go.get_definitions("example.com/app/valid.Kept");
        let [definition] = definitions.as_slice() else {
            panic!(
                "the valid blob must remain published in the partial snapshot: {definitions:#?}"
            );
        };
        assert_eq!(definition.source(), &valid_file);

        for (import_path, expected) in [
            ("example.com/app/valid", GoWorkspacePackageStatus::Present),
            ("example.com/app/broken", GoWorkspacePackageStatus::Unknown),
        ] {
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let status = AnalyzerGoDefinitionProvider::bounded(go, &session, None)
                .workspace_package_status(import_path);
            assert!(matches!(
                session.finish(status),
                BoundedResolution::Complete { value, .. } if value == expected
            ));
        }
        assert_eq!(
            go.workspace_path_index_build_count_for_test(),
            0,
            "partial package authority must remain a relational snapshot answer"
        );
    }

    #[hardwon(
        "5c5d4e214494: invalid go.mod makes package absence unknown instead of authoritative"
    )]
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14788: a denied package placement rode an admitted same-OID sibling"
    )]
    fn go_module_refusal_blocks_exact_consumers() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::{fs, sync::Arc};

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        for dir in ["bad", "good", "syntax"] {
            fs::create_dir(root.path().join(dir)).unwrap();
        }
        fs::write(root.path().join("go.mod"), "module example.com/app\n").unwrap();
        fs::write(outside.path().join("go.mod"), "module example.com/escape\n").unwrap();
        for dir in ["bad", "syntax"] {
            std::os::unix::fs::symlink(
                outside.path().join("go.mod"),
                root.path().join(dir).join("go.mod"),
            )
            .unwrap();
        }
        let shared = "package pkg\nfunc Make() int { return 1 }\n";
        fs::write(root.path().join("good/pkg.go"), shared).unwrap();
        fs::write(root.path().join("bad/pkg.go"), shared).unwrap();
        fs::write(
            root.path().join("syntax/pkg.go"),
            "package pkg\nfunc broken( {\n",
        )
        .unwrap();
        let imports = "package main\nimport \"example.com/app/bad\"\nfunc Run(value int) error { bad.Make(); return nil }\n";
        fs::write(root.path().join("main.go"), imports).unwrap();
        let dot_source = "package main\nimport . \"example.com/app/bad\"\nfunc Dot() { Make() }\n";
        fs::write(root.path().join("dot.go"), dot_source).unwrap();
        let project: Arc<dyn brokk_bifrost_core::analyzer::project::Project> =
            Arc::new(FilesystemProject::new(root.path().to_path_buf()).unwrap());
        let project_root = project.root().to_path_buf();
        let go = GoAnalyzer::new(Arc::clone(&project));
        let bad = ProjectFile::new(&project_root, "bad/pkg.go");
        let syntax = ProjectFile::new(&project_root, "syntax/pkg.go");
        let main = ProjectFile::new(&project_root, "main.go");
        assert!(go.definitions("example.com/app/good.Make").next().is_some());
        assert!(go.definitions("example.com/app/bad.Make").next().is_none());
        assert!(go.definitions("example.com/escape.Make").next().is_none());
        assert!(!go.is_analyzed(&bad));
        assert!(
            go.parse_errors(&syntax)
                .is_some_and(|errors| !errors.is_empty())
        );
        assert!(!go.workspace_package_inventory_complete());
        let report = go.semantic_diagnostics(&bad, shared);
        assert_eq!(
            report.status(),
            brokk_bifrost_core::analyzer::model::SemanticDiagnosticReportStatus::Incomplete
        );
        assert!(report.diagnostics().is_empty());

        bad.write("package pkg\nfunc EditedOnly() {}\n").unwrap();
        let request = GoAnalyzer::new(Arc::new(
            FilesystemProject::new(project_root.clone()).unwrap(),
        ));
        assert!(!request.is_analyzed(&bad));
        assert!(
            request
                .definitions("example.com/app/bad.EditedOnly")
                .next()
                .is_none()
        );

        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&go);
        let ordinary = AnalyzerGoDefinitionProvider::new(&go, None);
        let namespaces = go_definition_import_namespaces(&ordinary, scope.token(), &go, &main);
        assert!(namespaces.unavailable_targets.contains(&bad));
        assert!(namespaces.aliases.is_empty());
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let selected = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
        let namespaces = go_definition_import_namespaces(&selected, scope.token(), &go, &main);
        assert!(namespaces.unavailable_targets.contains(&bad));
        assert!(namespaces.aliases.is_empty());
        let run = go.definitions("example.com/app.Run").next().unwrap();
        assert_eq!(
            parameter_is_reference_free_at_ordinal(&go, &main, imports, &run, 0),
            None
        );
        assert!(crate::analyzer::go_native_error_result_obligation(&go, &run, 0).is_none());
        let dot = ProjectFile::new(&project_root, "dot.go");
        assert!(go_dot_import_paths(&go, &selected, scope.token(), &dot).is_none());
        let tree = parse_go_tree(imports).unwrap();
        let call_offset = imports.find("bad.Make()").unwrap();
        let mut call = tree
            .root_node()
            .descendant_for_byte_range(call_offset, call_offset + "bad.Make()".len())
            .unwrap();
        while call.kind() != "call_expression" {
            call = call.parent().expect("fixture call expression");
        }
        assert_eq!(
            go_call_result_count(&ordinary, scope.token(), &go, &main, imports, call),
            None
        );
        assert!(
            scope
                .captured_read_incompleteness()
                .iter()
                .any(|cause| matches!(cause, QueryReadIncomplete::SemanticEvidenceUnavailable(_)))
        );
    }

    #[test]
    #[hardwon("#14788: a denied Go placement read oversized source for syntax-only diagnostics")]
    fn syntax_only_diagnostics_skip_oversized_refused_go_source() {
        use brokk_bifrost_analysis::analyzer::source_admission::MAX_SOURCE_BYTES;
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        use std::io::{Read, Write};
        use std::{fs, sync::Arc};

        let root = tempfile::tempdir().unwrap();
        let syntax_error = "package pkg\nfunc broken( {\n";
        fs::create_dir(root.path().join("pkg")).unwrap();
        fs::write(root.path().join("go.mod"), "module example.com/app\n").unwrap();
        fs::write(root.path().join("pkg/go.mod"), [0xff]).unwrap();
        fs::write(root.path().join("pkg/small.go"), syntax_error).unwrap();
        {
            let mut file = fs::File::create(root.path().join("pkg/oversized.go")).unwrap();
            file.write_all(syntax_error.as_bytes()).unwrap();
            // Short lines keep source admission from masking the read limit.
            std::io::copy(
                &mut std::io::repeat(b'\n').take(MAX_SOURCE_BYTES as u64),
                &mut file,
            )
            .unwrap();
        }
        let project = Arc::new(FilesystemProject::new(root.path().to_path_buf()).unwrap());
        let oversized = ProjectFile::new(project.root(), "pkg/oversized.go");
        let small = ProjectFile::new(project.root(), "pkg/small.go");
        let go = GoAnalyzer::new(project);
        assert!(!go.is_analyzed(&oversized));
        assert!(go.parse_errors(&oversized).is_none());
        assert!(
            go.parse_errors(&small)
                .is_some_and(|errors| !errors.is_empty())
        );
    }

    #[test]
    #[hardwon("#14788: a refused named import hid unrelated dot-import members")]
    fn go_dot_imports_only_depend_on_dot_import_availability() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/app\n"),
                ("good/good.go", "package good\nfunc Exported() {}\n"),
                ("bad/go.mod", "go 1.26\nmodule invalid extra\n"),
                ("bad/bad.go", "package bad\nfunc Exported() {}\n"),
                (
                    "mixed.go",
                    "package app\nimport bad \"example.com/app/bad\"\nimport . \"example.com/app/good\"\nfunc Mixed() { bad.Exported(); Exported() }\n",
                ),
                (
                    "blocked.go",
                    "package app\nimport . \"example.com/app/bad\"\nimport . \"example.com/app/good\"\nfunc Blocked() { Exported() }\n",
                ),
            ],
        );
        let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer()).unwrap();
        let root = fixture.project_root();
        let mixed = ProjectFile::new(&root, "mixed.go");
        let blocked = ProjectFile::new(&root, "blocked.go");
        let good = ProjectFile::new(&root, "good/good.go");
        let bad = ProjectFile::new(&root, "bad/bad.go");
        let scope = AnalyzerQueryScope::new(go);
        let ordinary = AnalyzerGoDefinitionProvider::new(go, None);
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let selected = AnalyzerGoDefinitionProvider::bounded(go, &session, None);
        for provider in [&ordinary, &selected] {
            let token = scope.token();
            let namespaces = go_definition_import_namespaces(provider, token, go, &mixed);
            assert!(namespaces.unavailable_targets.contains(&bad));
            assert_eq!(
                go_dot_import_paths(go, provider, token, &mixed),
                Some(vec!["example.com/app/good".to_owned()])
            );
            let candidates = go_unqualified_package_member_candidates(
                provider,
                token,
                go,
                &mixed,
                "example.com/app",
                "Exported",
            );
            let [target] = candidates.as_slice() else {
                panic!("expected the readable dot-import member: {candidates:?}");
            };
            assert_eq!(target.source(), &good);
            assert!(go_dot_import_paths(go, provider, token, &blocked).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14788: the nearest-module memo survived identity-only refresh"
    )]
    fn go_module_refusal_memo_recovers_on_path_only_refresh() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project as _};
        use brokk_bifrost_go::packages::go_package_identity_available;
        use std::{fs, sync::Arc};

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_manifest = outside.path().join("go.mod");
        fs::write(&outside_manifest, "module example.com/escape\n").unwrap();
        let manifest = root.path().join("go.mod");
        std::os::unix::fs::symlink(&outside_manifest, &manifest).unwrap();
        fs::write(
            root.path().join("file.go"),
            "package pkg\nfunc Healthy() {}\n",
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root.path().to_path_buf()).unwrap());
        let project_root = project.root().to_path_buf();
        let go = GoAnalyzer::new(project);
        let file = ProjectFile::new(&project_root, "file.go");
        assert!(!go_package_identity_available(&file));
        fs::remove_file(&manifest).unwrap();
        fs::write(&manifest, "module example.com/healthy\n").unwrap();
        assert!(!go_package_identity_available(&file));
        go.invalidate_cached_file_identities_for(
            &[ProjectFile::new(&project_root, "go.mod")]
                .into_iter()
                .collect(),
        );
        assert!(go_package_identity_available(&file));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14788: an undecodable vendor listing kept the identity digest of a readable listing"
    )]
    fn vendor_listing_decode_transition_rebuilds_package_placement() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/app\n"),
                (
                    "vendor/modules.txt",
                    "# example.com/dep v1.0.0\nexample.com/dep\n",
                ),
                (
                    "vendor/example.com/dep/dep.go",
                    "package dep\nfunc Exported() {}\n",
                ),
            ],
        );
        let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer()).unwrap();
        let listing = ProjectFile::new(fixture.project_root(), "vendor/modules.txt");
        let source = ProjectFile::new(fixture.project_root(), "vendor/example.com/dep/dep.go");
        assert!(go.is_analyzed(&source));
        std::fs::write(listing.abs_path(), [0xff]).unwrap();
        let changed = [listing.clone()].into_iter().collect();
        let invalid = go.update(&changed);
        assert!(!invalid.is_analyzed(&source));
        assert!(!invalid.workspace_package_inventory_complete());
        listing
            .write("# example.com/dep v1.2.0\nexample.com/dep\n")
            .unwrap();
        let repaired = invalid.update(&changed);
        assert!(repaired.is_analyzed(&source));
        assert!(
            repaired
                .definitions("example.com/dep.Exported")
                .next()
                .is_some()
        );
    }

    #[test]
    fn workspace_package_inventory_is_incomplete_for_invalid_go_mod() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[("go.mod", "go 1.26\n"), ("pkg/pkg.go", "package pkg\n")],
        );
        let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer())
            .expect("fixture Go analyzer");
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let status = AnalyzerGoDefinitionProvider::bounded(go, &session, None)
            .workspace_package_status("example.com/app/pkg");
        assert!(matches!(
            session.finish(status),
            BoundedResolution::Complete {
                value: GoWorkspacePackageStatus::Unknown,
                ..
            }
        ));
        assert_eq!(go.workspace_path_index_build_count_for_test(), 0);
    }

    mod native_definition_tests {
        use super::*;
        use crate::analyzer::go::native_points::{
            resolve_go_definition_bounded, resolve_go_definition_with_evidence_bounded,
        };
        use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
        fn resolve_native_definition(
            analyzer: &dyn IAnalyzer,
            file: &ProjectFile,
            source: &str,
            tree: Option<&Tree>,
            site: &ResolvedReferenceSite,
        ) -> crate::analyzer::go::native_points::GoNativeDefinitionResolution {
            let token = CancellationToken::new();
            let outcome = analyzer
                .ensure_resolution_for_tool(&token, &token)
                .expect("prepare Go resolution");
            assert!(
                matches!(
                    outcome,
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ),
                "{outcome:?}"
            );
            let result = resolve_go_definition_with_evidence_bounded(
                BoundedReceiverQuery {
                    analyzer,
                    file,
                    source,
                    tree,
                    site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            );
            let BoundedResolution::Complete { value, .. } = result else {
                panic!("native definition lookup should complete: {result:#?}");
            };
            value
        }
        #[test]
        #[hardwon(
            "#18832: a self-reading reassignment of a Go := local fed its write join back into its own static type, so lookups stopped with CyclicPrefixDependency"
        )]
        fn inferred_local_self_writes_resolve_receiver_and_member() {
            let prefix = r#"package main
type Command struct { parent *Command }
func (c *Command) Parent() *Command { return c.parent }
func (c *Command) Elem() *Command { return c.parent }
func (c *Command) Name() string { return "" }
func (c *Command) Command(name string) *Command { return c.parent }
func makeCommand(c *Command) *Command { return c }
"#;
            let rows = [
                (
                    "func use(c *Command) { t := makeCommand(c); for t.Parent() != nil { t = t.Elem() }; _ = t.Name() }",
                    "t.Name()",
                    "t",
                    "Name",
                    "example.com/app.Command.Name",
                ),
                (
                    "func use(c *Command) { p := c; for p.Parent() != nil { p = p.Parent() } }",
                    "p.Parent()",
                    "p",
                    "Parent",
                    "example.com/app.Command.Parent",
                ),
                (
                    "func use(c *Command) { pCmd := c; for pCmd.parent != nil { pCmd = pCmd.parent } }",
                    "pCmd.parent",
                    "pCmd",
                    "parent",
                    "example.com/app.Command.parent",
                ),
                (
                    "func use(c *Command, args []string, name string) { parent := c; for _, arg := range args { child := parent.Command(name); parent, name = child, arg } }",
                    "parent.Command(name)",
                    "parent",
                    "Command",
                    "example.com/app.Command.Command",
                ),
                (
                    "func use(c *Command) { var p *Command = c; for p.Parent() != nil { p = p.Parent() } }",
                    "p.Parent()",
                    "p",
                    "Parent",
                    "example.com/app.Command.Parent",
                ),
                (
                    "func use(p *Command) { for p.Parent() != nil { p = p.Parent() } }",
                    "p.Parent()",
                    "p",
                    "Parent",
                    "example.com/app.Command.Parent",
                ),
            ];
            for (body, expression, receiver, member, target) in rows {
                let source = format!("{prefix}{body}\n");
                let fixture = AnalyzerFixture::new_for_language(
                    Language::Go,
                    &[("go.mod", "module example.com/app\n"), ("main.go", &source)],
                );
                let file = ProjectFile::new(fixture.project_root(), "main.go");
                let tree = parse_go_tree(&source).unwrap();
                for focus in [receiver, member] {
                    let site = site_for(&file, &source, expression, focus);
                    let value =
                        resolve_native_receiver(&fixture, &file, &source, &tree, &site).outcome;
                    assert_eq!(
                        value.status,
                        DefinitionLookupStatus::Resolved,
                        "{body} {focus}: {value:#?}"
                    );
                    if focus == receiver {
                        assert!(value.lexical_definition.is_some(), "{body}: {value:#?}");
                    } else {
                        assert!(!value.definitions.is_empty(), "{body}: {value:#?}");
                    }
                    assert!(
                        !format!("{value:?}").contains("CyclicPrefixDependency"),
                        "{value:#?}"
                    );
                    if focus == member {
                        assert!(
                            value.definitions.iter().any(|d| d.fq_name() == target),
                            "{body}: {value:#?}"
                        );
                    }
                }
            }
        }

        #[test]
        fn unavailable_go_initializer_remains_incomplete() {
            let source = r#"package main
import "example.invalid/missing"
type Command struct{}
func (c *Command) Parent() *Command { return c }
func use(c *Command) { p := missing.Make(); p = c; _ = p.Parent() }
"#;
            let fixture = AnalyzerFixture::new_for_language(
                Language::Go,
                &[("go.mod", "module example.com/app\n"), ("main.go", source)],
            );
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).unwrap();
            let site = site_for(&file, source, "p.Parent()", "Parent");
            let value = resolve_native_receiver(&fixture, &file, source, &tree, &site).outcome;
            assert!(
                matches!(
                    value.status,
                    DefinitionLookupStatus::Incomplete
                        | DefinitionLookupStatus::Unavailable
                        | DefinitionLookupStatus::UnresolvableImportBoundary
                ),
                "{value:#?}"
            );
        }

        #[test]
        fn bounded_go_wide_deep_walk_honors_mid_walk_cancellation() {
            let statements = (0..96)
                .map(|index| format!("    value{index} := {index}\n    _ = value{index}\n"))
                .collect::<String>();
            let expression = format!("{}service{}.Run()", "(".repeat(24), ")".repeat(24));
            let source = format!(
                "package main\n\ntype Service struct{{}}\nfunc (Service) Run() {{}}\n\nfunc use(service Service) {{\n{statements}    {expression}\n}}\n"
            );
            let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", &source)]);
            prepare_fixture(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(&source).expect("Go tree");
            let site = site_for(&file, &source, &expression, "Run");
            let complete = resolve_go_definition_bounded(
                BoundedReceiverQuery {
                    analyzer: fixture.analyzer.analyzer(),
                    file: &file,
                    source: &source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            );
            let BoundedResolution::Complete { value, .. } = complete else {
                panic!("uncancelled lookup must complete: {complete:#?}");
            };
            assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:#?}");
            assert_eq!(value.definitions.len(), 1, "{value:#?}");

            // A poll sweep on this fixture measured 8192 checks inside resolution
            // (28 rounds, 1029 scope nodes), and completion at 131072 checks.
            // Require nonzero resolution work so this cannot become a test of
            // cancellation only during open or immediately after open.
            let cancellation = CancellationToken::cancel_after_checks_for_test(8192);
            let outcome = resolve_go_definition_bounded(
                BoundedReceiverQuery {
                    analyzer: fixture.analyzer.analyzer(),
                    file: &file,
                    source: &source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: Some(&cancellation),
                },
                || {},
            );
            // Cancelled carries only work, so no partial definitions can escape.
            let BoundedResolution::Cancelled { work } = outcome else {
                panic!("mid-walk cancellation must discard definitions: {outcome:#?}");
            };
            assert!(work.resolution_rounds > 0, "{work:#?}");
            assert!(work.scope_nodes > 0, "{work:#?}");
        }

        #[test]
        #[hardwon(
            "bb38340252e1: Checks dot-import names remain external while local receiver types are inferred from both calls and annotations"
        )]
        fn bounded_go_dot_import_types_local_receivers_from_calls_and_annotations() {
            let source = r#"package main

import . "example.com/app/worker"

func use() {
    worker := NewWorker()
    worker.Record()
    _, paired := 0, NewWorker()
    paired.Record()
    var recorder Recorder = worker
    recorder.Record()
}
"#;
            let fixture = AnalyzerFixture::new_for_language(
                Language::Go,
                &[
                    ("go.mod", "module example.com/app\n"),
                    (
                        "worker/worker.go",
                        r#"package worker

type Worker struct{}
func (Worker) Record() {}

type Recorder interface {
    Record()
}

func NewWorker() Worker { return Worker{} }
"#,
                    ),
                    ("main.go", source),
                ],
            );
            prepare_fixture(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");

            for (expression, target) in [
                ("worker.Record()", "example.com/app/worker.Worker.Record"),
                ("paired.Record()", "example.com/app/worker.Worker.Record"),
                (
                    "recorder.Record()",
                    "example.com/app/worker.Recorder.Record",
                ),
            ] {
                let site = site_for(&file, source, expression, "Record");
                let outcome = resolve_go_definition_bounded(
                    BoundedReceiverQuery {
                        analyzer: fixture.analyzer.analyzer(),
                        file: &file,
                        source,
                        tree: Some(&tree),
                        site: &site,
                        budget: ReceiverAnalysisBudget::default(),
                        cancellation: None,
                    },
                    || {},
                );
                let BoundedResolution::Complete { value, .. } = outcome else {
                    panic!("{expression} should complete: {outcome:#?}");
                };
                assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:#?}");
                assert!(
                    matches!(value.definitions.as_slice(), [definition] if definition.fq_name() == target),
                    "{expression}: {value:#?}"
                );
            }
        }

        #[test]
        #[hardwon("#22395: a workspace dot-import member was reported as an external boundary")]
        fn multi_dot_import_workspace_member_is_not_an_external_boundary() {
            for (case, extra_files, imports) in [
                (
                    "present workspace dot import",
                    Vec::<(&str, &str)>::new(),
                    "import . \"example.com/app/worker\"\nimport . \"example.com/external\"\n",
                ),
                (
                    "package member",
                    vec![("helper.go", "package main\n\nfunc NewWorker() {}\n")],
                    "import . \"example.com/external\"\nimport . \"example.com/other\"\n",
                ),
            ] {
                let source =
                    format!("package main\n\n{imports}\nfunc use() {{\n    NewWorker()\n}}\n");
                let root = tempfile::tempdir().unwrap();
                let mut files = vec![
                    ("go.mod", "module example.com/app\n"),
                    (
                        "worker/worker.go",
                        "package worker\n\nfunc NewWorker() {}\n",
                    ),
                    ("main.go", source.as_str()),
                ];
                files.extend(extra_files);
                for (path, text) in files {
                    let path = root.path().join(path);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(path, text).unwrap();
                }
                let go = GoAnalyzer::new(Arc::new(
                    brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path())
                        .unwrap(),
                ));
                let cancellation = CancellationToken::new();
                assert!(matches!(
                    go.ensure_resolution_for_tool(&cancellation, &cancellation)
                        .unwrap(),
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ));
                let file = ProjectFile::new(go.project().root(), "main.go");
                let tree = parse_go_tree(&source).expect("Go tree");
                let site = site_for(&file, &source, "NewWorker()", "NewWorker");
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let support = AnalyzerGoDefinitionProvider::bounded(&go, &session, None);
                // Both imports are dot imports and one is absent from the
                // workspace, so the production path must reach the guard.
                assert_eq!(
                    support.workspace_package_status("example.com/external"),
                    GoWorkspacePackageStatus::Absent,
                    "{case}"
                );
                let resolution = go_native_external_dot_import_call_resolution(
                    BoundedReceiverQuery {
                        analyzer: &go,
                        file: &file,
                        source: &source,
                        tree: Some(&tree),
                        site: &site,
                        budget: ReceiverAnalysisBudget::default(),
                        cancellation: None,
                    },
                    &go,
                    &session,
                );
                assert!(
                    resolution.is_none(),
                    "{case}: a workspace member must not become an external boundary: \
                     {resolution:#?}"
                );
            }
        }

        #[test]
        #[hardwon(
            "#22395: an omitted sibling of a present dot-import package became an external boundary"
        )]
        fn multi_dot_import_with_omitted_package_sibling_stays_open() {
            let root = tempfile::tempdir().unwrap();
            let repo = git2::Repository::init_bare(root.path().join("objects.git")).unwrap();
            let source = "package main\n\nimport . \"example.com/app/worker\"\n\
                          import . \"example.com/external\"\n\nfunc use() {\n    NewWorker()\n}\n";
            for (case, hidden, expected) in
                [("clean", false, true), ("omitted sibling", true, false)]
            {
                let mut files: Vec<(&str, &[u8])> = vec![
                    ("go.mod", b"module example.com/app\n"),
                    ("main.go", source.as_bytes()),
                    ("worker/other.go", b"package worker\n\nfunc Other() {}\n"),
                ];
                if hidden {
                    files.push((
                        "worker/hidden.go",
                        b"package worker\n\nfunc NewWorker() {}\n",
                    ));
                }
                let workspace = bounded_workspace(
                    root.path(),
                    &repo,
                    &files,
                    &["go.mod", "main.go", "worker/other.go"],
                    |resolver| Arc::new(resolver),
                    Vec::new(),
                );
                let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
                let file = ProjectFile::new(go.project().root(), "main.go");
                let token = CancellationToken::new();
                assert_eq!(
                    go.workspace_unqualified_call_absence_authority(
                        &file,
                        &["example.com/app/worker".to_owned()],
                        &token
                    ),
                    Ok(expected),
                    "{case}: authority"
                );
                let tree = parse_go_tree(source).expect("Go tree");
                let site = site_for(&file, source, "NewWorker()", "NewWorker");
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let resolution = go_native_external_dot_import_call_resolution(
                    BoundedReceiverQuery {
                        analyzer: workspace.analyzer(),
                        file: &file,
                        source,
                        tree: Some(&tree),
                        site: &site,
                        budget: ReceiverAnalysisBudget::default(),
                        cancellation: None,
                    },
                    go,
                    &session,
                );
                assert_eq!(
                    resolution.is_some(),
                    expected,
                    "{case}: only a clean worker directory proves an external boundary: \
                     {resolution:#?}"
                );
            }
        }

        #[test]
        #[hardwon(
            "#22395: an ambient query cancellation during a Go absence probe completed the lookup"
        )]
        fn ambient_cancellation_during_absence_probe_cancels_the_lookup() {
            let source = "package main\n\nimport . \"example.com/external\"\n\
                          import . \"example.com/other\"\n\nfunc use() {\n    NewWorker()\n}\n";
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("go.mod"), "module example.com/app\n").unwrap();
            std::fs::write(root.path().join("main.go"), source).unwrap();
            let go = GoAnalyzer::new(Arc::new(
                brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap(),
            ));
            let ready = CancellationToken::new();
            assert!(matches!(
                go.ensure_resolution_for_tool(&ready, &ready).unwrap(),
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ));
            let file = ProjectFile::new(go.project().root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");
            let site = site_for(&file, source, "NewWorker()", "NewWorker");
            // Run the lookup with an ambient token that trips after `checks`
            // polls; the explicit query token stays live throughout.
            let run = |checks: usize| {
                let explicit = CancellationToken::new();
                let ambient = CancellationToken::cancel_after_checks_for_test(checks);
                let _scope =
                    brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_cancellation(
                        &go, &ambient,
                    );
                let outcome = resolve_go_definition_bounded(
                    BoundedReceiverQuery {
                        analyzer: &go,
                        file: &file,
                        source,
                        tree: Some(&tree),
                        site: &site,
                        budget: ReceiverAnalysisBudget::default(),
                        cancellation: Some(&explicit),
                    },
                    || {},
                );
                let remaining = ambient.cancel_after_checks_remaining_for_test().unwrap();
                (
                    outcome,
                    ambient.cancel_after_checks_tripped_for_test(),
                    remaining,
                )
            };
            // A budget no lookup reaches: the lookup completes and the counter
            // shows how many times the ambient token was polled.
            let unreachable_checks = usize::MAX / 2;
            let (control, tripped, remaining) = run(unreachable_checks);
            assert!(!tripped);
            assert!(
                matches!(control, BoundedResolution::Complete { .. }),
                "{control:?}"
            );
            let polls = unreachable_checks - remaining;
            assert!(polls > 0, "the lookup never polled the ambient token");
            let stride = (polls / 150).max(1);
            let mut failures = Vec::new();
            let mut tripped_runs = 0;
            for checks in (0..polls)
                .step_by(stride)
                .chain(polls.saturating_sub(3)..polls)
            {
                let (outcome, tripped, _) = run(checks);
                if !tripped {
                    continue;
                }
                tripped_runs += 1;
                if !matches!(outcome, BoundedResolution::Cancelled { .. }) {
                    failures.push((
                        checks,
                        format!("{outcome:?}").chars().take(70).collect::<String>(),
                    ));
                }
            }
            assert!(
                tripped_runs > 1,
                "the sweep never tripped the ambient token"
            );
            assert!(
                failures.is_empty(),
                "an ambient cancellation during the lookup must cancel it ({polls} polls): \
                 {failures:?}"
            );
        }

        fn activate_native_authority(fixture: &AnalyzerFixture) {
            use brokk_bifrost_analysis::analyzer::semantic_model::{
                CatalogCoordinate, SemanticModelActivationControl, SemanticModelActivationEvidence,
                SemanticModelActivationRequest, SemanticModelControlAction,
                SemanticModelControlScope, SemanticModelPackSelector, SemanticModelRuntimeLimits,
            };

            let id = |name: &str| {
                name.chars()
                    .map(|ch| {
                        if ch.is_ascii_alphanumeric() {
                            ch.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect::<String>()
            };
            let locator = |name: &str| serde_json::json!({"kind":"artifact","path":"fixture.go","symbol":name});
            let mut types = Vec::new();
            let mut members = Vec::new();
            for (package, alias) in [
                ("example.com/external", "external"),
                ("example.com/custom", "custom"),
                ("old.example/app/internal/pkg", "pkg"),
                ("testing", "testing"),
                ("sync", "sync"),
            ] {
                types.push(serde_json::json!({"id":id(package), "name":package, "type_kind":"module", "visibility":"public", "aliases":[alias], "locator":locator(package)}));
            }
            for name in ["testing.T", "testing.F", "sync.RWMutex"] {
                types.push(serde_json::json!({"id":id(name), "name":name, "type_kind":"struct", "visibility":"public", "locator":locator(name)}));
            }
            for (owner, name, arity, count, method, result) in [
                ("example.com/external", "MakePair", 0, 2, false, "testing.T"),
                ("example.com/external", "Generic", 0, 1, false, "int"),
                ("example.com/custom", "MakePair", 0, 1, false, "int"),
                (
                    "old.example/app/internal/pkg",
                    "MakePair",
                    0,
                    2,
                    false,
                    "testing.T",
                ),
                (
                    "example.com/external",
                    "MakeVariadic",
                    2,
                    1,
                    false,
                    "testing.T",
                ),
                ("sync.RWMutex", "Lock", 0, 0, true, ""),
                ("sync.RWMutex", "RLock", 0, 0, true, ""),
                ("sync.RWMutex", "RUnlock", 0, 0, true, ""),
            ] {
                let symbol = format!("{owner}.{name}");
                let parameters: Vec<_> = (0..arity).map(|i| serde_json::json!({"name":format!("arg{i}"),"type":{"kind":"named","name":"int"}})).collect();
                let mut signature = serde_json::json!({"parameters":parameters});
                if name == "Generic" {
                    signature["type_parameters"] = serde_json::json!(["T"]);
                }
                if count > 0 {
                    let first = serde_json::json!({"kind":"named","name":result});
                    signature["returns"] = if count == 1 {
                        first
                    } else {
                        serde_json::json!({"kind":"tuple","elements":[first, {"kind":"named","name":if name == "MakePair" {"testing.F"} else {"error"}}]})
                    };
                }
                let mut member = serde_json::json!({"id":id(&symbol),"owner":id(owner),"name":name,"member_kind":if method {"method"} else {"function"},"visibility":"public","is_static":!method,"callable_family_complete":true,"signature":signature,"locator":locator(&symbol)});
                if method {
                    member["receiver"] = serde_json::json!({"pointer":true});
                }
                members.push(member);
            }
            let source = serde_json::to_vec(&serde_json::json!({
            "schema_version":8,"pack_id":"fixture.go.native-port","version":"1.0.0",
            "producer":{"name":"test-only-native-port","version":"1.0.0"},
            "language":"go","ecosystem":"go-module","compatibility":{"toolchains":[]},
            "provenance":{"source":"test-only translation of existing provider fakes"},"license":"NOASSERTION","completeness":"partial",
            "safety":{"generated_code_only":false,"review_required":false},
            "shards":[{"id":"fixture.native","activation":[{"configurations":["fixture.native"]}],"payload":{"kind":"declaration_facts","types":types,"members":members,"relations":[]}}]
        })).unwrap();
            let request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
                    .expect("crate version"),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "go".to_owned(),
                    ecosystem: "go-module".to_owned(),
                    package: None,
                    module: Some(CatalogCoordinate {
                        name: "example.com/mod".to_owned(),
                        version: None,
                    }),
                    toolchain: None,
                    target: None,
                    configuration: Some("fixture.native".to_owned()),
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: vec![SemanticModelActivationControl {
                    scope: SemanticModelControlScope::Workspace,
                    action: SemanticModelControlAction::Enable,
                    selector: SemanticModelPackSelector {
                        pack_id: "fixture.go.native-port".to_owned(),
                        version: None,
                        manifest_digest: None,
                    },
                }],
                limits: SemanticModelRuntimeLimits::default(),
            };
            brokk_bifrost_analysis::analyzer::usages::test_support::activate_semantic_pack(
                fixture.analyzer.analyzer(),
                "fixture.go.native-port",
                &source,
                &request,
            );
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#16942: nested call arity was unavailable for known Go types"
        )]
        fn nested_result_counts_use_types_and_selected_build() {
            let source = "package main\ntype scalar int\ntype alias = int\nfunc pair() (int, error) { return 0, nil }\nfunc run(n int, declared func(int) (int, error)) {\n type local int; f := func(int) (int, error) { return 0, nil }; g := pair; one(uint64(n)); one(scalar(n)); one(alias(n)); one(local(n)); two(declared(n)); two(f(n)); two(g()); two(g(n)); two(f(n, n)); two(declared(n, n)); one(variant(n)); one(missing())\n}\n";
            let mut config = brokk_bifrost_analysis::analyzer::AnalyzerConfig::default();
            config.go.dependency_discovery.goos = Some("linux".into());
            config.go.dependency_discovery.goarch = Some("amd64".into());
            let fixture = AnalyzerFixture::new_for_language_with_config(
                Language::Go,
                &[
                    ("go.mod", "module example.test/app\n"),
                    ("main.go", source),
                    (
                        "helper_linux.go",
                        "package main\nfunc variant(int) uint64 { return 1 }\n",
                    ),
                    (
                        "helper_windows.go",
                        "package main\nfunc variant(int) uint64 { return 1 }\n",
                    ),
                ],
                config,
            );
            prepare_fixture(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer()).unwrap();
            let tree = parse_go_tree(source).unwrap();
            let provider = AnalyzerGoDefinitionProvider::new(
                go,
                fixture
                    .analyzer
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published(),
            );
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(go);
            for (call, expected) in [
                ("uint64(n)", Some(1)),
                ("scalar(n)", Some(1)),
                ("alias(n)", Some(1)),
                ("local(n)", Some(1)),
                ("declared(n)", Some(2)),
                ("f(n)", Some(2)),
                ("g()", Some(2)),
                ("g(n)", None),
                ("f(n, n)", None),
                ("declared(n, n)", None),
                ("variant(n)", Some(1)),
                ("missing()", None),
            ] {
                let start = source.find(call).unwrap();
                let node = tree
                    .root_node()
                    .named_descendant_for_byte_range(start, start + call.len())
                    .unwrap();
                assert_eq!(node.kind(), "call_expression", "{call}");
                assert_eq!(
                    go_call_result_count(&provider, scope.token(), go, &file, source, node),
                    expected,
                    "{call}"
                );
            }
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#16942: nested function values share one result-shape budget"
        )]
        fn nested_function_values_share_the_work_budget() {
            let source = "package main\nfunc run(n int, f func(int) int, g func(int) int, h func(int) int) { outer(f(g(h(n)))) }\n";
            let fixture = AnalyzerFixture::new_for_language(
                Language::Go,
                &[("go.mod", "module example.test/app\n"), ("main.go", source)],
            );
            prepare_fixture(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer()).unwrap();
            let tree = parse_go_tree(source).unwrap();
            let provider = AnalyzerGoDefinitionProvider::new(
                go,
                fixture
                    .analyzer
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published(),
            );
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(go);
            let text = "f(g(h(n)))";
            let start = source.find(text).unwrap();
            let call = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + text.len())
                .unwrap();
            assert_eq!(
                go_call_result_count(&provider, scope.token(), go, &file, source, call),
                Some(1)
            );
            let ids = provider.arity_sessions.borrow();
            assert!(ids.len() >= 3, "{ids:?}");
            assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
            drop(ids);
            let session = ResolutionSession::bounded_with_total_work(
                ReceiverAnalysisBudget::default(),
                1,
                None,
            );
            let bounded = AnalyzerGoDefinitionProvider::bounded(go, &session, None);
            assert_eq!(
                go_call_result_count(&bounded, scope.token(), go, &file, source, call),
                None
            );
            assert!(session.is_stopped());
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#16942: unknown build selection must not choose a nested-call declaration"
        )]
        fn unknown_build_variant_keeps_nested_result_count_open() {
            let source = "package main\nfunc run(n int) { f := singleton; one(variant(n)); one(singleton(n)); one(f(n)); one(unknownType(n)) }\n";
            let fixture = AnalyzerFixture::new_for_language(
                Language::Go,
                &[
                    ("go.mod", "module example.test/app\n"),
                    ("main.go", source),
                    (
                        "variant_a.go",
                        "//go:build go1.999\n\npackage main\nfunc variant(int) uint64 { return 1 }\n",
                    ),
                    (
                        "variant_b.go",
                        "//go:build !go1.999\n\npackage main\nfunc variant(int) uint64 { return 2 }\n",
                    ),
                    (
                        "singleton.go",
                        "//go:build go1.999\n\npackage main\nfunc singleton(int) uint64 { return 1 }; type unknownType int\n",
                    ),
                ],
            );
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer()).unwrap();
            let tree = parse_go_tree(source).unwrap();
            let provider = AnalyzerGoDefinitionProvider::new(
                go,
                fixture
                    .analyzer
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published(),
            );
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(go);
            let package =
                go_package_name(go, &provider, &file, source, Some(tree.root_node())).unwrap();
            let candidates = go_unqualified_package_member_candidates(
                &provider,
                scope.token(),
                go,
                &file,
                &package,
                "variant",
            );
            assert_eq!(candidates.len(), 2, "{candidates:?}");
            for candidate in &candidates {
                assert_eq!(
                    go.file_build_configuration(scope.token(), candidate.source())
                        .unwrap()
                        .included,
                    None
                );
            }
            let start = source.find("variant(n)").unwrap();
            let call = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + "variant(n)".len())
                .unwrap();
            assert_eq!(
                go_call_result_count(&provider, scope.token(), go, &file, source, call),
                None
            );
            for text in ["singleton(n)", "f(n)", "unknownType(n)"] {
                let start = source.find(text).unwrap();
                let call = tree
                    .root_node()
                    .named_descendant_for_byte_range(start, start + text.len())
                    .unwrap();
                assert_eq!(
                    go_call_result_count(&provider, scope.token(), go, &file, source, call),
                    None,
                    "{text}"
                );
            }
            assert!(scope.captured_read_incompleteness().iter().any(|reason| matches!(reason,
                QueryReadIncomplete::SemanticEvidenceGap(message) if message.contains("Go nested-call result arity unavailable")
            )));
        }

        #[test]
        fn nested_generic_miss_records_one_gap_but_budget_miss_does_not() {
            let source = "package main\nimport external \"example.com/external\"\nfunc use() { outer(external.Generic()) }\n";
            let fixture = AnalyzerFixture::new_for_language(
                Language::Go,
                &[("go.mod", "module example.com/app\n"), ("main.go", source)],
            );
            activate_native_authority(&fixture);
            prepare_fixture(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");
            let start = source.find("external.Generic()").expect("inner call");
            let inner = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + "external.Generic()".len())
                .expect("inner call node");
            assert_eq!(inner.kind(), "call_expression");
            let outer_start = source.find("outer(").expect("outer call");
            let outer = tree
                .root_node()
                .named_descendant_for_byte_range(outer_start, outer_start + "outer".len())
                .expect("outer callable");
            assert_eq!(outer.kind(), "identifier");
            let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer())
                .expect("fixture Go analyzer");

            let provider = AnalyzerGoDefinitionProvider::new(
                go,
                fixture
                    .analyzer
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published(),
            );
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(go);
            for _ in 0..2 {
                assert_eq!(
                    go_call_result_count(&provider, scope.token(), go, &file, source, inner),
                    None,
                );
            }
            assert_eq!(
                provider
                    .nested_counts
                    .read(&memo_attribution(go), |memo| memo.borrow().len()),
                1
            );
            assert_eq!(
                go_selected_receiver_argument_shape(
                    &provider,
                    scope.token(),
                    go,
                    &file,
                    source,
                    outer,
                ),
                None,
            );
            assert_eq!(
                scope.captured_read_incompleteness(),
                vec![QueryReadIncomplete::SemanticEvidenceGap(
                    "Go nested-call result arity unavailable from selected callable".into(),
                )]
            );
            assert_eq!(
                scope.read_completion(),
                Err(QueryReadIncomplete::SemanticEvidenceGap(
                    "Go nested-call result arity unavailable from selected callable".into(),
                ))
            );

            let cancellation = CancellationToken::cancel_after_checks_for_test(16);
            let session =
                ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
            let provider = AnalyzerGoDefinitionProvider::bounded(
                go,
                &session,
                fixture
                    .analyzer
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published(),
            );
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(go);
            assert_eq!(
                go_call_result_count(&provider, scope.token(), go, &file, source, inner),
                None,
            );
            assert!(matches!(
                session.finish(()),
                BoundedResolution::Cancelled { .. }
            ));
            assert!(
                provider
                    .nested_counts
                    .read(&memo_attribution(go), |memo| memo.borrow().is_empty())
            );
            assert!(scope.captured_read_incompleteness().is_empty());
            assert!(scope.read_completion().is_ok());

            let mut provider = AnalyzerGoDefinitionProvider::new(
                go,
                fixture
                    .analyzer
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published(),
            );
            provider.native_budget = ReceiverAnalysisBudget {
                max_resolution_rounds: 0,
                ..ReceiverAnalysisBudget::default()
            };
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(go);
            assert_eq!(
                go_call_result_count(&provider, scope.token(), go, &file, source, inner),
                None,
            );
            let reason = QueryReadIncomplete::SemanticEvidenceUnavailable(
                "Go call result-shape work limit exceeded".into(),
            );
            assert_eq!(scope.captured_read_incompleteness(), vec![reason.clone()]);
            assert_eq!(
                go_call_result_count(&provider, scope.token(), go, &file, source, inner),
                None,
            );
            assert_eq!(scope.captured_read_incompleteness(), vec![reason]);
            assert!(
                provider
                    .nested_counts
                    .read(&memo_attribution(go), |memo| memo.borrow().is_empty())
            );
        }
        fn resolve_native_receiver(
            fixture: &AnalyzerFixture,
            file: &ProjectFile,
            source: &str,
            tree: &Tree,
            site: &ResolvedReferenceSite,
        ) -> crate::analyzer::go::native_points::GoNativeDefinitionResolution {
            let analyzer = fixture.analyzer.analyzer();
            resolve_native_definition(analyzer, file, source, Some(tree), site)
        }
        fn assert_exact_import_namespace_authority(
            fixture: &AnalyzerFixture,
            provider: &dyn GoDefinitionProvider,
            file: &ProjectFile,
            source: &str,
            tree: &Tree,
        ) {
            let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer())
                .expect("fixture Go analyzer");
            let scope = AnalyzerQueryScope::new(fixture.analyzer.analyzer());
            let token = scope.token();
            let aliases = go_definition_import_namespaces(provider, token, go, file).aliases;
            assert_eq!(
                aliases.get("duplicate"),
                Some(&vec![
                    "example.com/custom".to_owned(),
                    "example.com/external".to_owned(),
                ]),
                "the import namespace must retain every distinct path"
            );
            assert!(
                !go_import_paths(provider, token, go, file)
                    .unwrap()
                    .contains_key("duplicate"),
                "an ambiguous local import name must not select an arbitrary path"
            );

            let resolve = |expression: &str, focus: &str| {
                let site = site_for(file, source, expression, focus);
                resolve_native_definition(
                    fixture.analyzer.analyzer(),
                    file,
                    source,
                    Some(tree),
                    &site,
                )
            };

            let positive = resolve("external.MakeVariadic(external.MakePair())", "MakeVariadic");
            let positive_proof = positive.exact_external_call.as_ref().unwrap_or_else(|| {
                panic!(
                    "unique tuple import should bind exactly: {:#?}",
                    positive.outcome
                )
            });
            assert_eq!(
                positive_proof.canonical_callee(),
                "example.com/external.MakeVariadic"
            );
            assert_eq!(positive_proof.parameter_count(), 2);

            for (expression, focus) in [
                ("duplicate.MakePair()", "MakePair"),
                (
                    "external.MakeVariadic(duplicate.MakePair())",
                    "MakeVariadic",
                ),
            ] {
                let resolution = resolve(expression, focus);
                assert!(
                    resolution.exact_external_call.is_none(),
                    "an ambiguous import must not prove a callee or tuple arity: {expression}: {:#?}",
                    resolution.outcome
                );
            }
        }

        #[test]
        #[hardwon(
            "cd472d9c1eff: Ensures an unresolved final selector does not fall back to the resolved receiver field as the answer"
        )]
        fn unresolved_terminal_selector_does_not_return_its_receiver_field() {
            let source = "package repro\n\nimport \"sync\"\n\ntype anonymizer struct { lock sync.Mutex }\nfunc (a *anonymizer) SaveMapping() { a.lock.Lock() }\n";
            let fixture = AnalyzerFixture::new(&[("main.go", source)]);
            prepare_fixture(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");
            let site = site_for(&file, source, "a.lock.Lock()", "Lock");

            let outcome = resolve_go_definition_bounded(
                BoundedReceiverQuery {
                    analyzer: fixture.analyzer.analyzer(),
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            );
            let BoundedResolution::Complete { value, .. } = outcome else {
                panic!("Go selector lookup should complete: {outcome:#?}");
            };
            // No active pack supplies `sync.Mutex`, so its member stays open
            // (#10106) and is named by its written type (#8046). The receiver
            // field must not stand in for the unresolved selector.
            assert_eq!(
                DefinitionLookupStatus::UnresolvableImportBoundary,
                value.status,
                "{value:#?}"
            );
            assert_eq!(
                value
                    .reference
                    .as_ref()
                    .map(|reference| reference.text.as_str()),
                Some("sync.Mutex.Lock"),
                "{value:#?}"
            );
            assert!(
                value
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "go-external-member-unprovided"),
                "{value:#?}"
            );
            assert!(value.definitions.is_empty(), "{value:#?}");
        }

        #[hardwon("5c5d4e214494: changed go.mod cannot reuse stale internal-package authorization")]
        #[test]
        fn changed_go_mod_cannot_authorize_stale_internal_model_call() {
            let source = "package main\n\nimport pkg \"old.example/app/internal/pkg\"\n\nfunc use() { pkg.MakePair() }\n";
            let fixture = AnalyzerFixture::new(&[
                ("go.mod", "module old.example/app\n"),
                ("main.go", source),
            ]);
            activate_native_authority(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");
            let site = site_for(&file, source, "pkg.MakePair()", "MakePair");

            let disk_resolution = resolve_native_definition(
                fixture.analyzer.analyzer(),
                &file,
                source,
                Some(&tree),
                &site,
            );
            assert_eq!(
                disk_resolution
                    .exact_external_call
                    .as_ref()
                    .map(ExactExternalCallProof::canonical_callee),
                Some("old.example/app/internal/pkg.MakePair"),
                "the disk module identity permits its own internal modeled package"
            );

            let go_mod = ProjectFile::new(fixture.project_root(), "go.mod");
            go_mod.write("module new.example/app\n").unwrap();
            let request = fixture.analyzer.update_all();
            let request_go =
                resolve_analyzer::<GoAnalyzer>(request.analyzer()).expect("saved-edit Go analyzer");
            let _ = request_go;
            let request_resolution =
                resolve_native_definition(request.analyzer(), &file, source, Some(&tree), &site);
            assert!(
                request_resolution.exact_external_call.is_none(),
                "the disk importer identity must not authorize an internal model in the edited module namespace: {:#?}",
                request_resolution.outcome
            );
        }

        #[hardwon(
            "5c5d4e214494: duplicate import aliases cannot authorize an arbitrary callee or result arity"
        )]
        #[test]
        fn duplicate_import_alias_never_proves_a_callee_or_tuple_arity() {
            let source = r#"package main

import (
    external "example.com/external"
    duplicate "example.com/external"
    duplicate "example.com/custom"
)

const external = 1

func use() {
    external.MakeVariadic(external.MakePair())
    external.MakeVariadic(duplicate.MakePair())
    duplicate.MakePair()
}
"#;
            let fixture = AnalyzerFixture::new(&[
                ("go.mod", "module example.com/app\n"),
                ("main.go", source),
            ]);
            activate_native_authority(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");
            let go = resolve_analyzer::<GoAnalyzer>(fixture.analyzer.analyzer())
                .expect("fixture Go analyzer");

            let unbounded = AnalyzerGoDefinitionProvider::new(go, None);
            assert_exact_import_namespace_authority(&fixture, &unbounded, &file, source, &tree);

            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let bounded = AnalyzerGoDefinitionProvider::bounded(go, &session, None);
            assert_exact_import_namespace_authority(&fixture, &bounded, &file, source, &tree);
            assert!(matches!(
                session.finish(()),
                BoundedResolution::Complete { .. }
            ));
        }

        #[hardwon(
            "43a2c41d9d02: exact overlay identity canonicalizes supported Go selectors without inventing source definitions"
        )]
        #[test]
        fn exact_go_overlay_canonicalizes_only_the_published_non_call_selector_chain() {
            let source = r#"package main

import api "example.com/mod"

var (
    _ = api.Concrete.Read
    _ = api.hidden.Read
    _ = api.Lookalike.Read
)
"#;
            let fixture = AnalyzerFixture::new(&[
                ("go.mod", "module example.com/app\n"),
                ("main.go", source),
            ]);
            activate_selector_navigation_overlay(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");

            let resolve = |expression: &str| {
                let site = site_for(&file, source, expression, "Read");
                resolve_native_definition(
                    fixture.analyzer.analyzer(),
                    &file,
                    source,
                    Some(&tree),
                    &site,
                )
                .outcome
            };

            let published = resolve("api.Concrete.Read");
            assert_eq!(
                published.status,
                DefinitionLookupStatus::NoDefinition,
                "navigation carries the overlay identity without inventing a source definition: {published:#?}"
            );
            assert_eq!(
                published
                    .reference
                    .as_ref()
                    .map(|reference| reference.text.as_str()),
                Some("example.com/mod.Concrete.Read"),
                "the exact overlay declaration canonicalizes the whole selector chain: {published:#?}"
            );

            let hidden_owner = resolve("api.hidden.Read");
            assert_eq!(
                hidden_owner.status,
                DefinitionLookupStatus::Incomplete,
                "a public method cannot make its unexported owner navigable: {hidden_owner:#?}"
            );

            let lookalike = resolve("api.Lookalike.Read");
            assert_eq!(
                lookalike.status,
                DefinitionLookupStatus::Incomplete,
                "an undeclared package member has an unknown type, so its own member stays open: {lookalike:#?}"
            );
            assert_eq!(
                lookalike
                    .reference
                    .as_ref()
                    .map(|reference| reference.text.as_str()),
                Some("Read"),
                "the method is not a member of the package that supplies its qualifier: {lookalike:#?}"
            );
        }

        #[hardwon(
            "43a2c41d9d02: module-scope values keep canonical navigation identity and reject unsupported selectors"
        )]
        #[test]
        fn external_go_module_scope_values_keep_canonical_navigation_identity() {
            let source = r#"package main

import api "example.com/mod"

var (
    _ = api.ExportedVar
    _ = api.ExportedConst
    _ = api.Ambiguous
)
"#;
            let fixture = AnalyzerFixture::new(&[
                ("go.mod", "module example.com/app\n"),
                ("main.go", source),
            ]);
            activate_selector_navigation_overlay(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");
            let resolve = |member: &str| {
                let expression = format!("api.{member}");
                let site = site_for(&file, source, &expression, member);
                resolve_native_definition(
                    fixture.analyzer.analyzer(),
                    &file,
                    source,
                    Some(&tree),
                    &site,
                )
                .outcome
            };

            for member in ["ExportedVar", "ExportedConst"] {
                let outcome = resolve(member);
                let expected = format!("example.com/mod.{member}");
                assert_eq!(
                    outcome.status,
                    DefinitionLookupStatus::UnresolvableImportBoundary,
                    "the modeled package value is navigable without inventing a source definition: {outcome:#?}"
                );
                assert_eq!(
                    outcome
                        .reference
                        .as_ref()
                        .map(|reference| reference.text.as_str()),
                    Some(expected.as_str()),
                    "the synthetic module-scope storage owner must not leak into reference identity: {outcome:#?}"
                );
            }

            let ambiguous = resolve("Ambiguous");
            assert_eq!(
                ambiguous.status,
                DefinitionLookupStatus::UnresolvableImportBoundary,
                "distinct declarations under both accepted storage names remain ambiguous: {ambiguous:#?}"
            );
            assert_eq!(
                ambiguous
                    .reference
                    .as_ref()
                    .map(|reference| reference.text.as_str()),
                Some("example.com/mod.Ambiguous"),
                "the import binder still carries the canonical unresolved boundary identity: {ambiguous:#?}"
            );
        }

        #[hardwon(
            "5c5d4e214494: a changed go.mod invalidates stale workspace package declarations"
        )]
        #[hardwon(
            "ea2822a0199a: Go interface-key map ranges preserve pointer and value element types"
        )]
        #[test]
        fn interface_key_map_ranges_preserve_pointer_and_value_elements() {
            let source = r#"package main

import "sync"

type item struct {
    sync.RWMutex
}

type valueItem struct{}

func (valueItem) Run() {}

type table struct {
    items map[interface{} /* an empty interface key */]*item
}

type valueTable struct {
    items map[interface{}]valueItem
}

type other struct{}

type otherTable struct {
    items map[interface{}]*other
}

type unknownTable struct {
    items map[interface{}]*Missing
}

func run(t *table) {
    items := t.items
    for _, entry := range items {
        entry.RLock()
        entry.RUnlock()
    }
}

func runValue(t *valueTable) {
    items := t.items
    for _, entry := range items {
        entry.Run()
    }
}

func runOther(t *otherTable) {
    items := t.items
    for _, otherEntry := range items {
        otherEntry.RLock()
    }
}

func runUnknown(t *unknownTable) {
    items := t.items
    for _, unknownEntry := range items {
        unknownEntry.RLock()
    }
}
"#;
            let fixture = AnalyzerFixture::new_for_language(
                Language::Go,
                &[("go.mod", "module example.com/app\n"), ("main.go", source)],
            );
            activate_native_authority(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");

            for (expression, member) in [("entry.RLock()", "RLock"), ("entry.RUnlock()", "RUnlock")]
            {
                let expected_target = format!("sync.RWMutex.{member}");
                let site = site_for(&file, source, expression, member);
                let resolution = resolve_native_receiver(&fixture, &file, source, &tree, &site);
                assert_eq!(
                    resolution.outcome.status,
                    DefinitionLookupStatus::UnresolvableImportBoundary,
                    "{expression}: {:#?}",
                    resolution.outcome
                );
                assert_eq!(
                    resolution
                        .outcome
                        .reference
                        .as_ref()
                        .map(|reference| reference.text.as_str()),
                    Some(expected_target.as_str()),
                    "{expression}: {:#?}",
                    resolution.outcome
                );
                let proof = resolution.exact_external_call.as_ref().unwrap_or_else(|| {
                    panic!(
                        "{expression} must retain one exact promoted target: {:#?}",
                        resolution.outcome
                    )
                });
                assert_eq!(proof.canonical_callee(), expected_target.as_str());
            }

            let value_site = site_for(&file, source, "entry.Run()", "Run");
            let value_resolution =
                resolve_native_receiver(&fixture, &file, source, &tree, &value_site);
            assert_eq!(
                value_resolution.outcome.status,
                DefinitionLookupStatus::Resolved,
                "value element range must retain its declared element type: {:#?}",
                value_resolution.outcome
            );
            assert!(
                value_resolution
                    .outcome
                    .definitions
                    .iter()
                    .any(|definition| { definition.fq_name() == "example.com/app.valueItem.Run" }),
                "value element range target: {:#?}",
                value_resolution.outcome
            );

            let other_site = site_for(&file, source, "otherEntry.RLock()", "RLock");
            let other_resolution =
                resolve_native_receiver(&fixture, &file, source, &tree, &other_site);
            assert_ne!(
                other_resolution.outcome.status,
                DefinitionLookupStatus::UnresolvableImportBoundary,
                "a different map element type must not inherit item's promoted method: {:#?}",
                other_resolution.outcome
            );
            assert!(
                other_resolution
                    .outcome
                    .reference
                    .as_ref()
                    .is_none_or(|reference| reference.text != "sync.RWMutex.RLock"),
                "different element target: {:#?}",
                other_resolution.outcome
            );

            let unknown_site = site_for(&file, source, "unknownEntry.RLock()", "RLock");
            let unknown_resolution =
                resolve_native_receiver(&fixture, &file, source, &tree, &unknown_site);
            assert_ne!(
                unknown_resolution.outcome.status,
                DefinitionLookupStatus::UnresolvableImportBoundary,
                "an undeclared map element type must stay unknown: {:#?}",
                unknown_resolution.outcome
            );
            assert!(
                unknown_resolution
                    .outcome
                    .reference
                    .as_ref()
                    .is_none_or(|reference| reference.text != "sync.RWMutex.RLock"),
                "unknown element target: {:#?}",
                unknown_resolution.outcome
            );
        }

        #[hardwon(
            "db3b2335e6d7: promoted external receiver resolution retains one exact method proof"
        )]
        #[test]
        fn structured_local_embedding_resolves_one_promoted_external_receiver_method() {
            let source = r#"package main

import "sync"

type CacheTable struct {
    sync.RWMutex
}

func use(table *CacheTable) {
    table.Lock()
}
"#;
            let fixture = AnalyzerFixture::new_for_language(
                Language::Go,
                &[("go.mod", "module example.com/app\n"), ("main.go", source)],
            );
            activate_native_authority(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(source).expect("Go tree");
            let site = site_for(&file, source, "table.Lock()", "Lock");

            let resolution = resolve_native_receiver(&fixture, &file, source, &tree, &site);

            assert_eq!(
                resolution.outcome.status,
                DefinitionLookupStatus::UnresolvableImportBoundary,
                "{:#?}",
                resolution.outcome
            );
            assert_eq!(
                resolution
                    .outcome
                    .reference
                    .as_ref()
                    .map(|reference| reference.text.as_str()),
                Some("sync.RWMutex.Lock"),
                "{:#?}",
                resolution.outcome
            );
            let proof = resolution.exact_external_call.as_ref().unwrap_or_else(|| {
                panic!(
                    "the promoted receiver target must retain one exact proof: {:#?}",
                    resolution.outcome
                )
            });
            assert_eq!(proof.canonical_callee(), "sync.RWMutex.Lock");
            assert_eq!(proof.call_application(), CallApplicationKind::BoundReceiver);
            assert_eq!(proof.parameter_count(), 0);
        }

        #[test]
        fn bounded_go_deep_receiver_wrappers_use_an_explicit_work_stack() {
            let expression = format!("{}service{}.Run()", "(".repeat(512), ")".repeat(512));
            let source = format!(
                "package main\n\ntype Service struct{{}}\nfunc (Service) Run() {{}}\nfunc use(service Service) {{\n    {expression}\n}}\n"
            );
            let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", &source)]);
            prepare_fixture(&fixture);
            let file = ProjectFile::new(fixture.project_root(), "main.go");
            let tree = parse_go_tree(&source).expect("Go tree");
            let site = site_for(&file, &source, &expression, "Run");
            let outcome = resolve_go_definition_bounded(
                BoundedReceiverQuery {
                    analyzer: fixture.analyzer.analyzer(),
                    file: &file,
                    source: &source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget {
                        context_depth: 8,
                        max_targets: 16,
                        max_summary_expansions: 4_096,
                        max_hierarchy_order_work: 100_000,
                        max_resolution_rounds: ReceiverAnalysisBudget::default()
                            .max_resolution_rounds,
                        max_hierarchy_order_steps: ReceiverAnalysisBudget::default()
                            .max_hierarchy_order_steps,
                    },
                    cancellation: None,
                },
                || {},
            );

            let BoundedResolution::Complete { value, .. } = outcome else {
                panic!("deep Go receiver lookup should complete: {outcome:#?}");
            };
            assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:#?}");
            assert!(
                value
                    .definitions
                    .iter()
                    .any(|definition| definition.fq_name() == "main.Service.Run"),
                "{value:#?}"
            );
        }
    }
}

#[cfg(test)]
mod raw_store_failure_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchError;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fixture(source: &str) -> (crate::inline_project::BuiltInlineTestProject, GoAnalyzer) {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/stop\n\ngo 1.22\n")
            .file("helper/helper.go", "package helper\nfunc Target() {}\n")
            .file("main.go", source)
            .build();
        let analyzer = GoAnalyzer::new(Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(
                fixture.project_dyn().root(),
            )
            .unwrap(),
        ));
        crate::analyzer::go::prepare_go_for_test(&analyzer);
        (fixture, analyzer)
    }

    fn point(file: &ProjectFile, start: usize, end: usize) -> DefinitionLookupRequest {
        DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(end),
        }
    }

    fn assert_unavailable(outcome: &DefinitionLookupOutcome) {
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Unavailable,
            "{outcome:?}"
        );
        assert!(outcome.definitions.is_empty(), "{outcome:?}");
        assert!(outcome.lexical_definition.is_none(), "{outcome:?}");
        assert!(outcome.modeled_definitions.is_empty(), "{outcome:?}");
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "native_store_error"),
            "{outcome:?}"
        );
    }

    fn assert_no_evidence(resolution: &DefinitionResolution) {
        assert_unavailable(&resolution.outcome);
        assert_eq!(
            format!("{:?}", resolution.evidence),
            format!("{:?}", CallEvidence::default())
        );
        assert!(resolution.call_binding_discharge_digests.is_empty());
    }

    fn fail_workspace_status_once(
        analyzer: &GoAnalyzer,
    ) -> (
        Arc<AtomicUsize>,
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::RelationalDefinitionBatchTestGuard,
    ) {
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&attempts);
        let guard = analyzer
            .test_hooks()
            .relational_definition_batch_callback_for_test(Arc::new(move |requests, _| {
                if !requests.iter().any(|request| {
                    matches!(
                        (&request.language_scope, &request.query),
                        (
                            DefinitionLanguageScope::Language(Language::Go),
                            RelationalDefinitionQuery::PackageRelation(PackageRelationKind::Exists)
                        )
                    )
                }) {
                    return None;
                }
                (observed.fetch_add(1, Ordering::Relaxed) == 0).then(|| {
                    RelationalBatchOutcome::Failed(RelationalBatchError::new(
                        "#11775 one failing workspace-status read",
                    ))
                })
            }));
        (attempts, guard)
    }

    #[test]
    #[hardwon(
        "#11775: a failed workspace-status read recovered inside a raw two-point definition request"
    )]
    fn raw_definition_store_failure_stops_repeated_points_and_early_returns() {
        // Fixed ranges select Open and the local reference in this literal fixture.
        let source: Arc<str> = Arc::from(
            "package p\nimport files \"os\"\nfunc use() { local := 1; _ = local; _, _ = files.Open(\"x\") }\n",
        );
        let (fixture, analyzer) = fixture(&source);
        let file = fixture.file("main.go");
        let query = || {
            resolve_definition_batch_with_source(
                &analyzer,
                vec![point(&file, 77, 81)],
                file.clone(),
                Arc::clone(&source),
            )
        };
        let baseline = query();
        assert_eq!(baseline.len(), 1);
        assert_eq!(
            baseline[0].status,
            DefinitionLookupStatus::UnresolvableImportBoundary,
            "{baseline:?}"
        );
        let (attempts, fake) = fail_workspace_status_once(&analyzer);
        let failed = resolve_definition_batch_with_source(
            &analyzer,
            vec![point(&file, 77, 81), point(&file, 77, 81)],
            file.clone(),
            Arc::clone(&source),
        );
        assert_eq!(failed.len(), 2);
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            1,
            "the raw batch must reach the real fake before its outcome is assessed"
        );
        for outcome in &failed {
            assert_unavailable(outcome);
        }
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            1,
            "the second point must not retry the store"
        );
        assert_eq!(
            format!("{:?}", query()),
            format!("{baseline:?}"),
            "a new request recovers normally"
        );
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            2,
            "the fake would recover on its next read"
        );
        drop(fake);

        let lexical = resolve_definition_batch_with_source(
            &analyzer,
            vec![point(&file, 57, 62)],
            file.clone(),
            Arc::clone(&source),
        );
        assert_eq!(
            lexical[0].status,
            DefinitionLookupStatus::Resolved,
            "{lexical:?}"
        );
        {
            let failed_scope = AnalyzerQueryScope::new(&analyzer);
            failed_scope.record_store_error_for_test(StoreError::new(
                "#11775 failed lexical/source context",
            ));
            let outcomes = resolve_definition_batch_with_source(
                &analyzer,
                vec![
                    point(&file, 57, 62),
                    point(&fixture.file("missing.go"), 0, 1),
                ],
                file.clone(),
                Arc::clone(&source),
            );
            assert_eq!(outcomes.len(), 2);
            for outcome in &outcomes {
                assert_unavailable(outcome);
            }
            let mut context = DefinitionBatchContext::new(&analyzer, failed_scope.token());
            context
                .sources
                .insert(file.clone(), Ok(Arc::clone(&source)));
            let resolution = resolve_one_with_evidence(
                &analyzer,
                failed_scope.token(),
                &mut context,
                point(&file, 57, 62),
                None,
                None,
                None,
                None,
            );
            assert_no_evidence(&resolution);
        }
        assert_eq!(format!("{:?}", query()), format!("{baseline:?}"));
    }

    #[test]
    #[hardwon("#11775: public dispatch and ICFG must not recover after a raw store failure")]
    fn public_dispatch_and_snapshot_keep_the_go_store_failure() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause;
        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CandidateCoverage, DispatchOracle, DispatchResult, IcfgProvider, IcfgSnapshot,
            IcfgSnapshotLimits, SemanticBudget, SemanticOutcome, SemanticProviderError,
            SemanticRequest,
        };
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, capture_memo_reads,
        };
        use brokk_bifrost_core::analyzer::carried_context::request_store_failed;
        use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
        };

        fn assert_stopped<T: std::fmt::Debug>(
            result: &Result<SemanticOutcome<T>, SemanticProviderError>,
        ) {
            match result {
                Ok(outcome) => assert!(!outcome.is_complete(), "{outcome:?}"),
                Err(error) => assert_eq!(
                    error.reuse_verdict(),
                    ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
                    "{error:?}",
                ),
            }
        }

        fn assert_dispatch_stopped(
            result: &Result<SemanticOutcome<DispatchResult>, SemanticProviderError>,
        ) {
            assert_stopped(result);
            if let Ok(outcome) = result
                && let Some(value) = outcome.available_value()
            {
                assert_ne!(
                    value.coverage(),
                    CandidateCoverage::Exhaustive,
                    "{outcome:?}"
                );
                assert!(!value.resolver_proved_no_callee(), "{outcome:?}");
            }
        }

        fn refused_memo<T>(
            analyzer: &dyn IAnalyzer,
            owner: QueryMemoOwner,
            attempts: &AtomicUsize,
            query: impl FnOnce() -> T,
        ) -> (T, Option<DerivationExecutionCause>) {
            let ((result, admission), channel_cause) =
                capture_read_execution_cause(analyzer, || {
                    capture_memo_reads(owner, analyzer, query)
                });
            assert_eq!(
                attempts.load(Ordering::Relaxed),
                1,
                "the real store fake must fire once, without a retry"
            );
            assert!(
                admission.admitted().is_none(),
                "store failure admitted a public memo fill"
            );
            // The admission owns reuse. This channel describes this call's
            // reads, not a prior failure that stopped a later call (#11701).
            (result, channel_cause)
        }

        fn provenance_contents(value: &DispatchResult) -> Vec<(String, Vec<String>)> {
            use brokk_bifrost_semantic::analyzer::semantic::oracle::relation::OracleRelationOwner;
            value
                .candidates()
                .iter()
                .flat_map(|candidate| candidate.provenance.iter())
                .chain(
                    value
                        .boundaries()
                        .iter()
                        .flat_map(|boundary| boundary.provenance.iter()),
                )
                .map(|handle| {
                    // Durable identity includes the interpretation omitted by
                    // ProcedureHandle::Debug, without comparing arena addresses.
                    let owner = match handle.owner() {
                        OracleRelationOwner::Dispatch(call) => call.durable_key(),
                        other => panic!("dispatch provenance has another owner: {other:?}"),
                    };
                    let record = handle.record();
                    let evidence = record
                        .evidence()
                        .iter()
                        .map(|evidence| {
                            format!(
                                "{:?}",
                                (
                                    evidence.durable_key(),
                                    evidence
                                        .procedure()
                                        .semantics()
                                        .evidence_row(evidence.id())
                                        .expect("relation evidence is validated at construction")
                                )
                            )
                        })
                        .collect();
                    (format!("{owner:?}: {record:?}"), evidence)
                })
                .collect()
        }

        fn snapshot_procedure_keys(snapshot: &IcfgSnapshot) -> Vec<String> {
            snapshot
                .nodes()
                .iter()
                .flat_map(|node| {
                    assert!(
                        node.argument_callable().is_none(),
                        "this fixture has no argument closure"
                    );
                    std::iter::once(format!("{:?}", node.point().durable_key())).chain(
                        node.call_context()
                            .iter()
                            .map(|call| format!("{:?}", call.durable_key())),
                    )
                })
                .chain(
                    snapshot
                        .edges()
                        .iter()
                        .filter_map(|edge| edge.origin.as_ref())
                        .map(|call| format!("{:?}", call.durable_key())),
                )
                .chain(
                    snapshot
                        .boundaries()
                        .iter()
                        .filter_map(|boundary| boundary.origin.as_ref())
                        .map(|call| format!("{:?}", call.durable_key())),
                )
                .collect()
        }

        let source: Arc<str> = Arc::from(
            "package p\nimport files \"os\"\nfunc use() { local := 1; _ = local; _, _ = files.Open(\"x\") }\n",
        );
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/stop\n\ngo 1.22\n")
            .file("helper/helper.go", "package helper\nfunc Target() {}\n")
            .file("main.go", source.as_ref())
            .build();
        let mut config = brokk_bifrost_analysis::analyzer::AnalyzerConfig::default();
        config.go.dependency_discovery.mode =
            brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode::Disabled;
        let workspace = fixture.workspace_analyzer(config);
        let prep = CancellationToken::new();
        let ready = workspace
            .ensure_resolution_for_languages(&[Language::Go], &prep, &prep)
            .unwrap();
        assert!(
            matches!(
                ready,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{ready:?}"
        );
        let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
        let file = fixture.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("the fixture caller has a semantic artifact");
        let call = artifact
            .procedures()
            .iter()
            .find_map(|procedure| {
                let call = procedure.call_sites().first()?;
                artifact
                    .procedure_handle(procedure.id())?
                    .call_site_handle(call.id)
            })
            .expect("the fixture has one package call");
        let dispatch = || {
            let mut budget = SemanticBudget::default();
            workspace
                .semantic_oracle_provider()
                .resolve_call(&call, &mut SemanticRequest::new(&mut budget, &cancellation))
        };
        let snapshot = || {
            let mut budget = SemanticBudget::default();
            workspace.icfg_provider().snapshot(
                call.procedure(),
                IcfgSnapshotLimits::default(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
        };
        let (baseline, baseline_cause) = {
            let _scope =
                AnalyzerQueryScope::with_outer_request(workspace.analyzer(), OuterRequest::new());
            capture_read_execution_cause(workspace.analyzer(), || {
                let baseline = (dispatch().unwrap(), snapshot().unwrap());
                assert!(!request_store_failed());
                assert!(baseline.0.available_value().is_some(), "{:?}", baseline.0);
                assert!(
                    !baseline.1.available_value().unwrap().nodes().is_empty(),
                    "{:?}",
                    baseline.1
                );
                baseline
            })
        };
        assert_eq!(
            baseline_cause, None,
            "the fault baseline must be operationally clean"
        );
        {
            let (attempts, _fake) = fail_workspace_status_once(go);
            let _scope =
                AnalyzerQueryScope::with_outer_request(workspace.analyzer(), OuterRequest::new());
            let (failed, channel_cause) = refused_memo(
                workspace.analyzer(),
                QueryMemoOwner::DispatchSession,
                &attempts,
                dispatch,
            );
            assert_eq!(channel_cause, Some(DerivationExecutionCause::Provider));
            assert_eq!(
                attempts.load(Ordering::Relaxed),
                1,
                "public dispatch reached the fake"
            );
            assert!(request_store_failed());
            assert_dispatch_stopped(&failed);
            let stopped = ResolutionSession::unbounded().finish(());
            assert!(matches!(
                stopped,
                BoundedResolution::Unavailable {
                    reason: "native_store_error",
                    ..
                }
            ));
            assert_eq!(
                stopped.reuse_verdict(),
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
            );
            let (repeated, repeated_cause) = refused_memo(
                workspace.analyzer(),
                QueryMemoOwner::DispatchSession,
                &attempts,
                dispatch,
            );
            assert_eq!(repeated_cause, None, "a stopped call made no new read");
            assert_dispatch_stopped(&repeated);
            let (failed_snapshot, _) = refused_memo(
                workspace.analyzer(),
                QueryMemoOwner::CallTransfer,
                &attempts,
                snapshot,
            );
            assert_stopped(&failed_snapshot);
            assert_eq!(
                attempts.load(Ordering::Relaxed),
                1,
                "the failed request never retries the read"
            );
        }
        {
            let (attempts, _fake) = fail_workspace_status_once(go);
            let _scope =
                AnalyzerQueryScope::with_outer_request(workspace.analyzer(), OuterRequest::new());
            let (failed, cause) = capture_read_execution_cause(workspace.analyzer(), || {
                resolve_definition_batch_with_source(
                    workspace.analyzer(),
                    vec![point(&file, 77, 81)],
                    file.clone(),
                    Arc::clone(&source),
                )
            });
            assert_eq!(
                attempts.load(Ordering::Relaxed),
                1,
                "the raw call must reach the real fake before its cause is assessed"
            );
            assert_eq!(cause, Some(DerivationExecutionCause::Provider));
            assert_eq!(failed.len(), 1);
            assert_unavailable(&failed[0]);
            assert!(request_store_failed());
            let (after_raw, _) = refused_memo(
                workspace.analyzer(),
                QueryMemoOwner::DispatchSession,
                &attempts,
                dispatch,
            );
            assert_dispatch_stopped(&after_raw);
            let (after_raw_snapshot, _) = refused_memo(
                workspace.analyzer(),
                QueryMemoOwner::CallTransfer,
                &attempts,
                snapshot,
            );
            assert_stopped(&after_raw_snapshot);
            assert_eq!(attempts.load(Ordering::Relaxed), 1);
        }
        {
            let _scope =
                AnalyzerQueryScope::with_outer_request(workspace.analyzer(), OuterRequest::new());
            let (recovered, cause) = capture_read_execution_cause(workspace.analyzer(), || {
                (dispatch().unwrap(), snapshot().unwrap())
            });
            assert_eq!(cause, baseline_cause);
            assert!(!request_store_failed());
            assert_eq!(recovered.0.label(), baseline.0.label());
            // Relation-handle equality includes query-local arena identity. A
            // fresh provider owns a new arena; compare all rendered fields and
            // the already-loaded relation/evidence contents across requests.
            assert_eq!(
                format!("{:?}", recovered.0.available_value()),
                format!("{:?}", baseline.0.available_value())
            );
            assert_eq!(
                provenance_contents(recovered.0.available_value().unwrap()),
                provenance_contents(baseline.0.available_value().unwrap())
            );
            // ProcedureHandle::Debug omits its interpretation. Durable keys
            // include it for candidate targets and every retained ICFG handle.
            assert_eq!(
                recovered
                    .0
                    .available_value()
                    .unwrap()
                    .candidates()
                    .iter()
                    .map(|candidate| candidate.target.durable_key())
                    .collect::<Vec<_>>(),
                baseline
                    .0
                    .available_value()
                    .unwrap()
                    .candidates()
                    .iter()
                    .map(|candidate| candidate.target.durable_key())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                snapshot_procedure_keys(recovered.1.available_value().unwrap()),
                snapshot_procedure_keys(baseline.1.available_value().unwrap())
            );
            assert_eq!(recovered.1.label(), baseline.1.label());
            assert_eq!(
                format!("{:?}", recovered.1.available_value()),
                format!("{:?}", baseline.1.available_value())
            );
        }
    }

    #[test]
    #[hardwon(
        "#11775: a failed raw request must refuse an existing warm native answer before its memo lookup"
    )]
    fn raw_definition_failed_context_refuses_a_real_native_memo_hit() {
        let source: Arc<str> = Arc::from(
            "package p\nimport \"example.test/stop/helper\"\nfunc use() { helper.Target() }\n",
        );
        let (fixture, analyzer) = fixture(&source);
        let file = fixture.file("main.go");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut context = DefinitionBatchContext::new(&analyzer, scope.token());
        context
            .sources
            .insert(file.clone(), Ok(Arc::clone(&source)));
        let mut batch = GoDefinitionBatchOperation {
            analyzer: &analyzer,
            selected_snapshot: None,
            request: None,
            file: None,
            open_reads: None,
            disabled: false,
            opened_operations: 0,
        };
        let first = resolve_one_with_evidence(
            &analyzer,
            scope.token(),
            &mut context,
            point(&file, 64, 70),
            None,
            None,
            None,
            Some(&mut batch),
        );
        assert_eq!(
            first.outcome.status,
            DefinitionLookupStatus::Resolved,
            "{first:?}"
        );
        let before = batch
            .request
            .as_ref()
            .expect("complete native owner retained")
            .forward_candidate_cache_hits_for_test();
        let second = resolve_one_with_evidence(
            &analyzer,
            scope.token(),
            &mut context,
            point(&file, 64, 70),
            None,
            None,
            None,
            Some(&mut batch),
        );
        assert_eq!(
            format!("{:?}", second.outcome),
            format!("{:?}", first.outcome)
        );
        let native = batch.request.as_ref().expect("warm native owner retained");
        let hits = native.forward_candidate_cache_hits_for_test();
        assert!(
            hits > before,
            "the repeated normal answer must actually hit its candidate cache"
        );
        let native_pointer = std::ptr::from_ref(native.as_ref());
        assert_eq!(batch.opened_operations, 1);
        scope.record_store_error_for_test(StoreError::new("#11775 failure after the warm answer"));
        let refused = resolve_one_with_evidence(
            &analyzer,
            scope.token(),
            &mut context,
            point(&file, 64, 70),
            None,
            None,
            None,
            Some(&mut batch),
        );
        assert_no_evidence(&refused);
        let native = batch
            .request
            .as_ref()
            .expect("pre-body refusal never entered or discarded the memo");
        assert_eq!(std::ptr::from_ref(native.as_ref()), native_pointer);
        assert_eq!(native.forward_candidate_cache_hits_for_test(), hits);
        assert_eq!(batch.opened_operations, 1);
    }
}

#[cfg(test)]
mod tree_budget_tests {
    use super::*;

    #[test]
    fn tree_owner_shares_and_keeps_evicted_tree_charged() {
        let budget = RetentionBudget::for_tests();
        let first = GoTreeCache::shared(&budget);
        let second = GoTreeCache::shared(&budget);
        assert!(Arc::ptr_eq(&first, &second));
        let tree = first.parse("package main\nfunc main() {}\n").unwrap();
        let same_content = second.parse("package main\nfunc main() {}\n").unwrap();
        assert!(Arc::ptr_eq(&tree, &same_content));
        let other_content = second.parse("package other\n").unwrap();
        assert!(!Arc::ptr_eq(&tree, &other_content));
        drop(same_content);
        drop(other_content);
        let populated = budget.accounted_bytes();
        assert!(populated > 0);
        first.region.invalidate_all();
        assert!(budget.accounted_bytes() > 0);
        assert_eq!(tree.root_node().kind(), "source_file");
        drop(first);
        drop(second);
        assert!(budget.accounted_bytes() > 0);
        drop(tree);
        assert_eq!(budget.accounted_bytes(), 0);
    }
}
