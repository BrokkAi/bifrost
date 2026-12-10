//! Loaded-policy resolution of qualified call, receiver and value locators.
//!
//! Qualified locators are authoring convenience only. This module resolves
//! them once, against the analyzer's existing declaration lookup and active
//! semantic-model overlay, and leaves the relational evaluator with only
//! typed identity predicates.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::languages::language_support;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    ActiveSemanticModelSnapshot, FamilyOpen, SemanticModelCallableKey, SemanticModelCompleteness,
    SemanticModelNamespace, SemanticModelOverlay, SemanticModelOverlayDisposition,
    SemanticModelOverlayMatch, SemanticModelProvenance, SemanticModelSymbol,
    SemanticModelSymbolKind, symbol_retained_bytes,
};
use brokk_bifrost_analysis::analyzer::usages::effects::modeled_procedure_key_for_unit;
use brokk_bifrost_analysis::analyzer::{
    CodeUnit, CodeUnitType, DescendantIndexScope, IAnalyzer, Language,
    observe_thread_read_completeness, read_attribution_records_reads,
};
use brokk_bifrost_analysis::retention_budget::{BudgetRegion, RetainedBytes, RetentionBudget};
use brokk_bifrost_core::analyzer::model::{LanguageDialect, semantic_pack_realm};
use brokk_bifrost_core::analyzer::project::analyzer_input_epoch;
use brokk_bifrost_rql_api::query::{
    CallIdentity, CodeQuery, CodeQueryPlan, CodeQueryPlanSource, InstantiatedType, QueryStep,
    ResolvedCallIdentity, ResolvedCallIdentityKind, ResolvedCallProof, ResolvedCallReceiverType,
    SetOperator, plan_code_languages,
};

use super::definition::*;
use super::source::{PolicySourceError, source_error};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SourceDefinitionsCacheKey {
    input_epoch: u64,
    analysis_generation: u64,
    languages: Option<Vec<Language>>,
    fq_name: String,
}

impl RetainedBytes for SourceDefinitionsCacheKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.languages.as_ref().map_or(0, |langs| {
                langs.capacity() * std::mem::size_of::<Language>()
            })
            + self.fq_name.capacity()
    }
}

#[derive(Clone)]
struct CachedSourceDefinitions(Vec<CodeUnit>);

impl RetainedBytes for CachedSourceDefinitions {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.0.capacity() * std::mem::size_of::<CodeUnit>()
            + self
                .0
                .iter()
                .map(|unit| {
                    unit.retained_bytes()
                        .saturating_sub(std::mem::size_of::<CodeUnit>())
                })
                .sum::<usize>()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OverlaySymbolCacheKey {
    input_epoch: u64,
    analysis_generation: u64,
    overlay_ptr: usize,
    languages: Option<Vec<Language>>,
    name: String,
}

impl RetainedBytes for OverlaySymbolCacheKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.languages.as_ref().map_or(0, |langs| {
                langs.capacity() * std::mem::size_of::<Language>()
            })
            + self.name.capacity()
    }
}

#[derive(Clone)]
struct CachedOverlaySymbols {
    disposition: SemanticModelOverlayDisposition,
    records: Vec<Arc<SemanticModelSymbol>>,
}

impl RetainedBytes for CachedOverlaySymbols {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.records.capacity() * std::mem::size_of::<Arc<SemanticModelSymbol>>()
            + self
                .records
                .iter()
                .map(|symbol| symbol_retained_bytes(symbol))
                .sum::<usize>()
    }
}

/// Strictly request-scoped memo shared across the policies registered in one
/// coordinator pass. Uses interior mutability (`RefCell`) so it is `!Sync` and
/// cannot be attached to long-lived workspace or analyzer state. Candidate
/// vectors are admitted into the owner's `RetentionBudget`, invalidated if the
/// process-local analyzer input epoch or project analysis generation advances
/// mid-batch (e.g., on corrupt source-publication withdrawal), and dropped when
/// the registration pass finishes. The epoch tuple is process-local and never
/// enters any persisted key.
pub(crate) struct RegistrationLocatorMemo {
    epoch: Cell<Option<(u64, u64)>>,
    language_is_empty: RefCell<HashMap<Language, bool>>,
    source_definitions: BudgetRegion<SourceDefinitionsCacheKey, CachedSourceDefinitions>,
    model_symbols: BudgetRegion<OverlaySymbolCacheKey, CachedOverlaySymbols>,
    /// Retain referenced overlays for the short lifetime of this request-local
    /// memo so cached `Arc::as_ptr` keys can never alias a freed allocation.
    pinned_overlays: RefCell<Vec<Arc<SemanticModelOverlay>>>,
}

impl Drop for RegistrationLocatorMemo {
    fn drop(&mut self) {
        self.clear_entries();
    }
}

impl RegistrationLocatorMemo {
    pub(crate) fn new(budget: &RetentionBudget) -> Self {
        Self {
            epoch: Cell::new(None),
            language_is_empty: RefCell::new(HashMap::new()),
            source_definitions: budget.region("policy.registration_locator_definitions", None),
            model_symbols: budget.region("policy.registration_locator_models", None),
            pinned_overlays: RefCell::new(Vec::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn retained_entries(&self) -> usize {
        self.source_definitions.stats().entries + self.model_symbols.stats().entries
    }

    #[cfg(test)]
    pub(crate) fn retained_source_definition_entries(&self) -> usize {
        self.source_definitions.stats().entries
    }

    fn current_epoch(analyzer: &dyn IAnalyzer) -> (u64, u64) {
        (
            analyzer_input_epoch(),
            analyzer.project().analysis_generation(),
        )
    }

    fn clear_entries(&self) {
        self.language_is_empty.borrow_mut().clear();
        self.source_definitions.invalidate_all();
        self.model_symbols.invalidate_all();
        self.pinned_overlays.borrow_mut().clear();
    }

    fn sync_epoch(&self, analyzer: &dyn IAnalyzer) -> (u64, u64) {
        let current = Self::current_epoch(analyzer);
        match self.epoch.get() {
            Some(recorded) if recorded == current => current,
            Some(_) => {
                self.clear_entries();
                self.epoch.set(Some(current));
                current
            }
            None => {
                self.epoch.set(Some(current));
                current
            }
        }
    }

    fn run_fill<T>(
        &self,
        analyzer: &dyn IAnalyzer,
        epoch_before: (u64, u64),
        fill: impl FnOnce() -> T,
    ) -> (T, bool) {
        let (value, thread_complete) = observe_thread_read_completeness(fill);
        let epoch_after = Self::current_epoch(analyzer);
        if epoch_after != epoch_before {
            self.clear_entries();
            self.epoch.set(Some(epoch_after));
            return (value, false);
        }
        let complete = thread_complete
            && (analyzer.supports_selected_read_recording()
                || analyzer.current_query_read_completion().is_ok());
        (value, complete)
    }

    fn language_is_empty(&self, analyzer: &dyn IAnalyzer, language: Language) -> bool {
        if read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
            return analyzer.analyzed_files_for_language(language).is_empty();
        }
        let epoch = self.sync_epoch(analyzer);
        if let Some(&cached) = self.language_is_empty.borrow().get(&language) {
            return cached;
        }
        let (is_empty, complete) = self.run_fill(analyzer, epoch, || {
            analyzer.analyzed_files_for_language(language).is_empty()
        });
        if complete {
            self.language_is_empty
                .borrow_mut()
                .insert(language, is_empty);
        }
        is_empty
    }

    fn source_definitions(
        &self,
        analyzer: &dyn IAnalyzer,
        family_languages: Option<&[Language]>,
        fq_name: &str,
    ) -> Vec<CodeUnit> {
        let fetch = || match family_languages {
            Some(languages) => analyzer.get_definitions_for_languages(languages, fq_name),
            None => analyzer.get_definitions(fq_name),
        };
        if read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
            return fetch();
        }
        let epoch = self.sync_epoch(analyzer);
        let key = SourceDefinitionsCacheKey {
            input_epoch: epoch.0,
            analysis_generation: epoch.1,
            languages: family_languages.map(<[Language]>::to_vec),
            fq_name: fq_name.to_owned(),
        };
        if let Some(cached) = self.source_definitions.get(&key) {
            return cached.0.clone();
        }
        let (definitions, complete) = self.run_fill(analyzer, epoch, fetch);
        // Never admit partial or failed declaration reads so later policies
        // retry and preserve cold-cache equivalence, while still admitting
        // independent successful fills after an unrelated lookup failed.
        if complete {
            let _ = self
                .source_definitions
                .insert(key, CachedSourceDefinitions(definitions.clone()));
        }
        definitions
    }

    fn overlay_symbols(
        &self,
        analyzer: &dyn IAnalyzer,
        overlay: &Arc<SemanticModelOverlay>,
        family_languages: Option<&[Language]>,
        name: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        if read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
            return query_overlay_symbols_for_family(overlay, name, family_languages);
        }
        let epoch = self.sync_epoch(analyzer);
        let key = OverlaySymbolCacheKey {
            input_epoch: epoch.0,
            analysis_generation: epoch.1,
            overlay_ptr: Arc::as_ptr(overlay) as usize,
            languages: family_languages.map(<[Language]>::to_vec),
            name: name.to_owned(),
        };
        if let Some(cached) = self.model_symbols.get(&key) {
            return SemanticModelOverlayMatch {
                disposition: cached.disposition,
                records: cached.records.clone(),
            };
        }
        let (matched, complete) = self.run_fill(analyzer, epoch, || {
            query_overlay_symbols_for_family(overlay, name, family_languages)
        });
        // Never cache Open dispositions or incomplete reads so every open or
        // failed lookup still runs live and records its incompleteness proof.
        if !matches!(
            matched.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) && complete
        {
            let mut pinned = self.pinned_overlays.borrow_mut();
            if !pinned.iter().any(|existing| Arc::ptr_eq(existing, overlay)) {
                pinned.push(Arc::clone(overlay));
            }
            drop(pinned);
            let _ = self.model_symbols.insert(
                key,
                CachedOverlaySymbols {
                    disposition: matched.disposition,
                    records: matched.records.clone(),
                },
            );
        }
        matched
    }
}

/// How the loaded-policy boundary treats qualified call and receiver locators.
///
/// A host that already holds a pinned analyzer snapshot resolves immediately.
/// The analyzer-free authoring boundary requires an analyzer, because an
/// unresolved qualified locator there is an authoring error. The built-in
/// catalog boundary defers: the qualified name stays in the loaded plan and a
/// host resolves it once, after workspace activation, against the active
/// immutable semantic-model snapshot.
#[derive(Clone, Copy)]
pub(crate) enum LocatorResolution<'a> {
    Analyzer {
        analyzer: &'a dyn IAnalyzer,
        memo: Option<&'a RegistrationLocatorMemo>,
    },
    /// Endpoint lookup failures remain attached to their authored query.
    EndpointAnalyzer {
        analyzer: &'a dyn IAnalyzer,
        memo: Option<&'a RegistrationLocatorMemo>,
    },
    Required,
    Deferred,
}

impl<'a> LocatorResolution<'a> {
    pub(crate) const fn analyzer_only(analyzer: &'a dyn IAnalyzer) -> Self {
        Self::Analyzer {
            analyzer,
            memo: None,
        }
    }

    pub(crate) const fn analyzer_with_memo(
        analyzer: &'a dyn IAnalyzer,
        memo: &'a RegistrationLocatorMemo,
    ) -> Self {
        Self::Analyzer {
            analyzer,
            memo: Some(memo),
        }
    }

    pub(crate) const fn analyzer(self) -> Option<&'a dyn IAnalyzer> {
        match self {
            Self::Analyzer { analyzer, .. } | Self::EndpointAnalyzer { analyzer, .. } => {
                Some(analyzer)
            }
            Self::Required | Self::Deferred => None,
        }
    }

    pub(crate) const fn memo(self) -> Option<&'a RegistrationLocatorMemo> {
        match self {
            Self::Analyzer { memo, .. } | Self::EndpointAnalyzer { memo, .. } => memo,
            Self::Required | Self::Deferred => None,
        }
    }

    pub(crate) const fn endpoints(self) -> Self {
        match self {
            Self::Analyzer { analyzer, memo } => Self::EndpointAnalyzer { analyzer, memo },
            other => other,
        }
    }

    pub(crate) const fn non_endpoint(self) -> Self {
        match self {
            Self::EndpointAnalyzer { analyzer, memo } => Self::Analyzer { analyzer, memo },
            other => other,
        }
    }

    pub(crate) const fn is_deferred(self) -> bool {
        matches!(self, Self::Deferred)
    }
}

#[derive(Debug, Clone, Copy)]
enum LocatorRole {
    Callable,
    ReceiverType,
    Value,
}

impl LocatorRole {
    const ALL: [Self; 3] = [Self::Callable, Self::ReceiverType, Self::Value];

    const fn public(self) -> ResolvedPolicyLocatorRole {
        match self {
            Self::Callable => ResolvedPolicyLocatorRole::Callable,
            Self::ReceiverType => ResolvedPolicyLocatorRole::ReceiverType,
            Self::Value => ResolvedPolicyLocatorRole::Value,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Callable => "call",
            Self::ReceiverType => "receiver type",
            Self::Value => "value",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum LocatorFailure {
    Zero,
    Ambiguous,
    Partial,
    InactiveModel,
    Incomplete,
}

impl LocatorFailure {
    const ALL: [Self; 5] = [
        Self::Zero,
        Self::Ambiguous,
        Self::Partial,
        Self::InactiveModel,
        Self::Incomplete,
    ];

    const fn code(self, role: LocatorRole) -> &'static str {
        match (role, self) {
            (LocatorRole::Callable, Self::Zero) => "qualified-call-locator-zero",
            (LocatorRole::Callable, Self::Ambiguous) => "qualified-call-locator-ambiguous",
            (LocatorRole::Callable, Self::Partial) => "qualified-call-locator-partial",
            (LocatorRole::Callable, Self::InactiveModel) => "qualified-call-locator-inactive-model",
            (LocatorRole::Callable, Self::Incomplete) => "qualified-call-locator-incomplete",
            (LocatorRole::ReceiverType, Self::Zero) => "qualified-receiver-locator-zero",
            (LocatorRole::ReceiverType, Self::Ambiguous) => "qualified-receiver-locator-ambiguous",
            (LocatorRole::ReceiverType, Self::Partial) => "qualified-receiver-locator-partial",
            (LocatorRole::ReceiverType, Self::InactiveModel) => {
                "qualified-receiver-locator-inactive-model"
            }
            (LocatorRole::ReceiverType, Self::Incomplete) => {
                "qualified-receiver-locator-incomplete"
            }
            (LocatorRole::Value, Self::Zero) => "qualified-value-locator-zero",
            (LocatorRole::Value, Self::Ambiguous) => "qualified-value-locator-ambiguous",
            (LocatorRole::Value, Self::Partial) => "qualified-value-locator-partial",
            (LocatorRole::Value, Self::InactiveModel) => "qualified-value-locator-inactive-model",
            (LocatorRole::Value, Self::Incomplete) => "qualified-value-locator-incomplete",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::Zero => "did not resolve to an exact identity",
            Self::Ambiguous => "resolved to multiple exact identities",
            Self::Partial => "resolved only through partial or uncertain model evidence",
            Self::InactiveModel => "requires an inactive semantic model",
            Self::Incomplete => {
                "could not be resolved because the analyzer/model context is incomplete"
            }
        }
    }
}

enum ResolvedLocatorIdentity {
    Workspace {
        identity: String,
        root: CodeUnit,
    },
    ActiveSemanticModel {
        callable_name: Option<String>,
        identity: String,
        provenance: Box<SemanticModelProvenance>,
    },
    /// The known members of a callable overload family that no active model
    /// certifies complete (#10761).
    PossibleSemanticModel {
        callable_name: Option<String>,
        identity: String,
        provenance: Box<SemanticModelProvenance>,
    },
}

impl ResolvedLocatorIdentity {
    fn callable_name(&self) -> Option<String> {
        match self {
            Self::Workspace { root, .. }
                if root.source().language() == Language::Rust && !root.identifier().is_empty() =>
            {
                Some(root.identifier().to_owned())
            }
            Self::ActiveSemanticModel { callable_name, .. }
            | Self::PossibleSemanticModel { callable_name, .. } => callable_name.clone(),
            _ => None,
        }
    }

    fn kind(&self) -> ResolvedPolicyLocatorKind {
        match self {
            Self::Workspace { .. } => ResolvedPolicyLocatorKind::WorkspaceDeclaration,
            Self::ActiveSemanticModel { .. } => ResolvedPolicyLocatorKind::ActiveSemanticModel,
            Self::PossibleSemanticModel { .. } => ResolvedPolicyLocatorKind::PossibleSemanticModel,
        }
    }

    fn identity(&self) -> &str {
        match self {
            Self::Workspace { identity, .. }
            | Self::ActiveSemanticModel { identity, .. }
            | Self::PossibleSemanticModel { identity, .. } => identity,
        }
    }

    fn provenance(&self) -> Option<SemanticModelProvenance> {
        match self {
            Self::Workspace { .. } => None,
            Self::ActiveSemanticModel { provenance, .. }
            | Self::PossibleSemanticModel { provenance, .. } => Some((**provenance).clone()),
        }
    }
}

fn resolved_call_identity_kind(kind: ResolvedPolicyLocatorKind) -> ResolvedCallIdentityKind {
    match kind {
        ResolvedPolicyLocatorKind::WorkspaceDeclaration => {
            ResolvedCallIdentityKind::WorkspaceDeclaration
        }
        ResolvedPolicyLocatorKind::ActiveSemanticModel => {
            ResolvedCallIdentityKind::ActiveSemanticModel
        }
        ResolvedPolicyLocatorKind::PossibleSemanticModel => {
            ResolvedCallIdentityKind::PossibleSemanticModel
        }
    }
}

/// Resolve every qualified locator reachable from one policy definition.
pub(super) fn resolve_policy_definition_locators(
    definition: &mut PolicyDefinition,
    locators: LocatorResolution<'_>,
) -> Result<(), PolicySourceError> {
    match &mut definition.analysis {
        PolicyAnalysis::Match { spec } => resolve_selector_locators(&mut spec.selector, locators),
        PolicyAnalysis::Assertion { spec } => {
            if let Some(plan) = &mut spec.relational {
                resolve_relational_assertion_plan(plan, locators)
            } else {
                resolve_selector_locators(&mut spec.subject, locators)
            }
        }
        PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
            resolve_taint_set(&mut spec.sources, locators)?;
            resolve_taint_set(&mut spec.sinks, locators)?;
            resolve_taint_set(&mut spec.sanitizers, locators)?;
            for entry in &mut spec.sanitizers.entries {
                if let TaintSanitizerKind::Conditional { requires, .. } = &mut entry.kind {
                    for item in requires {
                        if let TaintSanitizerCondition::ResultOf(selector) = &mut item.condition {
                            resolve_selector_locators(selector, locators)?;
                        }
                    }
                }
            }
            resolve_taint_set(&mut spec.entry_points, locators)?;
            resolve_taint_set(&mut spec.transforms, locators)?;
            resolve_taint_set(&mut spec.external_models, locators)?;
            resolve_taint_entries(&mut spec.store_writes, locators)?;
            resolve_taint_entries(&mut spec.store_reads, locators)?;
            if let Some(without) = &mut spec.without_flow {
                resolve_taint_set(&mut without.sources, locators)?;
                resolve_taint_set(&mut without.sanitizers, locators)?;
                for entry in &mut without.sanitizers.entries {
                    if let TaintSanitizerKind::Conditional { requires, .. } = &mut entry.kind {
                        for item in requires {
                            if let TaintSanitizerCondition::ResultOf(selector) = &mut item.condition
                            {
                                resolve_selector_locators(selector, locators)?;
                            }
                        }
                    }
                }
                resolve_taint_set(&mut without.transforms, locators)?;
                resolve_taint_set(&mut without.external_models, locators)?;
            }
            Ok(())
        }
        PolicyAnalysis::Typestate { spec } => {
            for subject in &mut spec.subjects.entries {
                resolve_selector_locators(&mut subject.selector, locators)?;
            }
            for transfer in &mut spec.automaton.transfers {
                resolve_selector_locators(&mut transfer.selector, locators)?;
            }
            for event in &mut spec.automaton.events {
                if let TypestateEventTrigger::Calls { selector, .. } = &mut event.trigger {
                    resolve_selector_locators(selector, locators)?;
                }
            }
            Ok(())
        }
    }
}

fn resolve_taint_set<T>(
    set: &mut TaintEndpointSet<T>,
    locators: LocatorResolution<'_>,
) -> Result<(), PolicySourceError>
where
    T: TaintSelectorAccess,
{
    resolve_taint_entries(&mut set.entries, locators)
}

fn resolve_taint_entries<T>(
    entries: &mut [T],
    locators: LocatorResolution<'_>,
) -> Result<(), PolicySourceError>
where
    T: TaintSelectorAccess,
{
    for entry in entries {
        resolve_selector_locators(entry.selector_mut(), locators.endpoints())?;
    }
    Ok(())
}

trait TaintSelectorAccess {
    fn selector(&self) -> &PolicySelector;
    fn selector_mut(&mut self) -> &mut PolicySelector;
}

impl TaintSelectorAccess for TaintSourceSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

impl TaintSelectorAccess for TaintSinkSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

impl TaintSelectorAccess for TaintSanitizerSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

impl TaintSelectorAccess for TaintEntryPointSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

impl TaintSelectorAccess for TaintTransformSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

impl TaintSelectorAccess for TaintExternalModelSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

impl TaintSelectorAccess for TaintStoreWriteSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

impl TaintSelectorAccess for TaintStoreReadSpec {
    fn selector(&self) -> &PolicySelector {
        &self.selector
    }

    fn selector_mut(&mut self) -> &mut PolicySelector {
        &mut self.selector
    }
}

/// Return resolved locator metadata in the same stable traversal order used by
/// policy authoring. This metadata belongs to the loaded-policy projection;
/// the selector hash contains only the resolved stable identity.
pub(super) fn resolved_locator_metadata(
    definition: &PolicyDefinition,
) -> Vec<&ResolvedPolicyLocator> {
    let mut locators = Vec::new();
    match &definition.analysis {
        PolicyAnalysis::Match { spec } => {
            collect_selector_locators(&spec.selector, &mut locators);
            for guard in &spec.guards.barriers {
                for (_, selector) in guard.selectors(TAINT_SET_SEGMENTS) {
                    collect_selector_locators(selector, &mut locators);
                }
            }
        }
        PolicyAnalysis::Assertion { spec } => {
            if let Some(plan) = &spec.relational {
                for binding in &plan.bindings {
                    let RowBindingSource::Query(selector) = &binding.source;
                    collect_selector_locators(selector, &mut locators);
                }
            } else {
                collect_selector_locators(&spec.subject, &mut locators);
            }
        }
        PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
            for guard in &spec.guards.barriers {
                for (_, selector) in guard.selectors(TAINT_SET_SEGMENTS) {
                    collect_selector_locators(selector, &mut locators);
                }
            }
            if let Some(without) = &spec.without_flow {
                for guard in &without.guards.barriers {
                    for (_, selector) in guard.selectors(WITHOUT_FLOW_SET_SEGMENTS) {
                        collect_selector_locators(selector, &mut locators);
                    }
                }
            }
            collect_taint_set_locators(&spec.sources, &mut locators);
            collect_taint_set_locators(&spec.sinks, &mut locators);
            collect_taint_set_locators(&spec.sanitizers, &mut locators);
            for entry in &spec.sanitizers.entries {
                for (_, selector) in entry.kind.requirement_selectors() {
                    collect_selector_locators(selector, &mut locators);
                }
            }
            collect_taint_set_locators(&spec.entry_points, &mut locators);
            collect_taint_set_locators(&spec.transforms, &mut locators);
            collect_taint_set_locators(&spec.external_models, &mut locators);
            collect_taint_entry_locators(&spec.store_writes, &mut locators);
            collect_taint_entry_locators(&spec.store_reads, &mut locators);
        }
        PolicyAnalysis::Typestate { spec } => {
            for subject in &spec.subjects.entries {
                collect_selector_locators(&subject.selector, &mut locators);
            }
            for transfer in &spec.automaton.transfers {
                collect_selector_locators(&transfer.selector, &mut locators);
            }
            for event in &spec.automaton.events {
                if let TypestateEventTrigger::Calls { selector, .. } = &event.trigger {
                    collect_selector_locators(selector, &mut locators);
                }
            }
        }
    }
    locators
}

fn collect_taint_set_locators<'a, T: TaintSelectorAccess>(
    set: &'a TaintEndpointSet<T>,
    locators: &mut Vec<&'a ResolvedPolicyLocator>,
) {
    collect_taint_entry_locators(&set.entries, locators);
}

fn collect_taint_entry_locators<'a, T: TaintSelectorAccess>(
    entries: &'a [T],
    locators: &mut Vec<&'a ResolvedPolicyLocator>,
) {
    for entry in entries {
        collect_selector_locators(entry.selector(), locators);
    }
}

fn collect_selector_locators<'a>(
    selector: &'a PolicySelector,
    locators: &mut Vec<&'a ResolvedPolicyLocator>,
) {
    if let PolicySelector::Inline {
        resolved_locators, ..
    } = selector
    {
        locators.extend(resolved_locators);
    }
}

fn resolve_relational_assertion_plan(
    plan: &mut RelationalAssertionPlan,
    locators: LocatorResolution<'_>,
) -> Result<(), PolicySourceError> {
    for binding in &mut plan.bindings {
        let RowBindingSource::Query(selector) = &mut binding.source;
        resolve_selector_locators(selector, locators)?;
    }
    Ok(())
}

pub(super) fn resolve_selector_locators(
    selector: &mut PolicySelector,
    locators: LocatorResolution<'_>,
) -> Result<(), PolicySourceError> {
    if let PolicySelector::Inline {
        query,
        resolved_locators,
        ..
    } = selector
    {
        resolve_query_locators(query, resolved_locators, locators)?;
    }
    Ok(())
}

pub(super) fn resolve_query_locators(
    query: &mut CodeQuery,
    resolved_locators: &mut Vec<ResolvedPolicyLocator>,
    locators: LocatorResolution<'_>,
) -> Result<(), PolicySourceError> {
    // Preserve the exact pre-order stack walk (`pending.pop()` / `child_plans_mut`)
    // so `resolved_locators` ordering and `policy_hash` stay identical to master,
    // while computing each plan's step-reachable languages bottom-up via
    // `plan_source_output_code_languages`.
    let effective_plan = query.plan.with_intrinsic_language_scopes().into_owned();
    let mut pending = vec![(&mut query.plan, &effective_plan)];
    while let Some((plan, effective)) = pending.pop() {
        // Inertness checks whether the plan's own seeds can select any file in
        // the workspace; lookup scope tracks the languages whose rows can
        // actually reach each step, widening conservatively across traversals
        // that can cross file or language boundaries (e.g. Python -> C#
        // `occurrence-target`).
        let inert_languages = plan_code_languages(effective);
        let mut step_languages = plan_source_output_code_languages(&effective.source);
        if let CodeQueryPlanSource::Seed(seed) = &mut plan.source {
            let scope = LocatorLanguageScope {
                lookup: &step_languages,
                inert: &inert_languages,
            };
            for pattern in std::iter::once(&mut seed.root)
                .chain(seed.inside.iter_mut())
                .chain(seed.inside_decl.iter_mut())
                .chain(seed.inside_iteration.iter_mut())
                .chain(seed.not_inside.iter_mut())
            {
                pattern.visit_qualifying_types_mut(&mut |ty| {
                    resolve_query_type(ty, locators, scope, resolved_locators)
                })?;
            }
        }
        let authored_children = plan.source.child_plans_mut();
        let effective_children = effective.source.child_plans();
        assert_eq!(authored_children.len(), effective_children.len());
        pending.extend(authored_children.into_iter().zip(effective_children));
        for step in &mut plan.steps {
            if step_may_change_language(step) {
                step_languages = Language::ANALYZABLE.to_vec();
            }
            let scope = LocatorLanguageScope {
                lookup: &step_languages,
                inert: &inert_languages,
            };
            match step {
                QueryStep::ReferencesOf(filter)
                | QueryStep::UsedBy(filter)
                | QueryStep::Uses(filter) => {
                    if let Some(enclosing) = &mut filter.enclosing {
                        enclosing.pattern.visit_qualifying_types_mut(&mut |ty| {
                            resolve_query_type(ty, locators, scope, resolved_locators)
                        })?;
                        enclosing.canonical = enclosing.pattern.to_canonical_json();
                    }
                }
                QueryStep::EdgesOf(filter) | QueryStep::EdgesFrom(filter) => {
                    if let Some(enclosing) = &mut filter.enclosing {
                        enclosing.pattern.visit_qualifying_types_mut(&mut |ty| {
                            resolve_query_type(ty, locators, scope, resolved_locators)
                        })?;
                        enclosing.canonical = enclosing.pattern.to_canonical_json();
                    }
                }
                QueryStep::ExactExternalCallee(Some(identity)) => {
                    let rust_std = match identity {
                        CallIdentity::Qualified { value, .. } => {
                            scope.lookup.contains(&Language::Rust)
                                && brokk_bifrost_analysis::analyzer::semantic_model::rust_qualified_path::RustQualifiedPath::parse(value)
                                    .is_some_and(|path| matches!(path.root(), "std" | "core" | "alloc"))
                        }
                        _ => false,
                    };
                    {
                        let result = resolve_query_identity(
                            identity,
                            ResolvedCallProof::Exact,
                            LocatorRole::Callable,
                            ReceiverTypeConstraintKind::Exact,
                            locators,
                            scope,
                            resolved_locators,
                        );
                        if let Err(error) = result
                            && !rust_std
                        {
                            // An active facade may carry the only available path
                            // to the target. Its defining model need not itself be
                            // active, so a missing direct locator is not absence.
                            let facade_may_supply_target = scope.lookup.contains(&Language::Rust)
                                && matches!(
                                    error.diagnostic.code,
                                    "qualified-call-locator-zero"
                                        | "qualified-call-locator-inactive-model"
                                        | "qualified-call-locator-partial"
                                        | "qualified-call-locator-incomplete"
                                )
                                && locators.analyzer()
                                    .and_then(|analyzer| analyzer.semantic_model_overlay_read().published())
                                    .is_some_and(|overlay| {
                                        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{RustReexportLookup, RustReexportNamespace};
                                        let target = match identity {
                                            CallIdentity::Qualified { value, .. } => Some(value.as_str()),
                                            CallIdentity::Stable(_) => None,
                                        };
                                        let routed = target.is_some_and(|target| !matches!(
                                            overlay.rust_reexport_lookup_recording(target, RustReexportNamespace::Value),
                                            RustReexportLookup::Absent
                                        ));
                                        routed || overlay.active_models().is_some_and(|active| active.shards().iter().any(|shard| {
                                            shard.manifest.language == "rust" && (
                                                shard.manifest.rust_external_reexports_truncated
                                                || shard.manifest.rust_external_reexports_glob_incomplete
                                                || shard.manifest.rust_external_reexports.iter().any(|edge|
                                                    target.is_none_or(|target| rust_reexport_may_target(edge, target))))
                                        }))
                                    });
                            if !facade_may_supply_target {
                                return Err(error);
                            }
                        }
                        if identity.is_resolved_workspace_declaration() {
                            let range = match identity {
                                CallIdentity::Qualified { source_range, .. } => {
                                    source_range.clone().unwrap_or(0..0)
                                }
                                _ => 0..0,
                            };
                            return Err(source_error(
                                "invalid-external-callee-source-locator",
                                range,
                                "exact-external-callee requires an external callable, not a workspace declaration",
                            ));
                        }
                    }
                }
                QueryStep::ResolvedCall(filter) => {
                    resolve_query_identity(
                        &mut filter.resolves_to,
                        filter.proof,
                        LocatorRole::Callable,
                        ReceiverTypeConstraintKind::Exact,
                        locators,
                        scope,
                        resolved_locators,
                    )?;
                    if let Some(receiver_type) = &mut filter.receiver_type {
                        match receiver_type {
                            ResolvedCallReceiverType::Exact(identity) => resolve_query_identity(
                                identity,
                                filter.proof,
                                LocatorRole::ReceiverType,
                                ReceiverTypeConstraintKind::Exact,
                                locators,
                                scope,
                                resolved_locators,
                            )?,
                            ResolvedCallReceiverType::AssignableTo {
                                root,
                                resolved_identities,
                            } => resolve_query_receiver_family(
                                root,
                                resolved_identities,
                                locators,
                                scope,
                                resolved_locators,
                            )?,
                        }
                    }
                }
                QueryStep::ResolvedValue(filter) => resolve_query_identity(
                    &mut filter.resolves_to,
                    filter.proof,
                    LocatorRole::Value,
                    ReceiverTypeConstraintKind::Exact,
                    locators,
                    scope,
                    resolved_locators,
                )?,
                _ => {}
            }
        }
    }
    Ok(())
}

fn seed_code_languages(selected: &[Language]) -> Vec<Language> {
    if selected.is_empty() {
        Language::ANALYZABLE.to_vec()
    } else {
        selected.to_vec()
    }
}

fn merge_code_languages(sets: impl IntoIterator<Item = Vec<Language>>) -> Vec<Language> {
    let mut merged = Vec::new();
    for set in sets {
        if set.is_empty()
            || Language::ANALYZABLE
                .iter()
                .all(|language| set.contains(language))
        {
            return Language::ANALYZABLE.to_vec();
        }
        merged.extend(set);
    }
    merged.sort_by_key(|language| language.config_label());
    merged.dedup();
    merged
}

#[derive(Clone, Copy)]
struct LocatorLanguageScope<'a> {
    /// Languages whose rows can reach the current step and answer its lookup.
    lookup: &'a [Language],
    /// Languages selected by the plan's own seeds, which govern whether an
    /// unresolved locator is inert because the plan can produce zero rows.
    inert: &'a [Language],
}

fn step_may_change_language(step: &QueryStep) -> bool {
    step.op().may_change_row_language()
}

fn plan_output_code_languages(plan: &CodeQueryPlan) -> Vec<Language> {
    if plan.steps.iter().any(step_may_change_language) {
        return Language::ANALYZABLE.to_vec();
    }
    plan_source_output_code_languages(&plan.source)
}

fn plan_source_output_code_languages(source: &CodeQueryPlanSource) -> Vec<Language> {
    match source {
        CodeQueryPlanSource::Seed(seed) => seed_code_languages(&seed.languages),
        CodeQueryPlanSource::Occurrences(seed) => seed_code_languages(&seed.languages),
        CodeQueryPlanSource::Scopes(seed) => seed_code_languages(&seed.languages),
        CodeQueryPlanSource::Bindings(seed) => seed_code_languages(&seed.languages),
        CodeQueryPlanSource::Paths(seed) => seed_code_languages(&seed.languages),
        CodeQueryPlanSource::GenerationSites(seed) => seed_code_languages(&seed.languages),
        CodeQueryPlanSource::Exports(seed) => seed_code_languages(&seed.languages),
        CodeQueryPlanSource::ConfigurationFacts(_) | CodeQueryPlanSource::DependencyEvidence(_) => {
            Vec::new()
        }
        CodeQueryPlanSource::Set { op, branches } => {
            let branch_languages = branches.iter().map(plan_output_code_languages);
            match op {
                SetOperator::Except => branch_languages.into_iter().next().unwrap_or_default(),
                SetOperator::Union | SetOperator::Intersect => {
                    merge_code_languages(branch_languages)
                }
            }
        }
        CodeQueryPlanSource::CallReachability(_) => Language::ANALYZABLE.to_vec(),
        CodeQueryPlanSource::Correlate(correlation) => {
            plan_output_code_languages(&correlation.code)
        }
        CodeQueryPlanSource::RequireBoth(requirement) => {
            plan_output_code_languages(&requirement.code)
        }
        CodeQueryPlanSource::Join(join) => merge_code_languages([
            plan_output_code_languages(&join.left),
            plan_output_code_languages(&join.right),
        ]),
    }
}

fn resolve_query_type(
    ty: &mut InstantiatedType,
    locators: LocatorResolution<'_>,
    scope: LocatorLanguageScope<'_>,
    resolved_locators: &mut Vec<ResolvedPolicyLocator>,
) -> Result<(), PolicySourceError> {
    let mut pending = vec![ty];
    while let Some(ty) = pending.pop() {
        pending.extend(ty.arguments.iter_mut());
        if let CallIdentity::Qualified {
            resolved: Some(identity),
            ..
        } = &ty.identity
        {
            if ty.resolved_identities.is_empty() {
                ty.resolved_identities.push(identity.clone());
            }
            continue;
        }
        let CallIdentity::Qualified {
            value,
            source_range,
            ..
        } = &ty.identity
        else {
            continue;
        };
        if !ty.resolved_identities.is_empty() || locators.is_deferred() {
            continue;
        }
        let locator = PolicyLocator {
            value: value.clone(),
            range: source_range.clone().unwrap_or(0..0),
        };
        let resolved = match resolve_qualified_type_family(
            locators.analyzer(),
            locators.memo(),
            &locator,
            scope.lookup,
        ) {
            Ok(resolved) => resolved,
            Err(error) if locator_failure_is_inert(&error, locators, scope.inert) => continue,
            Err(error) => return Err(error),
        };
        for identity in resolved {
            ty.resolved_identities.push(ResolvedCallIdentity {
                kind: resolved_call_identity_kind(identity.kind()),
                identity: identity.identity().to_owned(),
                callable_name: None,
            });
            resolved_locators.push(ResolvedPolicyLocator {
                callable_name: None,
                role: LocatorRole::ReceiverType.public(),
                kind: identity.kind(),
                identity: identity.identity().to_owned(),
                constraint: ReceiverTypeConstraintKind::Exact,
                provenance: identity.provenance(),
            });
        }
    }
    Ok(())
}

fn resolve_qualified_type_family(
    analyzer: Option<&dyn IAnalyzer>,
    memo: Option<&RegistrationLocatorMemo>,
    locator: &PolicyLocator,
    languages: &[Language],
) -> Result<Vec<ResolvedLocatorIdentity>, PolicySourceError> {
    let role = LocatorRole::ReceiverType;
    let Some(analyzer) = analyzer else {
        return Err(locator_error(
            locator,
            role,
            LocatorFailure::Incomplete,
            "no analyzer snapshot was supplied to the loaded-policy boundary",
        ));
    };
    let QualifiedLocatorCandidates {
        overlay: _,
        source_matches,
        source_identities,
        answered_by_other_pack: _,
        model_records,
        inherited_failure: _,
    } = qualified_locator_candidates(analyzer, memo, locator, role, languages);
    let (disposition, records) =
        model_records.unwrap_or((SemanticModelOverlayDisposition::Empty, Vec::new()));
    if source_identities.len() > 1
        || (!source_identities.is_empty() && !records.is_empty())
        || records
            .iter()
            .any(|record| record.composed_identity().ambiguous)
    {
        return Err(locator_error(
            locator,
            role,
            LocatorFailure::Ambiguous,
            "qualifying type has conflicting source or model declarations",
        ));
    }
    if let SemanticModelOverlayDisposition::Open(open) = disposition
        && (source_identities.is_empty() || !records.is_empty())
    {
        return Err(locator_error(
            locator,
            role,
            LocatorFailure::Partial,
            format!("active semantic-model inventory is incomplete: {open:?}"),
        ));
    }
    if records
        .iter()
        .any(|record| record.provenance.completeness != SemanticModelCompleteness::Complete)
    {
        return Err(locator_error(
            locator,
            role,
            LocatorFailure::Partial,
            "qualifying type declaration is partial",
        ));
    }
    if !records.is_empty() {
        return Ok(records
            .into_iter()
            .map(|record| ResolvedLocatorIdentity::ActiveSemanticModel {
                callable_name: None,
                identity: record.id.clone(),
                provenance: Box::new(record.provenance.clone()),
            })
            .collect());
    }
    if let Some(root) = source_matches.into_iter().next() {
        return Ok(vec![ResolvedLocatorIdentity::Workspace {
            identity: root.declaration_id().to_string(),
            root,
        }]);
    }
    Err(locator_error(
        locator,
        role,
        LocatorFailure::Zero,
        "no canonical type declaration answered the locator",
    ))
}

/// A defining target remains eligible when only a facade's model is active.
fn rust_reexport_may_target(
    edge: &brokk_bifrost_analysis::analyzer::semantic_model::RustExternalReexport,
    target: &str,
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::rust_qualified_path::RustQualifiedPath;
    let Some(target) = RustQualifiedPath::parse(target) else {
        return true;
    };
    let requested = target.segments();
    let canonical = &edge.target().path;
    canonical.len() <= requested.len()
        && canonical
            .iter()
            .zip(requested)
            .all(|(left, right)| left.as_str() == *right)
}

fn resolve_query_identity(
    locator: &mut CallIdentity,
    proof: ResolvedCallProof,
    role: LocatorRole,
    constraint: ReceiverTypeConstraintKind,
    locators: LocatorResolution<'_>,
    scope: LocatorLanguageScope<'_>,
    resolved_locators: &mut Vec<ResolvedPolicyLocator>,
) -> Result<(), PolicySourceError> {
    let CallIdentity::Qualified {
        value,
        source_range,
        resolved,
    } = locator
    else {
        return Ok(());
    };
    if matches!(role, LocatorRole::Value) && matches!(proof, ResolvedCallProof::Declared) {
        return Err(source_error(
            "invalid-resolved-value-proof",
            source_range.clone().unwrap_or(0..0),
            "resolved_value supports only :proof exact",
        ));
    }
    if resolved.is_some() || locators.is_deferred() {
        return Ok(());
    }
    let policy_locator = PolicyLocator {
        value: value.clone(),
        range: source_range.clone().unwrap_or(0..0),
    };
    let identity = match resolve_qualified_locator(
        locators.analyzer(),
        locators.memo(),
        &policy_locator,
        role,
        scope.lookup,
    ) {
        Ok(identity) => identity,
        Err(error) if locator_failure_is_inert(&error, locators, scope.inert) => return Ok(()),
        Err(error) => return Err(error),
    };
    if matches!(role, LocatorRole::Callable)
        && matches!(proof, ResolvedCallProof::Declared)
        && matches!(identity, ResolvedLocatorIdentity::Workspace { .. })
    {
        return Err(source_error(
            "invalid-call-proof-for-source-locator",
            policy_locator.range,
            "resolved-call :proof declared requires an active semantic-model callable, not a workspace declaration",
        ));
    }
    *resolved = Some(ResolvedCallIdentity {
        kind: resolved_call_identity_kind(identity.kind()),
        identity: identity.identity().to_owned(),
        callable_name: if matches!(role, LocatorRole::Callable) {
            identity.callable_name()
        } else {
            None
        },
    });
    resolved_locators.push(ResolvedPolicyLocator {
        callable_name: resolved
            .as_ref()
            .and_then(|value| value.callable_name.clone()),
        role: role.public(),
        kind: identity.kind(),
        identity: identity.identity().to_owned(),
        constraint,
        provenance: identity.provenance(),
    });
    Ok(())
}

fn resolve_query_receiver_family(
    root: &mut CallIdentity,
    resolved_identities: &mut Vec<String>,
    locators: LocatorResolution<'_>,
    scope: LocatorLanguageScope<'_>,
    resolved_locators: &mut Vec<ResolvedPolicyLocator>,
) -> Result<(), PolicySourceError> {
    if matches!(
        root,
        CallIdentity::Qualified {
            resolved: Some(_),
            ..
        }
    ) || locators.is_deferred()
    {
        return Ok(());
    }
    let policy_locator = match root {
        CallIdentity::Stable(value) => PolicyLocator {
            value: value.clone(),
            range: 0..0,
        },
        CallIdentity::Qualified {
            value,
            source_range,
            ..
        } => PolicyLocator {
            value: value.clone(),
            range: source_range.clone().unwrap_or(0..0),
        },
    };
    let analyzer = locators.analyzer();
    let identity = match resolve_qualified_locator(
        analyzer,
        locators.memo(),
        &policy_locator,
        LocatorRole::ReceiverType,
        scope.lookup,
    ) {
        Ok(identity) => identity,
        Err(error) if locator_failure_is_inert(&error, locators, scope.inert) => return Ok(()),
        Err(error) => return Err(error),
    };
    *resolved_identities = match materialize_receiver_family(analyzer, &identity, &policy_locator) {
        Ok(identities) => identities,
        Err(error) if locator_failure_is_inert(&error, locators, scope.inert) => return Ok(()),
        Err(error) => return Err(error),
    };
    if let CallIdentity::Qualified { resolved, .. } = root {
        *resolved = Some(ResolvedCallIdentity {
            kind: resolved_call_identity_kind(identity.kind()),
            identity: identity.identity().to_owned(),
            callable_name: None,
        });
    }
    resolved_locators.push(ResolvedPolicyLocator {
        callable_name: None,
        role: ResolvedPolicyLocatorRole::ReceiverType,
        kind: identity.kind(),
        identity: identity.identity().to_owned(),
        constraint: ReceiverTypeConstraintKind::AssignableTo,
        provenance: identity.provenance(),
    });
    Ok(())
}

/// Whether a qualified-locator failure leaves its query's answer unchanged, so
/// the locator stays unresolved (it then matches nothing) instead of failing.
///
/// An endpoint lookup failure stays attached to its authored query. Otherwise
/// a failure is inert only when the analyzer has no file in any language the
/// locator's plan selects: that plan has no rows for the identity to filter,
/// so the policy has no sites there and the missing identity cannot hide one.
/// A run scoped to files of other languages usually also lacks the language's
/// semantic models, so its locators resolve to nothing (#8854). The same
/// failure where the analyzer holds a file of a selected language still fails.
fn locator_failure_is_inert(
    error: &PolicySourceError,
    locators: LocatorResolution<'_>,
    languages: &[Language],
) -> bool {
    if !is_qualified_locator_code(error.diagnostic.code) {
        return false;
    }
    match locators {
        LocatorResolution::EndpointAnalyzer { .. } => true,
        LocatorResolution::Analyzer { analyzer, memo } => {
            languages.iter().all(|language| match memo {
                Some(memo) => memo.language_is_empty(analyzer, *language),
                None => analyzer.analyzed_files_for_language(*language).is_empty(),
            })
        }
        LocatorResolution::Required | LocatorResolution::Deferred => false,
    }
}

fn materialize_receiver_family(
    analyzer: Option<&dyn IAnalyzer>,
    identity: &ResolvedLocatorIdentity,
    locator: &PolicyLocator,
) -> Result<Vec<String>, PolicySourceError> {
    let ResolvedLocatorIdentity::Workspace {
        identity: root_id,
        root,
    } = identity
    else {
        return Err(locator_error(
            locator,
            LocatorRole::ReceiverType,
            LocatorFailure::Incomplete,
            "active semantic-model and external types do not yet expose a complete workspace-implementor hierarchy (#2580)",
        ));
    };

    let Some(analyzer) = analyzer else {
        return Err(locator_error(
            locator,
            LocatorRole::ReceiverType,
            LocatorFailure::Incomplete,
            "no analyzer snapshot was supplied to the loaded-policy boundary",
        ));
    };
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        return Err(locator_error(
            locator,
            LocatorRole::ReceiverType,
            LocatorFailure::Incomplete,
            "the selected analyzer does not provide a typed hierarchy",
        ));
    };
    if !provider.supports_type_hierarchy(root) {
        return Err(locator_error(
            locator,
            LocatorRole::ReceiverType,
            LocatorFailure::Incomplete,
            format!("root `{root_id}` is not a supported type hierarchy declaration"),
        ));
    }

    let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
    let scope = DescendantIndexScope::whole_workspace(&cancellation);
    let descendants = provider
        .get_descendants_within(root, &scope)
        .map_err(|failure| {
            locator_error(
                locator,
                LocatorRole::ReceiverType,
                LocatorFailure::Incomplete,
                format!("descendant hierarchy is unavailable: {failure:?}"),
            )
        })?;
    if !descendants.is_complete() {
        return Err(locator_error(
            locator,
            LocatorRole::ReceiverType,
            LocatorFailure::Incomplete,
            "the descendant hierarchy evidence is incomplete",
        ));
    }
    let descendants = descendants.definite();
    let mut identities = Vec::with_capacity(descendants.len() + 1);
    identities.push(root_id.clone());
    identities.extend(
        descendants
            .iter()
            .map(|unit| unit.declaration_id().to_string()),
    );
    identities.sort();
    identities.dedup();
    Ok(identities)
}

struct QualifiedLocatorCandidates {
    overlay: Option<
        std::sync::Arc<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlay>,
    >,
    source_matches: Vec<CodeUnit>,
    source_identities: Vec<String>,
    /// A pack certifies the callable, but none of the name's records are
    /// that pack's, so calls bind to an identity the name does not reach.
    answered_by_other_pack: bool,
    model_records: Option<(
        SemanticModelOverlayDisposition,
        Vec<std::sync::Arc<SemanticModelSymbol>>,
    )>,
    /// A Python model ancestry walk that could not state the owner's MRO.
    /// Only produced when the exact qualified spelling had no candidate.
    inherited_failure: Option<PolicySourceError>,
}

/// Expand a query plan's selected code languages to the language families that
/// can answer its qualified locators.
///
/// Cross-language families stay grouped so JVM queries (Java, Kotlin, Scala)
/// resolve declarations across the shared classpath and JS/TS queries resolve
/// across the shared JavaScript/TypeScript surface. Unconstrained or non-code
/// plans return `None` to preserve unscoped lookup across all families.
fn locator_family_languages(languages: &[Language]) -> Option<Vec<Language>> {
    if languages.is_empty()
        || Language::ANALYZABLE
            .iter()
            .all(|language| languages.contains(language))
    {
        return None;
    }
    let mut expanded = Vec::with_capacity(languages.len() + 2);
    for &language in languages {
        match language {
            Language::Java | Language::Kotlin | Language::Scala => {
                expanded.extend([Language::Java, Language::Kotlin, Language::Scala]);
            }
            Language::JavaScript | Language::TypeScript => {
                expanded.extend([Language::JavaScript, Language::TypeScript]);
            }
            Language::None => {}
            other => expanded.push(other),
        }
    }
    expanded.sort_by_key(|language| language.config_label());
    expanded.dedup();
    if expanded.is_empty()
        || Language::ANALYZABLE
            .iter()
            .all(|language| expanded.contains(language))
    {
        return None;
    }
    Some(expanded)
}

/// Expand a query plan's selected code languages to the workspace delegates
/// that can answer its source-declaration lookups.
///
/// Python's resolver binds cross-language workspace declarations (such as C#
/// CLR types and enum members in pythonnet workspaces, #1174), so plans that
/// select Python keep workspace-wide source declaration lookup while still
/// scoping semantic-model overlay queries to the Python model family.
fn locator_source_definition_languages(languages: &[Language]) -> Option<Vec<Language>> {
    if languages.contains(&Language::Python) {
        return None;
    }
    locator_family_languages(languages)
}

fn query_overlay_symbols_for_family(
    overlay: &SemanticModelOverlay,
    name: &str,
    family_languages: Option<&[Language]>,
) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
    let Some(family_languages) = family_languages else {
        return overlay.symbols_named(name);
    };
    let mut seen_realms = Vec::with_capacity(family_languages.len() + 1);
    let mut realm_labels = Vec::with_capacity(family_languages.len() + 1);
    for &language in family_languages {
        for dialect in LanguageDialect::ALL {
            if dialect.language() != language {
                continue;
            }
            let label = dialect.semantic_pack_label();
            let realm = semantic_pack_realm(label);
            if !seen_realms.contains(&realm) {
                seen_realms.push(realm);
                realm_labels.push(label);
            }
        }
    }
    if let [single] = realm_labels.as_slice() {
        return overlay.symbols_named_in_family(name, single, SemanticModelNamespace::Unknown);
    }
    let mut records = Vec::new();
    let mut open: Option<FamilyOpen> = None;
    for label in realm_labels {
        let matched = overlay.symbols_named_in_family(name, label, SemanticModelNamespace::Unknown);
        records.extend(matched.records);
        if let SemanticModelOverlayDisposition::Open(realm_open) = matched.disposition {
            open = Some(open.map_or(realm_open, |previous| previous.merge(realm_open)));
        }
    }
    let disposition = match open {
        Some(open) => SemanticModelOverlayDisposition::Open(open),
        None if records.is_empty() => SemanticModelOverlayDisposition::Empty,
        None if records.len() == 1 && !records[0].composed_identity().ambiguous => {
            SemanticModelOverlayDisposition::Unique
        }
        None => SemanticModelOverlayDisposition::Conflict,
    };
    SemanticModelOverlayMatch {
        records,
        disposition,
    }
}

/// One qualified callable spelling's inherited-member resolution through the
/// shared Python model ancestry walk (#16561).
enum InheritedCallableCandidates {
    /// No model-declared ancestor declares the member, or the nearest
    /// declaration is not callable. The caller keeps the exact (empty) answer.
    None,
    /// The first class in the C3 order that declares the member.
    Records(Vec<Arc<SemanticModelSymbol>>),
    /// The owner or its ancestry cannot be stated. The locator stays open
    /// instead of guessing an identity.
    Failure(PolicySourceError),
}

/// The Python owner a Callable locator's inherited-member walk may use.
///
/// This is the step-1 per-language collection rule: only a locator whose
/// language set includes Python, and only the Callable role, asks the Python
/// model realm for the owner. No other language's result and no other role
/// reaches this read.
enum PythonInheritedOwner {
    /// The locator's language set does not include Python, or its role does
    /// not resolve inherited members.
    NotApplicable,
    /// The owner lookup is open; the owner is only a possible class.
    Open,
    /// The owner name names no single model class.
    Unresolved,
    /// Competing model classes name the owner.
    Ambiguous,
    /// One selected owner class.
    Selected(Box<SemanticModelSymbol>),
}

/// The snapshot a locator may use for the Python ancestry walk.
enum PythonAncestrySnapshot<'a> {
    /// The request's active snapshot publishes the request's effective overlay.
    Matched(&'a ActiveSemanticModelSnapshot),
    /// The request has no active snapshot.
    Absent,
    /// The active snapshot publishes a different overlay than the one this
    /// locator reads, so its ancestry facts describe another publication.
    Mismatched,
}

fn python_inherited_owner(
    overlay: &SemanticModelOverlay,
    locator: &PolicyLocator,
    role: LocatorRole,
    python_family: bool,
) -> PythonInheritedOwner {
    if !python_family || !matches!(role, LocatorRole::Callable) {
        return PythonInheritedOwner::NotApplicable;
    }
    let Some((owner_name, member)) = locator.value.rsplit_once('.') else {
        return PythonInheritedOwner::NotApplicable;
    };
    if owner_name.is_empty() || member.is_empty() {
        return PythonInheritedOwner::NotApplicable;
    }
    // Python binds the owner name as one object: the shared name rule already
    // collapses a class plus its proven construction function to the class,
    // and returns any other conflict unchanged. A conflicting owner is not one
    // class, so the walk must not choose one of its records.
    let owner_match = overlay.python_symbols_named(owner_name);
    if matches!(
        owner_match.disposition,
        SemanticModelOverlayDisposition::Open(_)
    ) {
        return PythonInheritedOwner::Open;
    }
    if owner_match.disposition == SemanticModelOverlayDisposition::Conflict
        && owner_match
            .records
            .iter()
            .any(|record| record.kind == SemanticModelSymbolKind::Class)
        && owner_match
            .records
            .iter()
            .any(|record| record.kind != SemanticModelSymbolKind::Class)
    {
        // A class conflicts with a non-class binding for the name, and the
        // shared rule did not prove the pair is one construction binding.
        // Records of two class declarations are left to select_class, which
        // collapses records that share one declaration id and reports
        // distinct ids as ambiguous. Two non-class records (for example one
        // module published by two packs) are not a class owner at all.

        return PythonInheritedOwner::Ambiguous;
    }
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::{
        PythonModelBasesGap, select_class,
    };
    match select_class(owner_match.records.into_iter(), None, Some(owner_name)) {
        Ok(owner) => PythonInheritedOwner::Selected(Box::new(owner)),
        Err(PythonModelBasesGap::AmbiguousOwner) => PythonInheritedOwner::Ambiguous,
        Err(_) => PythonInheritedOwner::Unresolved,
    }
}

/// Resolve the inherited member of `Owner.member` through the owner's model MRO.
///
/// The walk is the shared `PythonModelAncestryProvider` C3 order; this module
/// only decides which class's declaration is the effective one. Python
/// attribute lookup stops at the first class in the MRO that declares the name,
/// so a nearer class whose own surface is not proven complete keeps the locator
/// open: an unproven override may exist.
fn inherited_callable_candidates(
    overlay: &SemanticModelOverlay,
    locator: &PolicyLocator,
    provider: Option<&dyn brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestryProvider>,
    cancellation: &brokk_bifrost_core::CancellationToken,
    snapshot: PythonAncestrySnapshot<'_>,
    owner: PythonInheritedOwner,
) -> InheritedCallableCandidates {
    let Some((owner_name, member)) = locator.value.rsplit_once('.') else {
        return InheritedCallableCandidates::None;
    };
    if owner_name.is_empty() || member.is_empty() {
        return InheritedCallableCandidates::None;
    }
    let partial = |detail: String| {
        InheritedCallableCandidates::Failure(locator_error(
            locator,
            LocatorRole::Callable,
            LocatorFailure::Partial,
            detail,
        ))
    };
    let owner = match owner {
        PythonInheritedOwner::NotApplicable | PythonInheritedOwner::Unresolved => {
            return InheritedCallableCandidates::None;
        }
        PythonInheritedOwner::Open => {
            return partial(format!(
                "the Python model catalog is open for owner `{owner_name}`"
            ));
        }
        PythonInheritedOwner::Ambiguous => {
            return InheritedCallableCandidates::Failure(locator_error(
                locator,
                LocatorRole::Callable,
                LocatorFailure::Ambiguous,
                format!("Python model owner `{owner_name}` is not one class"),
            ));
        }
        PythonInheritedOwner::Selected(owner) => *owner,
    };
    let Some(provider) = provider else {
        return partial(format!(
            "the selected analyzer does not provide the Python model ancestry for `{owner_name}`"
        ));
    };
    // The snapshot is required only once an owner class can answer the walk;
    // an ownerless or non-Python spelling keeps the zero-candidate result. The
    // walk must read the publication that backs the effective overlay: a
    // snapshot from another publication would mix ancestry facts with this
    // locator's overlay.
    let snapshot = match snapshot {
        PythonAncestrySnapshot::Matched(snapshot) => snapshot,
        PythonAncestrySnapshot::Absent => {
            return partial(format!(
                "no active semantic-model snapshot for the Python model ancestry of `{owner_name}`"
            ));
        }
        PythonAncestrySnapshot::Mismatched => {
            return partial(format!(
                "the active semantic-model snapshot publishes a different overlay than this request for the Python model ancestry of `{owner_name}`"
            ));
        }
    };
    let ancestry = provider.model_ancestry(&owner, Some(cancellation), snapshot);
    if ancestry.outcome != brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonHierarchyOutcome::Complete {
        return partial(format!(
            "Python model ancestry for `{owner_name}` is {} ({})",
            ancestry.outcome.label(),
            ancestry
                .reason
                .map(|reason| reason.label())
                .unwrap_or("unstated"),
        ));
    }
    for ancestor in ancestry.order {
        if !ancestor.member_surface_exact {
            return partial(format!(
                "Python model class `{}` has no proven member surface",
                ancestor.symbol.qualified_name
            ));
        }
        if cancellation.is_cancelled() {
            return partial(format!(
                "the Python model member walk for `{owner_name}` was cancelled"
            ));
        }
        // The canonical-name lookup below cannot see an ancestor member that
        // declares the requested name only as an alias. Stop the walk instead
        // of continuing to a farther ancestor that declares the name literally
        // and would otherwise supply a different identity.
        let ancestor_members = overlay.members_of_for(&ancestor.symbol.id, "python");
        if let SemanticModelOverlayDisposition::Open(_) = ancestor_members.disposition {
            return partial(format!(
                "the Python model member inventory for `{}` is open",
                ancestor.symbol.qualified_name
            ));
        }
        // The name index keys an alias exactly as the record stores it, so an
        // ancestor member alias can be the bare member or the
        // ancestor-qualified spelling.
        let qualified = format!("{}.{}", ancestor.symbol.qualified_name, member);
        if ancestor_members.records.iter().any(|member_record| {
            member_record
                .aliases
                .iter()
                .any(|alias| alias == member || alias == &qualified)
        }) {
            return partial(format!(
                "the Python ancestor `{}` declares `{member}` as an alias only; ancestor member alias not supported",
                ancestor.symbol.qualified_name
            ));
        }
        // Tie the member selection to this C3 ancestor's exact owner id; the
        // global name index also matches aliases owned by other classes or
        // modules, which would select an unrelated declaration.
        let matched = overlay.members_named_for(&ancestor.symbol.id, member, "python");
        // The two member reads above are in-memory overlay reads with no
        // cancellation hook of their own. Recheck the request token before a
        // record or a zero-candidate result leaves the walk, the same contract
        // as the pre-read check.
        if cancellation.is_cancelled() {
            return partial(format!(
                "the Python model member walk for `{owner_name}` was cancelled"
            ));
        }
        if let SemanticModelOverlayDisposition::Open(_) = matched.disposition {
            return partial(format!(
                "the Python model catalog is open for `{qualified}`"
            ));
        }
        if matched.records.is_empty() {
            continue;
        }
        let matched_records = matched.records;
        let records = matched_records
            .iter()
            .filter(|symbol| model_symbol_matches_role(symbol, LocatorRole::Callable))
            .cloned()
            .collect::<Vec<_>>();
        if records.is_empty() {
            // The nearest declaration of the spelling is not callable, so it
            // shadows every farther base: a callable locator does not resolve.
            return InheritedCallableCandidates::None;
        }
        if matched.disposition == SemanticModelOverlayDisposition::Conflict
            && matched_records
                .iter()
                .any(|symbol| model_symbol_matches_role(symbol, LocatorRole::Callable))
            && matched_records
                .iter()
                .any(|symbol| !model_symbol_matches_role(symbol, LocatorRole::Callable))
        {
            // The spelling is both a callable and a non-callable attribute on
            // the nearest declaring class. A call binds an attribute, so a
            // callable record is not a definite target.
            return InheritedCallableCandidates::Failure(locator_error(
                locator,
                LocatorRole::Callable,
                LocatorFailure::Ambiguous,
                format!(
                    "the nearest Python model declaration of `{qualified}` mixes callable and non-callable records"
                ),
            ));
        }
        // Keep every provider record: two packs can publish one declaration
        // id, and certification must still see the certifying pack's record.
        return InheritedCallableCandidates::Records(records);
    }
    InheritedCallableCandidates::None
}

fn qualified_locator_candidates(
    analyzer: &dyn IAnalyzer,
    memo: Option<&RegistrationLocatorMemo>,
    locator: &PolicyLocator,
    role: LocatorRole,
    languages: &[Language],
) -> QualifiedLocatorCandidates {
    let family_languages = locator_family_languages(languages);
    let source_languages = locator_source_definition_languages(languages);
    let raw_source_matches = match memo {
        Some(memo) => {
            memo.source_definitions(analyzer, source_languages.as_deref(), &locator.value)
        }
        None => match source_languages.as_deref() {
            Some(family) => analyzer.get_definitions_for_languages(family, &locator.value),
            None => analyzer.get_definitions(&locator.value),
        },
    };
    // A Python workspace declaration on the owner shadows the inherited
    // member; declarations in other languages do not.
    let has_python_source = raw_source_matches.iter().any(|unit| {
        unit.fq_name() == locator.value && unit.source().language() == Language::Python
    });
    let source_matches = raw_source_matches
        .into_iter()
        .filter(|unit| match role {
            LocatorRole::Callable => unit.kind() == CodeUnitType::Function,
            LocatorRole::ReceiverType => unit.kind() == CodeUnitType::Class,
            LocatorRole::Value => unit.kind() != CodeUnitType::FileScope,
        })
        .collect::<Vec<_>>();
    let source_identities = source_matches
        .iter()
        .map(|unit| unit.declaration_id().to_string())
        .collect::<Vec<_>>();
    let mut source_identities = source_identities;
    source_identities.sort();
    source_identities.dedup();

    // The effective overlay is the request's own read, which honors a frozen
    // overlay override (including a frozen absence). The active snapshot is
    // read lazily for the Python ancestry walk only, below.
    let overlay = analyzer.semantic_model_overlay_read().published();
    let python_family = family_languages
        .as_deref()
        .is_none_or(|languages| languages.contains(&Language::Python));
    let mut answered_by_other_pack = false;
    let mut inherited_failure = None;
    let model_records = overlay.as_ref().map(|overlay| {
        // One fixed order: collect each language's candidates (the Python
        // walk always runs for Python unless a Python declaration on the owner
        // shadows it), role-filter each language, combine, then decide once.
        let exact = match memo {
            Some(memo) => memo.overlay_symbols(
                analyzer,
                overlay,
                family_languages.as_deref(),
                &locator.value,
            ),
            None => query_overlay_symbols_for_family(
                overlay,
                &locator.value,
                family_languages.as_deref(),
            ),
        };
        // Step 1, per language: Python contributes an inherited callable only
        // for a Callable locator whose language set includes Python. The
        // owner must be one class before a declaration on it can shadow the
        // inherited member, and no other language's result gates this
        // collection.
        let python_collects = matches!(role, LocatorRole::Callable) && python_family;
        let python_owner = python_inherited_owner(overlay, locator, role, python_family);
        let python_owner_id = match &python_owner {
            PythonInheritedOwner::Selected(owner) => Some(owner.id.as_str()),
            _ => None,
        };
        // Only a Python declaration (model or workspace, whatever its member
        // kind) on the requested owner shadows the inherited member. The name
        // index also returns aliases owned by other classes, which cannot
        // shadow the requested owner's inherited member.
        let has_python_exact = python_owner_id.is_some_and(|owner_id| {
            exact.records.iter().any(|symbol| {
                symbol.language == "python" && symbol.owner_id.as_deref() == Some(owner_id)
            })
        });
        let python_shadowed = has_python_exact || has_python_source;
        // A model-owner failure exists only to guard the inherited walk; an
        // exact Python declaration of the spelling means the walk is not
        // needed, so no failure is collected for it.
        let mut failure = None;
        // Step 1, per language: workspace ownership of the owner spelling is
        // read only when the Python walk would run, and only from the Python
        // delegate, so a mixed-language workspace does not record a
        // workspace-wide declaration read. A workspace Python declaration of
        // any kind at the owner spelling owns the name; a pack may describe a
        // different class with that spelling, so its ancestry cannot answer.
        let python_workspace_owner = if python_collects
            && !python_shadowed
            && matches!(
                python_owner,
                PythonInheritedOwner::Selected(_)
                    | PythonInheritedOwner::Open
                    | PythonInheritedOwner::Ambiguous
            )
        {
            locator
                .value
                .rsplit_once('.')
                .and_then(|(owner_name, member)| {
                    if owner_name.is_empty() || member.is_empty() {
                        return None;
                    }
                    let owner_matches = match memo {
                        Some(memo) => memo.source_definitions(
                            analyzer,
                            Some(&[Language::Python]),
                            owner_name,
                        ),
                        None => analyzer
                            .get_definitions_for_languages(&[Language::Python], owner_name),
                    };
                    owner_matches
                        .iter()
                        .find(|unit| {
                            unit.fq_name() == owner_name
                                && unit.source().language() == Language::Python
                        })
                        .map(|unit| (owner_name.to_owned(), unit.kind()))
                })
        } else {
            None
        };
        // A Python callable and a Python non-callable on the same binding keep
        // the binding open even after the role filter removes the non-callable.
        let python_blocked = python_collects && python_binding_conflict(&exact.records);
        // Language-independent exact candidates, role-filtered first.
        let mut records = exact
            .records
            .iter()
            .filter(|symbol| model_symbol_matches_role(symbol, role))
            .cloned()
            .collect::<Vec<_>>();
        if python_collects && !python_shadowed && failure.is_none() {
            if matches!(&python_owner, PythonInheritedOwner::Ambiguous) {
                let owner_name = locator
                    .value
                    .rsplit_once('.')
                    .map(|(owner, _)| owner)
                    .unwrap_or_default();
                failure = Some(locator_error(
                    locator,
                    role,
                    LocatorFailure::Ambiguous,
                    format!("Python model owner `{owner_name}` is not one class"),
                ));
            } else if matches!(
                python_owner,
                PythonInheritedOwner::NotApplicable | PythonInheritedOwner::Unresolved
            ) {
                // There is no model owner to walk, so the workspace class has
                // no competing model ancestry to block. Other languages'
                // candidates decide as usual.
            } else if let Some((owner_name, kind)) = python_workspace_owner.as_ref() {
                // Any workspace Python declaration owns the spelling. The
                // locator cannot prove that the pack's same-spelling class is
                // this one, so it must not claim the pack's inherited identity;
                // the exact source lookup above is the only source-side answer.
                failure = Some(locator_error(
                    locator,
                    role,
                    LocatorFailure::Partial,
                    format!(
                        "the workspace Python {} `{owner_name}` owns this spelling; the model ancestry cannot answer for it",
                        kind.display_lowercase()
                    ),
                ));
            } else {
                // The active snapshot is the publication carrier for the
                // ancestry walk, and only when it publishes this same overlay:
                // a snapshot from another publication would mix ancestry facts
                // with the locator's overlay. Reading it here keeps non-Python
                // and exact-match locators from recording a second model read.
                let workspace_snapshot = analyzer.active_semantic_model_snapshot();
                let ancestry_snapshot = match workspace_snapshot.as_deref() {
                    Some(snapshot) => match snapshot.semantic_model_overlay() {
                        Some(snapshot_overlay) if Arc::ptr_eq(snapshot_overlay, overlay) => {
                            PythonAncestrySnapshot::Matched(snapshot)
                        }
                        _ => PythonAncestrySnapshot::Mismatched,
                    },
                    None => PythonAncestrySnapshot::Absent,
                };
                let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
                match inherited_callable_candidates(
                    overlay,
                    locator,
                    analyzer.python_model_ancestry_provider(),
                    &cancellation,
                    ancestry_snapshot,
                    python_owner,
                ) {
                    InheritedCallableCandidates::None => {}
                    InheritedCallableCandidates::Records(inherited) => records.extend(inherited),
                    InheritedCallableCandidates::Failure(error) => failure = Some(error),
                }
            }
        }
        if let Some(error) = failure {
            inherited_failure = Some(error);
            return (exact.disposition, Vec::new());
        }
        if python_blocked {
            inherited_failure = Some(locator_error(
                locator,
                role,
                LocatorFailure::Ambiguous,
                format!(
                    "the Python binding `{}` mixes callable and non-callable records",
                    locator.value
                ),
            ));
            return (exact.disposition, Vec::new());
        }
        // Keep every provider record through certification: two packs can
        // publish one declaration id, and deduplicating first could drop the
        // certifying pack's record, which would wrongly report the callable as
        // answered by another pack.
        if matches!(role, LocatorRole::Callable)
            && let Some(certified) = overlay.certified_callable_locator_records(&records)
        {
            if certified.is_empty() {
                answered_by_other_pack = true;
            } else {
                records = certified;
            }
        }
        // Combine across languages, then decide unique or ambiguous once. An
        // open inventory stays open beside known records: the records are only
        // possible candidates while rows may be missing. The count counts
        // distinct declaration ids, so one declaration from two packs is
        // still unique, but every provider record reaches the resolvers: they
        // check ambiguous and partial provenance on each one.
        records.sort_by(|left, right| left.id.cmp(&right.id));
        let distinct_declaration_ids = {
            let mut ids = records
                .iter()
                .map(|record| record.id.as_str())
                .collect::<Vec<_>>();
            ids.sort_unstable();
            ids.dedup();
            ids.len()
        };
        let disposition =
            combined_model_disposition(exact.disposition, distinct_declaration_ids);
        (disposition, records)
    });

    QualifiedLocatorCandidates {
        overlay,
        source_matches,
        source_identities,
        answered_by_other_pack,
        model_records,
        inherited_failure,
    }
}

fn resolve_qualified_locator(
    analyzer: Option<&dyn IAnalyzer>,
    memo: Option<&RegistrationLocatorMemo>,
    locator: &PolicyLocator,
    role: LocatorRole,
    languages: &[Language],
) -> Result<ResolvedLocatorIdentity, PolicySourceError> {
    let Some(analyzer) = analyzer else {
        return Err(locator_error(
            locator,
            role,
            LocatorFailure::Incomplete,
            "no analyzer snapshot was supplied to the loaded-policy boundary",
        ));
    };

    let QualifiedLocatorCandidates {
        overlay,
        source_matches,
        source_identities,
        answered_by_other_pack,
        model_records,
        inherited_failure,
    } = qualified_locator_candidates(analyzer, memo, locator, role, languages);

    if let Some(failure) = inherited_failure {
        return Err(failure);
    }

    if answered_by_other_pack {
        return Err(locator_error(
            locator,
            role,
            LocatorFailure::Ambiguous,
            "another active pack certifies this callable, and calls bind to that pack's identity",
        ));
    }

    if source_identities.len() > 1 {
        return Err(locator_error(
            locator,
            role,
            LocatorFailure::Ambiguous,
            format!("workspace declaration identities: {source_identities:?}"),
        ));
    }

    if let Some((disposition, records)) = model_records {
        // An open model can decide this locator only when no workspace
        // declaration answers it or the part it read holds a candidate. One
        // workspace identity with no answered candidate still resolves; the
        // open lookup has already marked the query incomplete.
        if let SemanticModelOverlayDisposition::Open(open) = disposition
            && (source_identities.is_empty() || !records.is_empty())
        {
            return Err(locator_error(
                locator,
                role,
                LocatorFailure::Partial,
                format!("active semantic-model inventory is incomplete: {open:?}"),
            ));
        }
        if let [source_identity] = source_identities.as_slice()
            && matches!(role, LocatorRole::Callable)
            && !records.is_empty()
            && let Some(identity) = overlay.as_ref().and_then(|overlay| {
                let unit = source_matches
                    .iter()
                    .find(|unit| unit.declaration_id().as_str() == source_identity.as_str())
                    .expect("a workspace identity comes from a source match");
                source_declaration_model_identity(analyzer, overlay, unit, &records)
            })
        {
            return Ok(identity);
        }
        if matches!(role, LocatorRole::Callable)
            && records.len() > 1
            && source_identities.is_empty()
        {
            if let Some(identity) = overlay
                .as_ref()
                .and_then(|overlay| overlay.callable_family_id_for_locator_records(&records))
            {
                let mut provenance = records[0].provenance.clone();
                provenance.record_id = identity.clone();
                return Ok(ResolvedLocatorIdentity::ActiveSemanticModel {
                    callable_name: model_callable_name(&records),
                    identity,
                    provenance: Box::new(provenance),
                });
            }
            // One owner's overloads from one pack, none ambiguous, that no
            // model certifies complete: the known members are a possible
            // identity (#10761). Cross-pack, cross-owner and ambiguous
            // records have none and stay ambiguous below.
            if let Some(identity) = overlay.as_ref().and_then(|overlay| {
                overlay.callable_possible_family_id_for_locator_records(&records)
            }) {
                let mut provenance = records[0].provenance.clone();
                provenance.record_id = identity.clone();
                return Ok(ResolvedLocatorIdentity::PossibleSemanticModel {
                    callable_name: model_callable_name(&records),
                    identity,
                    provenance: Box::new(provenance),
                });
            }
        }
        if records
            .iter()
            .any(|record| record.composed_identity().ambiguous)
            || (disposition == SemanticModelOverlayDisposition::Conflict && records.len() > 1)
        {
            let identities = records
                .iter()
                .map(|record| record.id.as_str())
                .collect::<Vec<_>>();
            return Err(locator_error(
                locator,
                role,
                LocatorFailure::Ambiguous,
                format!("active semantic-model identities: {identities:?}"),
            ));
        }
        if records.len() > 1 {
            let identities = records
                .iter()
                .map(|record| record.id.as_str())
                .collect::<Vec<_>>();
            return Err(locator_error(
                locator,
                role,
                LocatorFailure::Ambiguous,
                format!("active semantic-model identities: {identities:?}"),
            ));
        }
        if let Some(record) = records.first() {
            if !source_identities.is_empty() {
                return Err(locator_error(
                    locator,
                    role,
                    LocatorFailure::Ambiguous,
                    format!(
                        "workspace identity `{}` and active semantic-model identity `{}`",
                        source_identities[0], record.id
                    ),
                ));
            }
            if matches!(role, LocatorRole::Callable) {
                if record.language == "python" && record.has_complete_callable_shape_evidence() {
                    // Python shape evidence identifies one declaration without closing its family.
                    return Ok(ResolvedLocatorIdentity::ActiveSemanticModel {
                        callable_name: model_callable_name(std::slice::from_ref(record)),
                        identity: record.id.clone(),
                        provenance: Box::new(record.provenance.clone()),
                    });
                }
                let Some(identity) = overlay
                    .as_ref()
                    .and_then(|overlay| overlay.callable_family_id_for_symbol(record))
                else {
                    // A single known member of an uncertified family is a
                    // possible identity, like several (#10761).
                    if !record.composed_identity().ambiguous
                        && let Some(identity) = overlay.as_ref().and_then(|overlay| {
                            overlay.callable_possible_family_id_for_symbol(record)
                        })
                    {
                        let mut provenance = record.provenance.clone();
                        provenance.record_id = identity.clone();
                        return Ok(ResolvedLocatorIdentity::PossibleSemanticModel {
                            callable_name: model_callable_name(std::slice::from_ref(record)),
                            identity,
                            provenance: Box::new(provenance),
                        });
                    }
                    return Err(locator_error(
                        locator,
                        role,
                        LocatorFailure::Partial,
                        format!(
                            "active semantic-model callable family containing `{}`",
                            record.id
                        ),
                    ));
                };
                let mut provenance = record.provenance.clone();
                provenance.record_id = identity.clone();
                return Ok(ResolvedLocatorIdentity::ActiveSemanticModel {
                    callable_name: model_callable_name(std::slice::from_ref(record)),
                    identity,
                    provenance: Box::new(provenance),
                });
            }
            let exact_value_identity = matches!(role, LocatorRole::Value)
                && matches!(
                    record.kind,
                    SemanticModelSymbolKind::Field | SemanticModelSymbolKind::Property
                );
            if record.provenance.completeness != SemanticModelCompleteness::Complete
                && !exact_value_identity
            {
                return Err(locator_error(
                    locator,
                    role,
                    LocatorFailure::Partial,
                    format!("active semantic-model identity: {}", record.id),
                ));
            }
            return Ok(ResolvedLocatorIdentity::ActiveSemanticModel {
                callable_name: model_callable_name(std::slice::from_ref(record)),
                identity: record.id.clone(),
                provenance: Box::new(record.provenance.clone()),
            });
        }
    } else if source_identities.is_empty() {
        // Discovery and failure records may be published without a model overlay.
        // Those records do not make an inactive declaration surface available.
        let failure = if overlay.is_some() {
            LocatorFailure::Incomplete
        } else {
            LocatorFailure::InactiveModel
        };
        return Err(locator_error(
            locator,
            role,
            failure,
            "no active semantic-model declaration surface was available",
        ));
    }

    if let Some(identity) = source_identities.first() {
        let root = source_matches
            .into_iter()
            .find(|unit| unit.declaration_id().as_str() == identity.as_str())
            .unwrap_or_else(|| panic!("workspace identity `{identity}` lost its root declaration"));
        return Ok(ResolvedLocatorIdentity::Workspace {
            identity: identity.clone(),
            root,
        });
    }

    Err(locator_error(
        locator,
        role,
        LocatorFailure::Zero,
        format!("qualified locator `{}`", locator.value),
    ))
}

/// The active model identity of a callable whose one workspace declaration is
/// the vendored copy of the dependency module that activated the model's
/// record, at the same version: a vendored Go module's source and the model
/// shard selected for that module (#11322). The two are one callable, not
/// competing identities, so a vendoring project gets the answer a module-cache
/// project gets. The record is the one call bindings attach to an exact source
/// target, so every call bound to the declaration carries this identity and
/// its model record. Workspace code that only shares the model's qualified
/// name, or a model that does not describe the declaration uniquely, leaves
/// the locator ambiguous.
fn source_declaration_model_identity(
    analyzer: &dyn IAnalyzer,
    overlay: &SemanticModelOverlay,
    unit: &CodeUnit,
    records: &[std::sync::Arc<SemanticModelSymbol>],
) -> Option<ResolvedLocatorIdentity> {
    let key = modeled_procedure_key_for_unit(analyzer, unit)?;
    let key = SemanticModelCallableKey::new(
        &key.language,
        &key.owner,
        &key.member,
        key.has_receiver,
        key.parameter_count,
    )
    .with_ruby_member_domain(key.ruby_is_static);
    let symbol = overlay.callable_for_target(key).unique()?;
    if !records.iter().any(|record| record.id == symbol.id)
        || !language_support(unit.source().language()).is_some_and(|support| {
            support.is_vendored_copy_of(
                analyzer.project(),
                unit.source(),
                &symbol.provenance.activation.matched_evidence,
                &mut |input| {
                    brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::record_owned_identity_walk_inputs(
                        analyzer,
                        unit.source().language(),
                        unit.source().root(),
                        std::iter::once(input),
                        // The locator's probe is attributed only when the
                        // generation's own answer agrees with the live bytes;
                        // a manifest that appeared afterwards must recompute.
                        |file| analyzer.workspace_package_identity_input_answer(file),
                    );
                },
            )
        })
    {
        return None;
    }
    let identity = overlay.callable_family_id_for_target(key)?;
    let mut provenance = symbol.provenance.clone();
    provenance.record_id = identity.clone();
    Some(ResolvedLocatorIdentity::ActiveSemanticModel {
        callable_name: model_callable_name(std::slice::from_ref(&symbol)),
        identity,
        provenance: Box::new(provenance),
    })
}

/// The combined disposition of one locator: an open inventory in any language
/// dominates known records, then a conflict over a unique answer.
fn combined_model_disposition(
    exact: SemanticModelOverlayDisposition,
    records_len: usize,
) -> SemanticModelOverlayDisposition {
    if matches!(exact, SemanticModelOverlayDisposition::Open(_)) {
        exact
    } else if records_len == 0 {
        SemanticModelOverlayDisposition::Empty
    } else if records_len > 1 {
        SemanticModelOverlayDisposition::Conflict
    } else {
        SemanticModelOverlayDisposition::Unique
    }
}

fn python_binding_conflict(records: &[std::sync::Arc<SemanticModelSymbol>]) -> bool {
    let mut bindings: HashMap<(&str, &str), (bool, bool)> = HashMap::default();
    for symbol in records.iter().filter(|symbol| symbol.language == "python") {
        let binding = (
            symbol.owner_id.as_deref().unwrap_or(""),
            symbol.name.as_str(),
        );
        let entry = bindings.entry(binding).or_insert((false, false));
        if model_symbol_matches_role(symbol, LocatorRole::Callable) {
            entry.0 = true;
        } else {
            entry.1 = true;
        }
    }
    bindings
        .values()
        .any(|(callable, non_callable)| *callable && *non_callable)
}

fn model_symbol_matches_role(symbol: &SemanticModelSymbol, role: LocatorRole) -> bool {
    match role {
        LocatorRole::Callable => matches!(
            symbol.kind,
            SemanticModelSymbolKind::Constructor
                | SemanticModelSymbolKind::Method
                | SemanticModelSymbolKind::Function
        ),
        LocatorRole::ReceiverType => matches!(
            symbol.kind,
            SemanticModelSymbolKind::Class
                | SemanticModelSymbolKind::Annotation
                | SemanticModelSymbolKind::Delegate
                | SemanticModelSymbolKind::Interface
                | SemanticModelSymbolKind::Trait
                | SemanticModelSymbolKind::Struct
                | SemanticModelSymbolKind::Union
                | SemanticModelSymbolKind::Enum
                | SemanticModelSymbolKind::Record
                | SemanticModelSymbolKind::Module
                | SemanticModelSymbolKind::TypeAlias
        ),
        LocatorRole::Value => true,
    }
}

fn locator_error(
    locator: &PolicyLocator,
    role: LocatorRole,
    failure: LocatorFailure,
    detail: impl Into<String>,
) -> PolicySourceError {
    source_error(
        failure.code(role),
        locator.range.clone(),
        format!(
            "qualified {} locator `{}` {} ({})",
            role.label(),
            locator.value,
            failure.description(),
            detail.into()
        ),
    )
}

/// Whether a loaded-policy diagnostic reports a qualified locator that needs
/// an active analyzer or semantic-model snapshot, rather than a source defect.
///
/// The built-in catalog uses this to distinguish a deferred locator (which is
/// expected before workspace activation) from an authoring error.
pub(crate) fn is_qualified_locator_code(code: &str) -> bool {
    LocatorRole::ALL
        .iter()
        .flat_map(|role| {
            LocatorFailure::ALL
                .iter()
                .map(move |failure| failure.code(*role))
        })
        .any(|candidate| candidate == code)
}

/// Whether a qualified-locator code says the identity is absent from this
/// workspace: nothing declares it, or only an inactive model does. Ambiguous,
/// partial and incomplete answers leave the identity possibly present.
pub(crate) fn is_absent_identity_locator_code(code: &str) -> bool {
    LocatorRole::ALL
        .iter()
        .flat_map(|role| {
            [LocatorFailure::Zero, LocatorFailure::InactiveModel]
                .map(move |failure| failure.code(*role))
        })
        .any(|candidate| candidate == code)
}

fn model_callable_name<T: std::borrow::Borrow<SemanticModelSymbol>>(
    records: &[T],
) -> Option<String> {
    let first = records.first()?.borrow();
    if first.name.is_empty()
        || first.language != "rust"
        || !model_symbol_matches_role(first, LocatorRole::Callable)
    {
        return None;
    }
    assert!(
        records
            .iter()
            .all(|record| record.borrow().name == first.name),
        "a callable family has one member name"
    );
    Some(first.name.clone())
}

#[cfg(test)]
#[path = "locator_scoping_tests.rs"]
mod scoping_tests;

#[cfg(test)]
mod inherited_callable_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonHierarchyOutcome, PythonHierarchyReason, PythonModelAncestor,
        PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    use brokk_bifrost_core::CancellationToken;

    struct FakeAncestry(Vec<PythonModelAncestor>);

    impl PythonModelAncestryProvider for FakeAncestry {
        fn model_ancestry(
            &self,
            _class: &SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }

    struct StoppedAncestry(PythonHierarchyReason);

    impl PythonModelAncestryProvider for StoppedAncestry {
        fn model_ancestry(
            &self,
            _class: &SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::stopped(PythonHierarchyOutcome::Incomplete, self.0)
        }
    }

    fn test_snapshot()
    -> &'static brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot {
        use std::sync::Arc;
        use std::sync::OnceLock;
        static SNAPSHOT: OnceLock<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
        > = OnceLock::new();
        SNAPSHOT
            .get_or_init(|| {
                brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot::for_test_with_overlay(
                    Arc::new(test_overlay(Vec::new(), Vec::new())),
                )
            })
            .as_ref()
    }

    fn locator(value: &str) -> PolicyLocator {
        PolicyLocator {
            value: value.to_owned(),
            range: 0..0,
        }
    }

    fn fixture() -> (
        SemanticModelSymbol,
        SemanticModelSymbol,
        SemanticModelSymbol,
        SemanticModelOverlay,
    ) {
        let base = class("pkg.Base", "python");
        let child = class("pkg.Child", "python");
        let bind = method(&base, "member.bind", "bind", None);
        let overlay = test_overlay(
            vec![base.clone(), child.clone(), bind.clone()],
            vec![extends(&child, &base.id)],
        );
        (base, child, bind, overlay)
    }

    fn ancestors(
        child: &SemanticModelSymbol,
        base: &SemanticModelSymbol,
    ) -> Vec<PythonModelAncestor> {
        vec![
            PythonModelAncestor {
                symbol: child.clone(),
                member_surface_exact: true,
            },
            PythonModelAncestor {
                symbol: base.clone(),
                member_surface_exact: true,
            },
        ]
    }

    fn failure_code(candidates: InheritedCallableCandidates) -> String {
        match candidates {
            InheritedCallableCandidates::Failure(error) => error.diagnostic.code.to_owned(),
            _ => panic!("expected an inherited-locator failure"),
        }
    }

    #[test]
    fn inherited_member_resolves_to_the_first_declaring_class() {
        let (base, child, bind, overlay) = fixture();
        let provider = FakeAncestry(ancestors(&child, &base));
        let candidates = inherited_callable_candidates(
            &overlay,
            &locator("pkg.Child.bind"),
            Some(&provider),
            &CancellationToken::new(),
            PythonAncestrySnapshot::Matched(test_snapshot()),
            python_inherited_owner(
                &overlay,
                &locator("pkg.Child.bind"),
                LocatorRole::Callable,
                true,
            ),
        );
        match candidates {
            InheritedCallableCandidates::Records(records) => {
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].id, bind.id);
            }
            _ => panic!("expected the inherited bind"),
        }
    }

    #[test]
    fn an_unproven_nearer_surface_keeps_the_locator_open() {
        let (base, child, _, overlay) = fixture();
        let mut order = ancestors(&child, &base);
        order[0].member_surface_exact = false;
        let provider = FakeAncestry(order);
        assert_eq!(
            failure_code(inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            )),
            "qualified-call-locator-partial"
        );
    }

    #[test]
    fn a_nearer_field_with_an_unknown_surface_keeps_the_locator_open() {
        let base = class("pkg.Base", "python");
        let child = class("pkg.Child", "python");
        let mut field = method(&child, "member.field", "bind", None);
        field.kind = SemanticModelSymbolKind::Field;
        let overlay = test_overlay(
            vec![base.clone(), child.clone(), field],
            vec![extends(&child, &base.id)],
        );
        // The nearer class has the callable claim but its field inventory is
        // unknown, so a field named `bind` may shadow the inherited method.
        let provider = FakeAncestry(vec![
            PythonModelAncestor {
                symbol: child.clone(),
                member_surface_exact: false,
            },
            PythonModelAncestor {
                symbol: base.clone(),
                member_surface_exact: true,
            },
        ]);
        assert_eq!(
            failure_code(inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            )),
            "qualified-call-locator-partial"
        );
    }

    #[test]
    fn an_ambiguous_owner_candidate_is_ambiguous() {
        let base = class("pkg.Base", "python");
        let child = class("pkg.Child", "python");
        let bind = method(&base, "member.bind", "bind", None);
        let mut ambiguous = class("pkg.Child", "python");
        ambiguous.id = "type.ambiguous-child".to_owned();
        ambiguous.provenance.ambiguous = true;
        let overlay = test_overlay(
            vec![base.clone(), child.clone(), ambiguous, bind],
            vec![extends(&child, &base.id)],
        );
        let provider = FakeAncestry(ancestors(&child, &base));
        assert_eq!(
            failure_code(inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            )),
            "qualified-call-locator-ambiguous"
        );
    }

    #[test]
    fn an_ambiguous_only_owner_is_ambiguous() {
        let base = class("pkg.Base", "python");
        let mut ambiguous = class("pkg.Child", "python");
        ambiguous.provenance.ambiguous = true;
        let bind = method(&base, "member.bind", "bind", None);
        let overlay = test_overlay(
            vec![base.clone(), ambiguous.clone(), bind],
            vec![extends(&ambiguous, &base.id)],
        );
        let provider = FakeAncestry(ancestors(&ambiguous, &base));
        assert_eq!(
            failure_code(inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            )),
            "qualified-call-locator-ambiguous"
        );
    }

    #[test]
    fn an_owner_matched_only_by_simple_name_stays_unresolved() {
        let other = class("other.Client", "python");
        let bind = method(&other, "member.bind", "bind", None);
        let overlay = test_overlay(vec![other.clone(), bind], Vec::new());
        let provider = FakeAncestry(vec![PythonModelAncestor {
            symbol: other.clone(),
            member_surface_exact: true,
        }]);
        assert!(matches!(
            inherited_callable_candidates(
                &overlay,
                &locator("Client.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("Client.bind"),
                    LocatorRole::Callable,
                    true
                ),
            ),
            InheritedCallableCandidates::None
        ));
    }

    #[test]
    fn a_mixed_kind_inherited_conflict_stays_open() {
        let base = class("pkg.Base", "python");
        let child = class("pkg.Child", "python");
        let callable = method(&base, "member.bind.method", "bind", None);
        let mut field = method(&base, "member.bind.field", "bind", None);
        field.kind = SemanticModelSymbolKind::Field;
        let overlay = test_overlay(
            vec![base.clone(), child.clone(), callable, field],
            vec![extends(&child, &base.id)],
        );
        let provider = FakeAncestry(ancestors(&child, &base));
        assert_eq!(
            failure_code(inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            )),
            "qualified-call-locator-ambiguous"
        );
    }

    #[test]
    fn an_unrelated_alias_does_not_steal_an_ancestor_member() {
        let base = class("pkg.Base", "python");
        let other = class("pkg.Other", "python");
        let far = class("pkg.Far", "python");
        let child = class("pkg.Child", "python");
        let mut decoy = method(&other, "member.decoy.run", "run", None);
        decoy.aliases = vec!["pkg.Base.run".to_owned()];
        let far_run = method(&far, "member.far.run", "run", None);
        let overlay = test_overlay(
            vec![
                base.clone(),
                other.clone(),
                far.clone(),
                child.clone(),
                decoy,
                far_run.clone(),
            ],
            vec![extends(&child, &base.id)],
        );
        let provider = FakeAncestry(vec![
            PythonModelAncestor {
                symbol: child.clone(),
                member_surface_exact: true,
            },
            PythonModelAncestor {
                symbol: base.clone(),
                member_surface_exact: true,
            },
            PythonModelAncestor {
                symbol: far.clone(),
                member_surface_exact: true,
            },
        ]);
        match inherited_callable_candidates(
            &overlay,
            &locator("pkg.Child.run"),
            Some(&provider),
            &CancellationToken::new(),
            PythonAncestrySnapshot::Matched(test_snapshot()),
            python_inherited_owner(
                &overlay,
                &locator("pkg.Child.run"),
                LocatorRole::Callable,
                true,
            ),
        ) {
            InheritedCallableCandidates::Records(records) => {
                assert_eq!(records.len(), 1);
                assert_eq!(
                    records[0].id, far_run.id,
                    "the alias on an unrelated class must not be selected"
                );
            }
            _ => panic!("the farther declaring base must supply `run`"),
        }
    }

    #[test]
    fn an_all_non_callable_inherited_conflict_is_not_reported_as_mixed() {
        let base = class("pkg.Base", "python");
        let child = class("pkg.Child", "python");
        let mut first = method(&base, "member.first", "run", None);
        first.kind = SemanticModelSymbolKind::Field;
        let mut second = method(&base, "member.second", "run", None);
        second.kind = SemanticModelSymbolKind::Field;
        let overlay = test_overlay(
            vec![base.clone(), child.clone(), first, second],
            vec![extends(&child, &base.id)],
        );
        let provider = FakeAncestry(ancestors(&child, &base));
        assert!(matches!(
            inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.run"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.run"),
                    LocatorRole::Callable,
                    true
                ),
            ),
            InheritedCallableCandidates::None
        ));
    }

    #[test]
    fn a_missing_member_returns_no_candidates() {
        let (base, child, _, overlay) = fixture();
        let provider = FakeAncestry(ancestors(&child, &base));
        assert!(matches!(
            inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.missing"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.missing"),
                    LocatorRole::Callable,
                    true
                ),
            ),
            InheritedCallableCandidates::None
        ));
    }

    #[test]
    fn an_incomplete_ancestry_is_partial() {
        let (_, _, _, overlay) = fixture();
        let provider = StoppedAncestry(PythonHierarchyReason::CyclicBases);
        assert_eq!(
            failure_code(inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            )),
            "qualified-call-locator-partial"
        );
    }

    #[test]
    fn a_non_python_plan_skips_the_walk() {
        let (base, child, _, overlay) = fixture();
        let provider = FakeAncestry(ancestors(&child, &base));
        assert!(matches!(
            inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                PythonInheritedOwner::NotApplicable,
            ),
            InheritedCallableCandidates::None
        ));
    }

    #[test]
    fn an_ambiguous_owner_is_ambiguous() {
        let (base, child, bind, _) = fixture();
        let mut second = child.clone();
        second.id = "type.other-child".to_owned();
        let overlay = test_overlay(
            vec![base.clone(), child.clone(), second, bind],
            vec![extends(&child, &base.id)],
        );
        let provider = FakeAncestry(ancestors(&child, &base));
        assert_eq!(
            failure_code(inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            )),
            "qualified-call-locator-ambiguous"
        );
    }

    #[test]
    fn a_nearer_non_callable_declaration_shadows_the_base() {
        let (base, child, _, _) = fixture();
        let mut shadow = method(&child, "member.shadow", "bind", None);
        shadow.kind = SemanticModelSymbolKind::Field;
        let overlay = test_overlay(
            vec![base.clone(), child.clone(), shadow],
            vec![extends(&child, &base.id)],
        );
        let provider = FakeAncestry(ancestors(&child, &base));
        assert!(matches!(
            inherited_callable_candidates(
                &overlay,
                &locator("pkg.Child.bind"),
                Some(&provider),
                &CancellationToken::new(),
                PythonAncestrySnapshot::Matched(test_snapshot()),
                python_inherited_owner(
                    &overlay,
                    &locator("pkg.Child.bind"),
                    LocatorRole::Callable,
                    true
                ),
            ),
            InheritedCallableCandidates::None
        ));
    }

    #[test]
    fn the_nearest_declaring_ancestor_wins() {
        let base = class("pkg.Base", "python");
        let mid = class("pkg.Mid", "python");
        let child = class("pkg.Child", "python");
        let far = method(&base, "member.far", "run", None);
        let near = method(&mid, "member.near", "run", None);
        let overlay = test_overlay(
            vec![base.clone(), mid.clone(), child.clone(), far, near.clone()],
            vec![extends(&mid, &base.id)],
        );
        let provider = FakeAncestry(vec![
            PythonModelAncestor {
                symbol: child.clone(),
                member_surface_exact: true,
            },
            PythonModelAncestor {
                symbol: mid.clone(),
                member_surface_exact: true,
            },
            PythonModelAncestor {
                symbol: base.clone(),
                member_surface_exact: true,
            },
        ]);
        match inherited_callable_candidates(
            &overlay,
            &locator("pkg.Child.run"),
            Some(&provider),
            &CancellationToken::new(),
            PythonAncestrySnapshot::Matched(test_snapshot()),
            python_inherited_owner(
                &overlay,
                &locator("pkg.Child.run"),
                LocatorRole::Callable,
                true,
            ),
        ) {
            InheritedCallableCandidates::Records(records) => {
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].id, near.id);
            }
            _ => panic!("expected the nearest `run` declaration"),
        }
    }
    #[test]
    fn an_open_inventory_dominates_known_records() {
        use brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
        let open = FamilyOpen::jvm("JVM selection incomplete");
        for len in [0_usize, 1, 2, 5] {
            assert!(matches!(
                combined_model_disposition(SemanticModelOverlayDisposition::Open(open), len),
                SemanticModelOverlayDisposition::Open(_)
            ));
        }
        assert_eq!(
            combined_model_disposition(SemanticModelOverlayDisposition::Unique, 0),
            SemanticModelOverlayDisposition::Empty
        );
        assert_eq!(
            combined_model_disposition(SemanticModelOverlayDisposition::Unique, 1),
            SemanticModelOverlayDisposition::Unique
        );
        assert_eq!(
            combined_model_disposition(SemanticModelOverlayDisposition::Conflict, 2),
            SemanticModelOverlayDisposition::Conflict
        );
    }
}
