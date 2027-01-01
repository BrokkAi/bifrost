use crate::analyzer::usages::get_definition::java;
use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::CodeUnit;
use brokk_bifrost_analysis::analyzer::DispatchExtensibility;
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_analysis::analyzer::ProjectFile;
use brokk_bifrost_analysis::analyzer::Range;
use brokk_bifrost_analysis::analyzer::languages::language_support_for_hook;
use brokk_bifrost_analysis::analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity;
use brokk_bifrost_analysis::analyzer::store::active_models::FamilyPresence;
use brokk_bifrost_analysis::analyzer::usages::reference_site::ResolvedReferenceSite;
use brokk_bifrost_analysis::cancellation::CancellationToken;
use brokk_bifrost_analysis::hash::HashMap;
use brokk_bifrost_analysis::hash::HashSet;
use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::usages::inverted_edges::first_precise;
use brokk_bifrost_core::analyzer::usages::local_inference::LocalInferenceConfig;
use brokk_bifrost_core::analyzer::usages::local_inference::LocalInferenceEngine;
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use tree_sitter::Node;
use tree_sitter::Tree;
pub mod lambda;

use brokk_bifrost_analysis::analyzer::usages::get_definition::*;

use crate::analyzer::JavaAnalyzer;

use brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup;

use crate::analyzer::java::imports::{JavaTypeResolution, TypeNameOutcome};
use crate::analyzer::java::unshadowed::{
    DirectExternalSupertypes, JavaContextualTypeOutcome, MemberTypeStep, OpenSupertype, UseSite,
    WorkspaceMemberTypeEnv, external_supertypes_with_lazy, implicit_supertype_at_site,
    inherited_external_member_types_with_lazy, resolve_accessible_member_types_of_owner,
    resolve_contextual_java_type, resolve_java_direct_external_supertypes,
};
use crate::analyzer::jvm::external::{JvmExternalType, JvmMemberKind, LazyExternal};
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
use brokk_bifrost_jvm::java::graph_support::JavaTypeName;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite;

use brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee;

use brokk_bifrost_core::analyzer::structural::resolution::RejectionReason;

use brokk_bifrost_analysis::analyzer::usages::applicability::ApplicabilityOutcome;

use brokk_bifrost_analysis::analyzer::usages::applicability::CandidateApplicability;

use brokk_bifrost_analysis::analyzer::usages::applicability::arity_applicability;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

use brokk_bifrost_core::analyzer::usages::reference_site::node_range;

use brokk_bifrost_analysis::analyzer::usages::target_kind::TypeLookupTargetKind;
use brokk_bifrost_core::analyzer::common::node_source_text_trimmed as java_node_text;
use brokk_bifrost_core::analyzer::java_facts::{JavaSourceTypeId, JavaTypeSyntaxShape};
use brokk_bifrost_core::analyzer::model::CodeUnitType;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;
use brokk_bifrost_core::analyzer::structural::callable::{
    ApplicabilityVerdict, CallableRejectionReason,
};
use brokk_bifrost_jvm::java::declarations::{
    JavaScopeDeclaration, java_declared_binding_type, java_scope_declarations,
};
use brokk_bifrost_jvm::java::graph::resolver::{
    argument_list_arity, java_field_type_text_from_metadata,
};
use brokk_bifrost_jvm::java::graph::return_type::{
    is_java_local_type_scope_node, java_method_result_declaration, java_scalar_method_return_type,
    java_type_name_components, java_type_node_is_array,
};
use brokk_bifrost_jvm::java::graph_support::{JavaSource, normalize_java_type_text};
use brokk_bifrost_jvm::java::hierarchy::{
    JavaHierarchyFactError, JavaSuperclass, JavaSuperclassForm, java_is_interface,
    java_preferred_declaring_owners, java_super_member_is_accessible, java_super_receiver_class,
    java_superclass_form,
};
use brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

pub(crate) struct JavaResolutionSession<'a> {
    support: &'a dyn BoundedDefinitionLookup,
    /// The shared bounded session: work accounting, budget stops and
    /// cancellation, each of which marks this run's captures.
    resolution: ResolutionSession,
    bounded: bool,
    /// A Java-only stop: catalog rows the request needs are unavailable. The
    /// first stop wins, so this is set only while `resolution` runs.
    unavailable: Cell<Option<&'static str>>,
    provider_stop: Cell<Option<brokk_bifrost_jvm::ExternalDataStop>>,
    /// Only the first provider expansion per owner consumes the summary budget.
    /// Repeat reads still need their own dependency receipts and scope work.
    expanded_ancestor_owners: RefCell<HashSet<CodeUnit>>,
    /// What each type parameter this request has already expanded denotes for
    /// member lookup, keyed by its `type_parameter` declaration site. `None`
    /// marks an expansion still in progress, which is the cycle a bound that
    /// names its own parameter would otherwise re-enter forever (#2048).
    type_parameter_bounds: brokk_bifrost_analysis::analyzer::workspace_authority::CaptureScopedMemo<
        RefCell<HashMap<JavaTypeSpelling, Option<Vec<JavaReceiverType>>>>,
    >,
    receiver_depth: Cell<usize>,
    expression_budget: Cell<usize>,
    // Retained only for this resolution; request memo entries clone it to pin
    // the tree identity that certifies their scope and source bytes.
    identity_tree: RefCell<Option<Tree>>,
    /// The first binding past an open supertype. An inherited member type
    /// (#14293) or field (#22259) may shadow it.
    open_supertype: RefCell<Option<String>>,
    pub(crate) type_names: crate::analyzer::jvm::peer_types::JavaTypeNameLog,
}

impl<'a> JavaResolutionSession<'a> {
    fn new(
        support: &'a dyn BoundedDefinitionLookup,
        resolution: ResolutionSession,
        bounded: bool,
    ) -> Self {
        Self {
            support,
            resolution,
            bounded,
            unavailable: Cell::new(None),
            provider_stop: Cell::new(None),
            expanded_ancestor_owners: RefCell::default(),
            type_parameter_bounds:
                brokk_bifrost_analysis::analyzer::workspace_authority::CaptureScopedMemo::default(),
            receiver_depth: Cell::new(0),
            expression_budget: Cell::new(crate::analyzer::java::JAVA_EXPRESSION_DEPTH_LIMIT),
            identity_tree: RefCell::new(None),
            open_supertype: RefCell::new(None),
            type_names: crate::analyzer::jvm::peer_types::JavaTypeNameLog::default(),
        }
    }

    fn observe_peer_type(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        file: &ProjectFile,
        name: &str,
    ) {
        self.type_names.activate(analyzer);
        if let Some(name) = JavaTypeName::from_normalized_spelling(name) {
            self.type_names
                .record(file, &name, false, || java.import_info_of(token, file));
        }
    }

    fn record_static_member(
        &self,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        file: &ProjectFile,
        name: &str,
    ) {
        if let Some(name) = JavaTypeName::from_normalized_spelling(name) {
            self.type_names
                .record(file, &name, true, || java.import_info_of(token, file));
        }
    }

    fn observe_peer_focused_type(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        file: &ProjectFile,
        source: &str,
        node: Node<'_>,
    ) {
        let scoped = if node.kind() == "scoped_type_identifier" {
            Some(node)
        } else {
            node.parent()
                .filter(|parent| parent.kind() == "scoped_type_identifier")
        };
        if let Some(scoped) = scoped
            && scoped.end_byte() == node.end_byte()
            && let Some(parts) =
                brokk_bifrost_jvm::java::graph::return_type::java_type_name_components(
                    scoped, source,
                )
            && let Some(name) = JavaTypeName::from_components(parts)
            && brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(
                node,
                source,
                name.first(),
            )
            .is_none()
        {
            self.observe_peer_type(analyzer, token, java, file, &name.render());
        }
    }

    // The import-boundary function is owned by #21856. Its legacy package
    // observation has no authority under the type-name rule.
    fn observe_peer_package(&self, _analyzer: &dyn IAnalyzer, _package: &str) {}

    pub(crate) fn peer_downgrade(&self, analyzer: &dyn IAnalyzer) -> Option<Vec<String>> {
        self.type_names.activate(analyzer);
        if !self.observe_cancellation() {
            return None;
        }
        let result =
            crate::analyzer::jvm::peer_types::decide(&self.type_names, analyzer, self.support);
        if !self.observe_cancellation() {
            return None;
        }
        match result {
            Ok(found) if found.is_empty() => None,
            Ok(found) => Some(found),
            Err(()) => Some(vec!["peer type inventory unavailable".to_owned()]),
        }
    }

    pub(crate) fn with_type_names(
        mut self,
        names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
    ) -> Self {
        self.type_names = names.clone();
        self
    }

    pub(crate) fn set_expression_budget(&self, remaining: usize) {
        self.expression_budget.set(remaining);
    }

    /// The shared session, whose verdict joins every mark this request made.
    pub(crate) fn resolution(&self) -> &ResolutionSession {
        &self.resolution
    }

    pub(crate) fn unbounded(support: &'a dyn BoundedDefinitionLookup) -> Self {
        Self::new(support, ResolutionSession::unbounded(), false)
    }

    pub(crate) fn bounded(
        support: &'a dyn BoundedDefinitionLookup,
        budget: ReceiverAnalysisBudget,
        cancellation: Option<&CancellationToken>,
    ) -> Self {
        Self::new(
            support,
            ResolutionSession::bounded(budget, cancellation),
            true,
        )
    }

    /// Record that `name` was bound through the file-level tiers past a
    /// supertype nothing resolves. The gap is also recorded on the query, as
    /// the lowering ladder records it, so a consumer that cannot carry the
    /// doubt in its own answer (a conversion proof, a receiver type) still
    /// reports its query incomplete.
    fn note_open_supertype(&self, analyzer: &dyn IAnalyzer, open: &OpenSupertype, name: &str) {
        self.record_open_supertype_gap(analyzer, open.gap(name));
    }

    fn note_open_field_hierarchy(&self, analyzer: &dyn IAnalyzer, owner: &CodeUnit, name: &str) {
        self.record_open_supertype_gap(analyzer, format!(
            "the hierarchy of `{}` is incomplete and may declare a field `{name}` that obscures this qualifier",
            owner.fq_name()
        ));
    }

    fn record_open_supertype_gap(&self, analyzer: &dyn IAnalyzer, gap: String) {
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                gap.clone().into_boxed_str().into(),
            ),
        );
        self.open_supertype.borrow_mut().get_or_insert(gap);
    }

    /// The gap of the first binding past an open supertype.
    pub(crate) fn open_supertype_gap(&self) -> Option<String> {
        self.open_supertype.borrow().clone()
    }

    /// [`Self::finish`] for a definition answer: one bound past a supertype
    /// nothing resolves is incomplete, never resolved or exact, and says why.
    ///
    /// A workspace answer carries its doubt in its status. An external one
    /// (`UnresolvableImportBoundary`) has no incomplete status; its selection
    /// is proved by the call evidence instead, so the exactness proofs are
    /// dropped and the resolver-owned callee identity is kept.
    pub(crate) fn finish_definition(
        &self,
        analyzer: &dyn IAnalyzer,
        mut resolution: JavaDefinitionResolution,
    ) -> BoundedResolution<JavaDefinitionResolution> {
        if let Some(peer_doubt) = self.peer_downgrade(analyzer)
            && !matches!(
                resolution.outcome.status,
                DefinitionLookupStatus::Cancelled
                    | DefinitionLookupStatus::ExceededBudget(_)
                    | DefinitionLookupStatus::Unavailable
            )
        {
            if matches!(
                resolution.outcome.status,
                DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            ) {
                resolution.outcome.definitions.clear();
                resolution.outcome.lexical_definition = None;
            }
            resolution.outcome.selected_sites.clear();
            resolution.outcome.selection_reason = None;
            resolution.outcome.inventory_evidence = None;
            resolution.outcome.status = DefinitionLookupStatus::Incomplete;
            resolution.outcome.modeled_definitions.clear();
            let intrinsic = resolution
                .outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "intrinsic_type_reference");
            if intrinsic {
                resolution.outcome.reference = None;
            }
            resolution.outcome.diagnostics.retain(|diagnostic| {
                diagnostic.claim.is_none() && diagnostic.kind != "intrinsic_type_reference"
            });
            resolution
                .outcome
                .diagnostics
                .push(DefinitionLookupDiagnostic {
                    kind: "open_jvm_peer_type".into(),
                    message: format!("peer JVM types may affect this lookup: {peer_doubt:?}"),
                    claim: None,
                });
            resolution.evidence = CallEvidence::default();
        }
        if let Some(gap) = self.open_supertype.borrow().as_ref()
            && (resolution.outcome.status.carries_definitions()
                || matches!(
                    resolution.outcome.status,
                    DefinitionLookupStatus::Ambiguous
                        | DefinitionLookupStatus::UnresolvableImportBoundary
                ))
        {
            if resolution.outcome.status == DefinitionLookupStatus::Resolved {
                resolution.outcome.status = DefinitionLookupStatus::Incomplete;
            }
            let evidence = &mut resolution.evidence;
            evidence.exact_external_call = None;
            evidence.model_member_selection = None;
            evidence.dispatch_extensibility = None;
            resolution
                .outcome
                .diagnostics
                .push(DefinitionLookupDiagnostic {
                    kind: "open_java_supertype".into(),
                    message: gap.clone(),
                    claim: None,
                });
        }
        self.finish_reported(resolution)
    }

    /// Finish a request whose answer cannot carry the doubt of a type name
    /// bound past a supertype nothing resolves (#14293): a conversion or
    /// local-assignment certificate, a receiver type, a functional-interface
    /// target. Such a request stays unavailable, as every request was before
    /// the binding was allowed; the query already records the gap.
    pub(crate) fn finish<T>(&self, value: T) -> BoundedResolution<T> {
        match self.finish_reported(value) {
            BoundedResolution::Complete { work, .. } if self.open_supertype_gap().is_some() => {
                BoundedResolution::Unavailable {
                    reason: "a type name was bound past a supertype nothing resolves",
                    work,
                }
            }
            finished => finished,
        }
    }

    /// Finish a request whose answer reports an open-supertype binding
    /// itself, through its status and diagnostics.
    pub(crate) fn finish_reported<T>(&self, value: T) -> BoundedResolution<T> {
        match self.unavailable.get().or_else(|| {
            self.provider_stop
                .get()
                .map(|_| "JVM external provider is not prepared")
        }) {
            Some(reason) => crate::analyzer::jvm::native_points::map_completed_preserving_terminal(
                self.resolution.finish(value),
                |_, work| BoundedResolution::Unavailable { reason, work },
            ),
            None => self.resolution.finish(value),
        }
    }

    fn observe_cancellation(&self) -> bool {
        self.provider_stop.get().is_none()
            && self.unavailable.get().is_none()
            && self.resolution.observe_cancellation()
    }

    fn charge_scope_step(&self) -> bool {
        self.provider_stop.get().is_none()
            && self.unavailable.get().is_none()
            && self.resolution.scope_step()
    }

    fn is_stopped(&self) -> bool {
        self.provider_stop.get().is_some()
            || self.unavailable.get().is_some()
            || self.resolution.is_stopped()
    }

    pub(crate) fn unavailable(&self, reason: &'static str) {
        if !self.is_stopped() {
            self.unavailable.set(Some(reason));
        }
    }

    fn charge_hierarchy_expansion(&self) -> bool {
        self.unavailable.get().is_none() && self.resolution.summary_step()
    }

    fn enclosing_unit(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        byte: usize,
    ) -> Option<CodeUnit> {
        self.enclosing_units(analyzer, file, byte)
            .into_iter()
            .next()
    }

    /// The innermost declaration containing `byte`, before Java member lookup
    /// filters the owner chain to classes. A method-local class is indexed as
    /// a child of its method, so type lookup needs this unfiltered seed even
    /// though implicit-this member lookup does not (#2271).
    fn enclosing_owner(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        byte: usize,
    ) -> Option<CodeUnit> {
        self.query_optional_row(|| {
            analyzer.enclosing_code_unit(
                file,
                &Range {
                    start_byte: byte,
                    end_byte: byte.saturating_add(1),
                    start_line: 0,
                    end_line: 0,
                },
            )
        })
    }

    /// Every class that lexically encloses `byte`, from the innermost class
    /// outward. Java simple-name lookup must exhaust each class's own and
    /// inherited members before it checks the next enclosing class (#1905).
    fn enclosing_units(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        byte: usize,
    ) -> Vec<CodeUnit> {
        let start = self.enclosing_owner(analyzer, file, byte);
        let Some(start) = start else {
            return Vec::new();
        };
        brokk_bifrost_core::analyzer::usages::common::enclosing_owner_chain(start, |unit| {
            self.parent_of(analyzer, unit)
        })
        .filter(CodeUnit::is_class)
        .collect()
    }

    fn enclosing_static_context(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        node: Node<'_>,
    ) -> (bool, bool) {
        let byte = node.start_byte();
        let start = self.query_optional_row(|| {
            analyzer.enclosing_code_unit(
                file,
                &Range {
                    start_byte: byte,
                    end_byte: byte.saturating_add(1),
                    start_line: 0,
                    end_line: 0,
                },
            )
        });
        let Some(start) = start else {
            return (false, false);
        };
        let mut saw_class = false;
        let mut ancestor = Some(node);
        let mut current_static = false;
        while let Some(current) = ancestor {
            if current.kind() == "static_initializer" {
                current_static = true;
                break;
            }
            ancestor = current.parent();
        }
        let mut outer_static = false;
        for unit in
            brokk_bifrost_core::analyzer::usages::common::enclosing_owner_chain(start, |unit| {
                self.parent_of(analyzer, unit)
            })
        {
            if unit.is_class() {
                saw_class = true;
                continue;
            }
            if (unit.is_function() || unit.is_field())
                && self
                    .signature_metadata(analyzer, &unit)
                    .iter()
                    .any(|metadata| {
                        if unit.is_function() {
                            metadata.callable_is_static()
                        } else {
                            metadata.field_is_static()
                        }
                    })
            {
                if saw_class {
                    outer_static = true;
                } else {
                    current_static = true;
                }
            }
        }
        (current_static, outer_static)
    }

    fn structured_query<T>(&self, query: impl FnOnce() -> T) -> Option<T> {
        if !self.charge_scope_step() {
            return None;
        }
        let value = query();
        self.observe_cancellation().then_some(value)
    }

    fn query_external_optional<T>(
        &self,
        query: impl FnOnce() -> Result<Option<T>, brokk_bifrost_jvm::ExternalDataStop>,
    ) -> Option<T> {
        self.query_optional_row(|| self.observe_external_result(query()).flatten())
    }

    fn observe_external_result<T>(
        &self,
        result: Result<T, brokk_bifrost_jvm::ExternalDataStop>,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(stop) => {
                self.provider_stop.set(Some(stop));
                None
            }
        }
    }

    fn query_optional_row<T>(&self, query: impl FnOnce() -> Option<T>) -> Option<T> {
        let row = self.structured_query(query)??;
        self.charge_scope_step().then_some(row)
    }

    fn query_rows<T>(&self, query: impl FnOnce() -> Vec<T>) -> Vec<T> {
        let Some(rows) = self.structured_query(query) else {
            return Vec::new();
        };
        self.track_rows(rows)
    }

    fn track_rows<T>(&self, rows: Vec<T>) -> Vec<T> {
        if !self.bounded {
            return rows;
        }
        for _ in &rows {
            if !self.charge_scope_step() {
                return Vec::new();
            }
        }
        rows
    }

    fn resolve_type_name_in_file(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        file: &ProjectFile,
        name: &str,
    ) -> Option<CodeUnit> {
        self.observe_peer_type(analyzer, token, java, file, name);
        self.query_optional_row(|| java.resolve_type_name_in_file(token, file, name))
    }

    /// The full candidate set for a type name, ambiguous wildcard peers
    /// included. Reference sites use this so colliding on-demand imports
    /// become an `Ambiguous` outcome; receiver and qualifier lookups keep
    /// [`Self::resolve_type_name_in_file`], which demands a unique answer.
    fn resolve_type_name_candidates_in_file(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        file: &ProjectFile,
        name: &str,
    ) -> Vec<CodeUnit> {
        self.observe_peer_type(analyzer, token, java, file, name);
        self.query_rows(|| java.resolve_type_name_candidates_in_file(token, file, name))
    }

    /// Whether `name` resolves once the external surface is consulted. The
    /// activated packs come from the dispatching analyzer, which is the only
    /// one activation publishes onto (#1893).
    fn type_name_resolves_with_external(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        file: &ProjectFile,
        name: &str,
        site: Option<&UseSite<'_>>,
    ) -> bool {
        let Some(name) = JavaTypeName::from_normalized_spelling(name) else {
            return false;
        };
        matches!(
            java_resolve_type_with_selected_jdk(analyzer, token, java, file, &name, site, self),
            TypeNameOutcome::Resolved(_)
        )
    }

    fn import_infos(
        &self,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        file: &ProjectFile,
    ) -> Vec<brokk_bifrost_core::analyzer::model::ImportInfo> {
        self.query_rows(|| java.import_info_of(token, file))
    }

    fn ranges(&self, analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Vec<Range> {
        self.query_rows(|| analyzer.ranges(unit))
    }

    fn signature_metadata(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Vec<brokk_bifrost_core::analyzer::model::SignatureMetadata> {
        self.query_rows(|| analyzer.signature_metadata(unit))
    }

    fn smallest_named_node_covering<'tree>(
        &self,
        node: Node<'tree>,
        start: usize,
        end: usize,
    ) -> Option<Node<'tree>> {
        brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
            node,
            start,
            end,
            || self.charge_scope_step(),
        )
    }

    fn parent_of(&self, analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Option<CodeUnit> {
        if !self.charge_hierarchy_expansion() {
            return None;
        }
        let parent = analyzer.parent_of(unit);
        if !self.observe_cancellation() {
            return None;
        }
        let parent = parent?;
        self.charge_scope_step().then_some(parent)
    }

    fn direct_children(&self, analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Vec<CodeUnit> {
        self.query_rows(|| analyzer.direct_children(unit))
    }

    fn observe_peer_supertypes(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        java: &JavaAnalyzer,
        unit: &CodeUnit,
    ) {
        let _ = analyzer;
        self.type_names.record_supertypes(java, token, unit);
    }

    fn charge_ancestor_lookup(&self, unit: &CodeUnit) -> bool {
        if !self.bounded {
            return self.charge_hierarchy_expansion();
        }
        if self.expanded_ancestor_owners.borrow().contains(unit) {
            return self.charge_scope_step();
        }
        if !self.charge_hierarchy_expansion() {
            return false;
        }
        self.expanded_ancestor_owners
            .borrow_mut()
            .insert(unit.clone());
        true
    }

    fn direct_ancestors(
        &self,
        analyzer: &dyn IAnalyzer,
        provider: &dyn brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider,
        unit: &CodeUnit,
    ) -> Result<Vec<CodeUnit>, JavaHierarchyFactError> {
        if !self.charge_ancestor_lookup(unit) {
            return Ok(Vec::new());
        }
        if let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) {
            let scope = AnalyzerQueryScope::new(analyzer);
            self.observe_peer_supertypes(analyzer, scope.token(), java, unit);
        }
        let ancestors = provider.get_direct_ancestors(unit);
        if !self.observe_cancellation() {
            return Ok(Vec::new());
        }
        if !ancestors.is_complete() {
            analyzer.record_query_incomplete(brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("Java hierarchy metadata for {unit:?}: {ancestors:?}").into(),
            ));
            return Err(JavaHierarchyFactError::MetadataUnavailable);
        }
        Ok(self.track_rows(ancestors.edges))
    }

    fn bool_query(&self, query: impl FnOnce() -> bool) -> bool {
        self.structured_query(query).unwrap_or(false)
    }
}

impl BoundedDefinitionLookup for JavaResolutionSession<'_> {
    fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        self.query_rows(|| self.support.fqn(fqn))
    }

    fn fqn_in_language(&self, fqn: &str, language: Language) -> Vec<CodeUnit> {
        self.query_rows(|| self.support.fqn_in_language(fqn, language))
    }

    fn fqn_in_any_language(&self, fqn: &str) -> Vec<CodeUnit> {
        self.query_rows(|| self.support.fqn_in_any_language(fqn))
    }

    fn package_exists_in_any_language(&self, package: &str) -> bool {
        self.bool_query(|| self.support.package_exists_in_any_language(package))
    }

    fn file_identifier(&self, file: &ProjectFile, ident: &str) -> Vec<CodeUnit> {
        self.query_rows(|| self.support.file_identifier(file, ident))
    }

    fn fqn_direct_children(&self, fqn: &str) -> Vec<CodeUnit> {
        self.query_rows(|| self.support.fqn_direct_children(fqn))
    }

    fn fqn_exists(&self, fqn: &str) -> bool {
        self.bool_query(|| self.support.fqn_exists(fqn))
    }

    fn package_exists(&self, package: &str) -> bool {
        self.bool_query(|| self.support.package_exists(package))
    }

    fn package_exists_in_language(&self, package: &str, language: Language) -> bool {
        self.bool_query(|| self.support.package_exists_in_language(package, language))
    }

    fn fqn_prefix_exists(&self, prefix: &str) -> bool {
        self.bool_query(|| self.support.fqn_prefix_exists(prefix))
    }
}

pub(crate) enum JavaTypeLookupResolution {
    Type {
        fqn: String,
        target_kind: TypeLookupTargetKind,
    },
    InappropriateSymbolContext,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JavaMemberLookupKind {
    Field,
    Method,
    Type,
}

pub(crate) fn java_type_lookup_resolution_in_session(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
) -> Option<JavaTypeLookupResolution> {
    if !session.observe_cancellation() {
        return None;
    }
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
    let node =
        session.smallest_named_node_covering(root, site.focus_start_byte, site.focus_end_byte)?;
    java_type_lookup_node_fqn(analyzer, java, session, file, source, root, node)
}

pub(crate) struct JavaDefinitionResolution {
    pub(crate) outcome: DefinitionLookupOutcome,
    pub(crate) evidence: CallEvidence,
}

pub(crate) fn resolve_java(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
) -> JavaDefinitionResolution {
    let session = JavaResolutionSession::unbounded(support);
    match resolve_java_in_session(analyzer, &session, file, source, tree, site) {
        BoundedResolution::Complete { value, .. } => value,
        BoundedResolution::Unavailable { reason, .. } => JavaDefinitionResolution {
            outcome: diagnostic_outcome(
                DefinitionLookupStatus::Unavailable,
                "input_unavailable",
                reason,
            ),
            evidence: CallEvidence::default(),
        },
        BoundedResolution::Exceeded { .. } | BoundedResolution::Cancelled { .. } => {
            unreachable!("unbounded Java resolution cannot be interrupted")
        }
    }
}

pub(crate) fn resolve_java_bounded(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
) -> BoundedResolution<DefinitionLookupOutcome> {
    match resolve_java_in_session(analyzer, session, file, source, tree, site) {
        BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
            value: value.outcome,
            work,
        },
        BoundedResolution::Exceeded { work, limit } => BoundedResolution::Exceeded { work, limit },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
    }
}

fn finish_java(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    outcome: DefinitionLookupOutcome,
) -> BoundedResolution<JavaDefinitionResolution> {
    session.finish_definition(
        analyzer,
        JavaDefinitionResolution {
            outcome,
            evidence: CallEvidence::default(),
        },
    )
}

fn resolve_java_in_session(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
) -> BoundedResolution<JavaDefinitionResolution> {
    session.type_names.activate(analyzer);
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    // Java's tier ladder resolves the reference this site names, so the deep
    // scope covers the whole dispatch: the type-name tiers in
    // `java::imports::resolve_type_name_with`, the member tier, the
    // static-import tier and the boundary gate. A nested lookup for another
    // name -- a receiver type, an owner -- falls outside it and therefore
    // attributes nothing to this reference.
    let _deep = trace::DeepScope::enter(&site.text);
    if !session.observe_cancellation() {
        return finish_java(
            analyzer,
            session,
            no_definition("java_resolution_cancelled", "Java resolution was cancelled"),
        );
    }
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return finish_java(
            analyzer,
            session,
            no_definition("java_analyzer_unavailable", "Java analyzer is unavailable"),
        );
    };
    let Some(tree) = tree else {
        return finish_java(
            analyzer,
            session,
            no_definition("java_parse_failed", "Java source could not be parsed"),
        );
    };

    *session.identity_tree.borrow_mut() = Some(tree.clone());
    let root = tree.root_node();
    let Some(node) =
        session.smallest_named_node_covering(root, site.focus_start_byte, site.focus_end_byte)
    else {
        return finish_java(
            analyzer,
            session,
            no_definition(
                "no_indexed_definition",
                format!(
                    "`{}` did not resolve to an indexed Java definition",
                    site.text
                ),
            ),
        );
    };

    if is_java_declaration_or_import_name(node) {
        return finish_java(
            analyzer,
            session,
            no_definition(
                "declaration_or_import_site",
                format!("`{}` is not a Java reference site", site.text),
            ),
        );
    }

    let mut call_evidence = CallEvidence::default();
    let outcome = match node.kind() {
        "type_identifier" | "scoped_type_identifier" | "generic_type" => {
            if let Some(creation) = java_enclosing_object_creation(session, node)
                && java_object_creation_focus_is_terminal_type(session, creation, node)
            {
                let (outcome, evidence) = resolve_java_constructor_call(
                    analyzer, token, java, session, file, source, creation,
                );
                return session
                    .finish_definition(analyzer, JavaDefinitionResolution { outcome, evidence });
            }
            resolve_java_type_reference(analyzer, java, session, file, source, node)
        }
        "object_creation_expression" => {
            let (outcome, evidence) =
                resolve_java_constructor_call(analyzer, token, java, session, file, source, node);
            call_evidence = evidence;
            outcome
        }
        "method_invocation" => {
            let (outcome, evidence) =
                resolve_java_method_invocation(analyzer, token, session, file, source, root, node);
            call_evidence = evidence;
            outcome
        }
        "method_reference" => {
            resolve_java_method_reference(analyzer, token, java, session, file, source, root, node)
        }
        "field_access" => {
            resolve_java_field_access(analyzer, token, session, file, source, root, node)
        }
        "identifier" => {
            if let Some(parent) = node.parent() {
                match parent.kind() {
                    "element_value_pair" if parent.child_by_field_name("key") == Some(node) => {
                        let Some(annotation) = parent
                            .parent()
                            .and_then(|list| list.parent())
                            .filter(|a| a.kind() == "annotation")
                        else {
                            return finish_java(
                                analyzer,
                                session,
                                no_definition(
                                    "unsupported_java_reference_shape",
                                    "annotation element owner is unavailable",
                                ),
                            );
                        };
                        let Some(name) = annotation.child_by_field_name("name") else {
                            return finish_java(
                                analyzer,
                                session,
                                no_definition(
                                    "unsupported_java_reference_shape",
                                    "annotation type name is unavailable",
                                ),
                            );
                        };
                        if let Some(parts) = java_type_name_components(name, source) {
                            session.observe_peer_type(
                                analyzer,
                                token,
                                java,
                                file,
                                &parts.join("."),
                            );
                        }
                        use brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome as Frontier;
                        use brokk_bifrost_jvm::java::graph::{
                            AnnotationElement, AnnotationOwnerProof as Proof,
                        };
                        let cancellation = java.active_query_cancellation();
                        let uncancelled = CancellationToken::new();
                        // Navigation reads the proof itself, not the provenance
                        // wrapper: provenance also resolves dotted names the
                        // lexical tier did not prove, and only a `Source` owner
                        // may select an element.
                        let proof = brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier(
                            analyzer,
                            cancellation.as_ref().unwrap_or(&uncancelled),
                            |frontier| {
                                let graph = brokk_bifrost_jvm::java::graph::JavaGraphSource {
                                    token,
                                    index: analyzer,
                                    hierarchy: analyzer.type_hierarchy_provider(),
                                    relational_definitions: frontier,
                                };
                                let proof = brokk_bifrost_jvm::java::graph::annotation_owner_proof(
                                    java, &graph, file, source, annotation, &|| session.charge_scope_step(),
                                );
                                let element = match &proof {
                                    Proof::Source { owner, .. } => Some(
                                        brokk_bifrost_jvm::java::graph::direct_annotation_element(
                                            &graph,
                                            owner,
                                            java_node_text(node, source),
                                        ),
                                    ),
                                    _ => None,
                                };
                                (proof, element)
                            },
                        );
                        if !session.observe_cancellation() || session.is_stopped() {
                            return finish_java(
                                analyzer,
                                session,
                                diagnostic_outcome(
                                    DefinitionLookupStatus::Incomplete,
                                    "annotation_type_unresolved",
                                    "annotation owner proof stopped before inherited member types were proven",
                                ),
                            );
                        }
                        let outcome = match proof {
                            Frontier::Complete((Proof::Source { .. }, element)) => {
                                match element.expect(
                                    "source proof selects its element in the same frontier pass",
                                ) {
                                    AnnotationElement::Missing => no_definition(
                                        "no_indexed_definition",
                                        "annotation element not indexed",
                                    ),
                                    AnnotationElement::Unique(member) => {
                                        candidates_outcome(vec![member])
                                    }
                                    AnnotationElement::Ambiguous => diagnostic_outcome(
                                        DefinitionLookupStatus::Incomplete,
                                        "annotation_element_ambiguous",
                                        "multiple annotation elements share this name",
                                    ),
                                }
                            }
                            Frontier::Complete((
                                Proof::ProvenanceOnly { .. } | Proof::Route { .. },
                                _,
                            ))
                            | Frontier::Cancelled => diagnostic_outcome(
                                DefinitionLookupStatus::Incomplete,
                                "annotation_type_unresolved",
                                "annotation type is not an indexed source declaration",
                            ),
                            Frontier::Complete((Proof::Gap { reason, .. }, _)) => {
                                diagnostic_outcome(
                                    DefinitionLookupStatus::Incomplete,
                                    "annotation_type_unresolved",
                                    reason,
                                )
                            }
                            Frontier::Failed(error) => diagnostic_outcome(
                                DefinitionLookupStatus::Incomplete,
                                "annotation_type_unresolved",
                                format!("annotation resolution frontier failed: {error:?}"),
                            ),
                        };
                        return finish_java(analyzer, session, outcome);
                    }
                    "method_invocation" => {
                        return match qualified_access_focus(node, parent, &["object"], &["name"]) {
                            Some(QualifiedAccessFocus::Member) => {
                                let (outcome, evidence) = resolve_java_method_invocation(
                                    analyzer, token, session, file, source, root, parent,
                                );
                                session.finish_definition(
                                    analyzer,
                                    JavaDefinitionResolution { outcome, evidence },
                                )
                            }
                            None => finish_java(
                                analyzer,
                                session,
                                resolve_java_bare_identifier(
                                    analyzer, token, java, session, file, source, root, node,
                                ),
                            ),
                            Some(QualifiedAccessFocus::Qualifier) => finish_java(
                                analyzer,
                                session,
                                resolve_java_qualifier_head(
                                    analyzer, token, java, session, file, source, root, node,
                                ),
                            ),
                        };
                    }
                    "field_access" => {
                        return finish_java(
                            analyzer,
                            session,
                            match qualified_access_focus(node, parent, &["object"], &["field"]) {
                                Some(QualifiedAccessFocus::Qualifier) => {
                                    resolve_java_qualifier_head(
                                        analyzer, token, java, session, file, source, root, node,
                                    )
                                }
                                Some(QualifiedAccessFocus::Member) => resolve_java_field_access(
                                    analyzer, token, session, file, source, root, parent,
                                ),
                                None => no_definition(
                                    "unsupported_java_reference_shape",
                                    format!(
                                        "`{}` is a Java `{}` reference shape that get_definition does not resolve yet",
                                        site.text,
                                        node.kind()
                                    ),
                                ),
                            },
                        );
                    }
                    "switch_label" => {
                        return finish_java(
                            analyzer,
                            session,
                            resolve_java_switch_label(
                                analyzer, token, java, session, file, source, root, node,
                            ),
                        );
                    }
                    "method_reference" => {
                        return finish_java(
                            analyzer,
                            session,
                            if java_method_reference_receiver_contains_focus(parent, node) {
                                resolve_java_qualifier_head(
                                    analyzer, token, java, session, file, source, root, node,
                                )
                            } else {
                                resolve_java_method_reference(
                                    analyzer, token, java, session, file, source, root, parent,
                                )
                            },
                        );
                    }
                    _ => {}
                }
            }
            resolve_java_bare_identifier(analyzer, token, java, session, file, source, root, node)
        }
        _ => no_definition(
            "unsupported_java_reference_shape",
            format!(
                "`{}` is a Java `{}` reference shape that get_definition does not resolve yet",
                site.text,
                node.kind()
            ),
        ),
    };
    session.finish_definition(
        analyzer,
        JavaDefinitionResolution {
            outcome,
            evidence: call_evidence,
        },
    )
}

fn java_type_lookup_node_fqn(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> Option<JavaTypeLookupResolution> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    if matches!(
        node.kind(),
        "type_identifier" | "scoped_type_identifier" | "generic_type"
    ) {
        session.observe_peer_focused_type(analyzer, token, java, file, source, node);
        return java_type_from_node_with_context(
            analyzer, token, java, session, file, source, node,
        )
        .map(|unit| JavaTypeLookupResolution::Type {
            fqn: unit.fq_name().to_string(),
            target_kind: TypeLookupTargetKind::TypeReference,
        });
    }

    if node.kind() != "identifier" {
        return None;
    }

    if let Some(parent) = node.parent() {
        if matches!(parent.kind(), "field_access" | "method_invocation")
            && parent.child_by_field_name("object") == Some(node)
            && !java_names_inferred_local(analyzer, token, session, file, source, root, node)
        {
            match java_sole_receiver_type(analyzer, token, session, file, source, root, node) {
                Ok(Some(receiver)) => {
                    return Some(JavaTypeLookupResolution::Type {
                        fqn: receiver.unit.fq_name().to_string(),
                        target_kind: TypeLookupTargetKind::ValueExpression,
                    });
                }
                Ok(None) => {}
                // Competing inherited fields give the name no single type.
                Err(refusal) if refusal.status == DefinitionLookupStatus::Ambiguous => return None,
                Err(_) => {
                    session.unavailable("Java receiver hierarchy is unavailable");
                    return None;
                }
            }
        }
        if java_is_callable_declaration_name(parent, node) {
            return Some(JavaTypeLookupResolution::InappropriateSymbolContext);
        }
        if let Some(declared) =
            java_declaration_name_type(analyzer, java, session, file, source, root, parent, node)
        {
            return Some(JavaTypeLookupResolution::Type {
                fqn: declared.fq_name().to_string(),
                target_kind: TypeLookupTargetKind::ValueExpression,
            });
        }
    }

    let name = java_node_text(node, source);
    java_type_of_identifier_before(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        root,
        name,
        node.start_byte(),
    )
    .map(|unit| JavaTypeLookupResolution::Type {
        fqn: unit.fq_name().to_string(),
        target_kind: TypeLookupTargetKind::ValueExpression,
    })
}

/// Whether this identifier names a local whose only type evidence is a `var`
/// initializer expression.
///
/// Receiver resolution recovers that type so member binding can proceed
/// (#3359), but type lookup answers with the type a declaration writes. An
/// inferred local writes none, which is the same answer the declared-binding
/// tiers already give through [`JavaLocalType::Declared`].
fn java_names_inferred_local(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> bool {
    matches!(
        java_select_simple_name(
            analyzer,
            token,
            session,
            file,
            source,
            root,
            java_node_text(node, source),
            node.start_byte(),
        ),
        JavaSimpleName::Local(Some(JavaLocalType::Initializer(_)))
    )
}

#[allow(clippy::too_many_arguments)]
fn java_declaration_name_type(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    parent: Node<'_>,
    name: Node<'_>,
) -> Option<CodeUnit> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    match parent.kind() {
        "formal_parameter" | "resource" if parent.child_by_field_name("name") == Some(name) => {
            parent.child_by_field_name("type").and_then(|type_node| {
                java_type_from_node_with_context(
                    analyzer, token, java, session, file, source, type_node,
                )
            })
        }
        "variable_declarator" if parent.child_by_field_name("name") == Some(name) => {
            let declaration = parent.parent()?;
            if !matches!(
                declaration.kind(),
                "local_variable_declaration" | "field_declaration"
            ) {
                return None;
            }
            declaration
                .child_by_field_name("type")
                .and_then(|type_node| {
                    java_type_from_node_with_context(
                        analyzer, token, java, session, file, source, type_node,
                    )
                })
        }
        _ => java_type_of_identifier_before(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            root,
            java_node_text(name, source),
            name.end_byte(),
        ),
    }
}

fn java_next_named_preorder<'tree>(
    root: Node<'tree>,
    current: Node<'tree>,
    descend: bool,
) -> Option<Node<'tree>> {
    if descend && let Some(child) = current.named_child(0) {
        return Some(child);
    }
    let mut cursor = current;
    loop {
        if cursor.id() == root.id() {
            return None;
        }
        if let Some(sibling) = cursor.next_named_sibling() {
            return Some(sibling);
        }
        cursor = cursor.parent()?;
    }
}

fn is_java_declaration_or_import_name(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() == "import_declaration" || parent.kind() == "package_declaration" {
        return true;
    }
    parent.child_by_field_name("name") == Some(node)
        && matches!(
            parent.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "method_declaration"
                | "annotation_type_element_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration"
                | "field_declaration"
                | "variable_declarator"
                | "formal_parameter"
        )
}

pub(crate) fn resolve_java_type_reference(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let raw = java_node_text(node, source);
    let normalized = normalize_java_type_text(raw);
    if normalized.is_empty() {
        return no_definition("no_reference_text", "Java type reference is blank");
    }
    if let Some(outcome) =
        java_explicit_scoped_type_reference(analyzer, java, session, file, source, node)
    {
        return outcome;
    }
    match java_contextual_type_at_site(
        analyzer, token, java, session, file, source, normalized, node,
    ) {
        JavaContextualTypeOutcome::Resolved { unit, tier } => {
            crate::analyzer::java::imports::trace_tier(
                normalized,
                std::slice::from_ref(&unit),
                tier,
            );
            return candidates_outcome(vec![unit]);
        }
        JavaContextualTypeOutcome::Ambiguous(units) => {
            crate::analyzer::java::imports::trace_tier(
                normalized,
                &units,
                PrecedenceTier::InheritedMember,
            );
            return candidates_outcome(units);
        }
        JavaContextualTypeOutcome::Incomplete(blame) => {
            return java_hierarchy_unavailable(&blame);
        }
        JavaContextualTypeOutcome::AmbiguousExternal(resolutions) => {
            return ambiguous_external_type_outcome(normalized, resolutions);
        }
        JavaContextualTypeOutcome::ResolvedExternal { external, .. } => {
            return external_type_boundary_outcome(external.fqn());
        }
        JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
        | JavaContextualTypeOutcome::ShadowedByTypeParameter => {
            return no_definition(
                "no_indexed_definition",
                format!("`{normalized}` did not resolve to an indexed Java type"),
            );
        }
        JavaContextualTypeOutcome::Unbound | JavaContextualTypeOutcome::OpenSupertype(_) => {}
    }
    match java_file_then_qualified_nested_type_candidates(
        analyzer, token, java, session, file, source, node, normalized,
    ) {
        JavaQualifiedNestedCandidates::Candidates(candidates) if !candidates.is_empty() => {
            return candidates_outcome(candidates);
        }
        JavaQualifiedNestedCandidates::Candidates(_) => {}
        JavaQualifiedNestedCandidates::AmbiguousExternal(resolutions) => {
            return ambiguous_external_type_outcome(normalized, resolutions);
        }
        JavaQualifiedNestedCandidates::Incomplete(blame) => {
            return java_hierarchy_unavailable(&blame);
        }
    }
    if let Some(outcome) = java_default_import_intrinsic(
        analyzer, java, token, session, file, source, node, normalized,
    ) {
        return outcome;
    }
    java_import_only_type_miss(analyzer, java, token, session, file, normalized)
}

fn java_import_only_type_miss(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    normalized: &str,
) -> DefinitionLookupOutcome {
    // The import probe also checks workspace types; its negation is the gate.
    gated_boundary(
        || !java_import_boundary_for_type(analyzer, java, token, session, file, normalized),
        format!(
            "`{normalized}` appears to cross a Java import boundary not indexed in this workspace"
        ),
        UnindexedClaim::external_boundary(normalized, ClaimSubjectRole::Type),
        "no_indexed_definition",
        format!("`{normalized}` did not resolve to an indexed Java type"),
    )
}

/// The `java.lang` type a simple name denotes through the implicit
/// `import java.lang.*` (JLS 7.3), once every stronger declaration is ruled out.
///
/// The caller has already found no local, member or file/package/import
/// type. What remains is a scope this resolver does not index: a type
/// parameter with that name, a member type inherited through a supertype of an
/// enclosing class or anonymous class (JLS 8.5), or an unindexed single-type
/// or on-demand import. Any of these shadows `java.lang`, so each fails
/// closed and leaves the caller's absence or boundary answer in place.
#[expect(
    clippy::too_many_arguments,
    reason = "workspace and source lookup contexts are independent"
)]
fn java_default_import_intrinsic(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    normalized: &str,
) -> Option<DefinitionLookupOutcome> {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace;
    if normalized.contains('.') {
        return None;
    }
    let entry = brokk_bifrost_resolution::resolution::universe::lookup(
        Language::Java,
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
        normalized,
    )?;
    let declares_type_parameter = |owner: Node<'_>| {
        let Some(parameters) = owner.child_by_field_name("type_parameters") else {
            return false;
        };
        let mut cursor = parameters.walk();
        parameters
            .named_children(&mut cursor)
            .filter(|parameter| parameter.kind() == "type_parameter")
            .any(|parameter| {
                let mut cursor = parameter.walk();
                parameter.named_children(&mut cursor).any(|child| {
                    child.kind() == "type_identifier" && java_node_text(child, source) == normalized
                })
            })
    };
    let mut current = node;
    while let Some(owner) = current.parent() {
        match owner.kind() {
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                if declares_type_parameter(owner) {
                    return None;
                }
                let in_body = owner
                    .child_by_field_name("body")
                    .is_some_and(|body| body.byte_range().contains(&node.start_byte()));
                let mut cursor = owner.walk();
                let has_supertype = owner.named_children(&mut cursor).any(|child| {
                    matches!(
                        child.kind(),
                        "superclass" | "super_interfaces" | "extends_interfaces"
                    )
                });
                if in_body && has_supertype {
                    return None;
                }
            }
            "object_creation_expression" => {
                let mut cursor = owner.walk();
                let anonymous_body = owner
                    .named_children(&mut cursor)
                    .find(|child| child.kind() == "class_body");
                if anonymous_body.is_some_and(|body| body.byte_range().contains(&node.start_byte()))
                {
                    return None;
                }
            }
            "method_declaration" | "constructor_declaration" if declares_type_parameter(owner) => {
                return None;
            }
            _ => {}
        }
        current = owner;
    }
    if java_import_boundary_for_type(analyzer, java, token, session, file, normalized) {
        return None;
    }
    let canonical = entry.identity_spelling.to_owned();
    let outcome = DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status: DefinitionLookupStatus::NoDefinition,
        reference: Some(ResolvedReferenceSite {
            path: file.to_string(),
            text: canonical.clone(),
            range: node_range(node),
            focus_start_byte: node.start_byte(),
            focus_end_byte: node.end_byte(),
        }),
        definitions: Vec::new(),
        lexical_definition: None,
        diagnostics: vec![DefinitionLookupDiagnostic {
            claim: None,
            kind: "intrinsic_type_reference".into(),
            message: format!(
                "intrinsic type bindings have no source location: {:?}",
                [&canonical]
            ),
        }],
    };
    if trace::recording() {
        let rows = vec![trace::TraceCandidate::selected(
            trace::TraceCandidateRef::Intrinsic { name: canonical },
            Some(
                brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier::DefaultImport,
            ),
        )];
        trace::debug_assert_selection_agrees(&rows, &outcome);
        trace::record_all(rows);
    }
    Some(outcome)
}

fn java_explicit_scoped_type_reference(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> Option<DefinitionLookupOutcome> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let support: &dyn BoundedDefinitionLookup = session;
    let mut nominal = node;
    while matches!(nominal.kind(), "generic_type" | "annotated_type") {
        if !session.charge_scope_step() {
            return None;
        }
        let mut cursor = nominal.walk();
        nominal = nominal.named_children(&mut cursor).find(|child| {
            brokk_bifrost_jvm::java::graph::return_type::is_java_nominal_type_node(child.kind())
        })?;
    }
    let scoped = java_enclosing_scoped_type_identifier(session, nominal)?;
    if scoped.has_error() {
        return Some(diagnostic_outcome(
            DefinitionLookupStatus::Incomplete,
            "incomplete_java_type_syntax",
            "Java scoped type has malformed syntax".to_owned(),
        ));
    }
    let mut cursor = scoped.walk();
    let terminal_node = scoped.named_children(&mut cursor).last()?;
    if nominal != scoped && nominal != terminal_node {
        return None;
    }
    let normalized =
        brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(scoped, source)?;
    let normalized = normalized.as_str();
    let terminal = java_node_text(terminal_node, source);
    if normalized.is_empty() || normalized == terminal {
        return None;
    }

    match java_contextual_type_at_site(
        analyzer, token, java, session, file, source, normalized, scoped,
    ) {
        JavaContextualTypeOutcome::Resolved { unit, tier } => {
            crate::analyzer::java::imports::trace_tier(
                normalized,
                std::slice::from_ref(&unit),
                tier,
            );
            return Some(candidates_outcome(vec![unit]));
        }
        JavaContextualTypeOutcome::Ambiguous(units) => {
            crate::analyzer::java::imports::trace_tier(
                normalized,
                &units,
                PrecedenceTier::InheritedMember,
            );
            return Some(candidates_outcome(units));
        }
        JavaContextualTypeOutcome::Incomplete(blame) => {
            return Some(java_hierarchy_unavailable(&blame));
        }
        JavaContextualTypeOutcome::AmbiguousExternal(resolutions) => {
            return Some(ambiguous_external_type_outcome(normalized, resolutions));
        }
        JavaContextualTypeOutcome::ResolvedExternal { external, .. } => {
            return Some(external_type_boundary_outcome(external.fqn()));
        }
        JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
        | JavaContextualTypeOutcome::ShadowedByTypeParameter => {
            return Some(no_definition(
                "no_indexed_definition",
                format!("`{normalized}` did not resolve to an indexed Java type"),
            ));
        }
        JavaContextualTypeOutcome::Unbound | JavaContextualTypeOutcome::OpenSupertype(_) => {}
    }

    match java_file_then_qualified_nested_type_candidates(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        terminal_node,
        normalized,
    ) {
        JavaQualifiedNestedCandidates::Candidates(candidates) if !candidates.is_empty() => {
            return Some(candidates_outcome(candidates));
        }
        JavaQualifiedNestedCandidates::Candidates(_) => {}
        JavaQualifiedNestedCandidates::AmbiguousExternal(resolutions) => {
            return Some(ambiguous_external_type_outcome(normalized, resolutions));
        }
        JavaQualifiedNestedCandidates::Incomplete(blame) => {
            return Some(java_hierarchy_unavailable(&blame));
        }
    }
    let scoped_site = UseSite {
        token,
        source,
        node: scoped,
    };
    if session.type_name_resolves_with_external(
        analyzer,
        token,
        java,
        file,
        normalized,
        Some(&scoped_site),
    ) {
        // gated upstream: `resolve_type_name_in_file` and `java_qualified_nested_type`
        // above return early for any workspace-internal type; reaching here means
        // the name only resolves once external imports are considered.
        return Some(boundary_unchecked(
            format!(
                "`{normalized}` appears to cross a Java import boundary not indexed in this workspace"
            ),
            UnindexedClaim::external_boundary(normalized, ClaimSubjectRole::Type),
        ));
    }
    if java_scoped_type_qualifier_resolves_in_source(
        analyzer, session, token, java, file, source, scoped,
    ) {
        return Some(no_definition(
            "no_indexed_definition",
            format!("`{normalized}` did not resolve to an indexed Java type"),
        ));
    }
    let qualifier_is_in_workspace = java_scoped_type_qualifier_text(session, scoped, source)
        .is_some_and(|qualifier| {
            let exists = java_workspace_package_exists(support, &qualifier);
            session.observe_peer_package(analyzer, &qualifier);
            exists
        });
    // The `!qualifier_is_in_workspace` disjunct is the #1089 workspace-namespace
    // check, so the negation of the whole condition is the workspace gate.
    Some(gated_boundary(
        || {
            !java_import_boundary_for_type(analyzer, java, token, session, file, normalized)
                && qualifier_is_in_workspace
        },
        format!(
            "`{normalized}` appears to cross a Java import boundary not indexed in this workspace"
        ),
        UnindexedClaim::external_boundary(normalized, ClaimSubjectRole::Type),
        "no_indexed_definition",
        format!("`{normalized}` did not resolve to an indexed Java type"),
    ))
}

fn external_type_boundary_outcome(fqn: &str) -> DefinitionLookupOutcome {
    boundary_unchecked(
        format!("`{fqn}` appears to cross a Java import boundary not indexed in this workspace"),
        UnindexedClaim::external_boundary(fqn, ClaimSubjectRole::Type),
    )
}

fn ambiguous_external_type_outcome(
    name: &str,
    resolutions: Vec<JavaTypeResolution>,
) -> DefinitionLookupOutcome {
    let mut definitions = Vec::new();
    let mut fqns = Vec::new();
    for resolution in resolutions {
        match resolution {
            JavaTypeResolution::Source(unit) => {
                fqns.push(unit.fq_name().to_owned());
                definitions.push(unit);
            }
            JavaTypeResolution::External(hit) => {
                fqns.push(hit.fqn().to_owned());
            }
        }
    }
    fqns.sort_unstable();
    fqns.dedup();
    let mut outcome = candidates_outcome(definitions);
    outcome.status = DefinitionLookupStatus::Ambiguous;
    outcome.diagnostics = vec![DefinitionLookupDiagnostic {
        claim: None,
        kind: "ambiguous_definition".into(),
        message: format!(
            "`{name}` is ambiguous across Java types: {}",
            fqns.join(", ")
        ),
    }];
    outcome
}

enum JavaQualifiedNestedCandidates {
    Candidates(Vec<CodeUnit>),
    AmbiguousExternal(Vec<JavaTypeResolution>),
    Incomplete(CodeUnit),
}

#[allow(clippy::too_many_arguments)]
fn java_file_then_qualified_nested_type_candidates(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    normalized: &str,
) -> JavaQualifiedNestedCandidates {
    let candidates =
        session.resolve_type_name_candidates_in_file(analyzer, token, java, file, normalized);
    if !candidates.is_empty() {
        return JavaQualifiedNestedCandidates::Candidates(candidates);
    }
    java_qualified_nested_type(analyzer, token, java, session, file, source, node)
}

/// What a Java method invocation binds to, with the receiver types the binding
/// ran against. A chained call needs both: the definition to read a return type
/// from, and the receiver's type arguments to substitute into it (#2048).
struct JavaInvocationBinding {
    outcome: DefinitionLookupOutcome,
    receiver: Vec<JavaReceiverType>,
    evidence: CallEvidence,
}

/// The workspace candidates and external owner evidence produced by one
/// structured static-import lookup. An external owner is retained only when
/// the import lookup found no workspace candidate and all external imports
/// name the same owner; callers can then publish the owner/member identity
/// without guessing from the call's source spelling.
struct JavaStaticImportResolution {
    outcome: DefinitionLookupOutcome,
    external_owner: Option<String>,
    evidence: CallEvidence,
}

/// The enclosing-member ladder's outcome and whether it completed without a
/// declaration claim, leaving static imports as the next lookup tier.
struct JavaEnclosingMemberResolution {
    outcome: DefinitionLookupOutcome,
    static_import_fallback_allowed: bool,
}

impl JavaInvocationBinding {
    fn without_receiver(outcome: DefinitionLookupOutcome) -> Self {
        Self::with_evidence(outcome, CallEvidence::default())
    }

    fn with_evidence(outcome: DefinitionLookupOutcome, evidence: CallEvidence) -> Self {
        Self {
            outcome,
            receiver: Vec::new(),
            evidence,
        }
    }
}

/// The invocation's written arguments, excluding grammar extras such as comments.
pub(crate) fn java_invocation_arguments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    let arguments = node
        .child_by_field_name("arguments")
        .filter(|arguments| !arguments.has_error() && !arguments.is_missing())?;
    Some(
        brokk_bifrost_core::analyzer::tree_walk::named_children(arguments)
            .into_iter()
            .filter(|node| !node.is_extra())
            .collect(),
    )
}

// Delete this implicit-call entry with the Java native call-routing cutover
// (#6291, under #5658). Until then it must use production's explicit-call path.
pub(crate) fn dispatch_implicit_resource_close(
    request: brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLanguageRequest<
        '_,
    >,
) -> Option<brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLookup> {
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallDispatchLookup, dispatch_selected_call, unresolved_dispatch_lookup,
    };
    // IR lowered before #11014 cannot enter this new dispatch path.
    if request.member_selection?.member.as_ref() != "close" {
        return None;
    }
    let root = request.tree.root_node();
    let node = brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering(
        root,
        request.call_span.start_byte,
        request.call_span.end_byte,
    )?;
    if node.start_byte() != request.call_span.start_byte
        || node.end_byte() != request.call_span.end_byte
    {
        return None;
    }
    if node.has_error() {
        return Some(unresolved_dispatch_lookup(
            DefinitionLookupStatus::NoDefinition,
            "malformed Java resource declaration".into(),
            request.work,
        ));
    }
    let object = if node.kind() == "resource" && node.child_by_field_name("type").is_some() {
        node
    } else {
        if !matches!(node.kind(), "identifier" | "field_access")
            || node.parent()?.kind() != "resource"
        {
            return None;
        }
        node
    };
    let result = implicit_resource_close_resolution(&request, node, object);
    Some(match result {
        BoundedResolution::Complete { value, .. } => {
            dispatch_selected_call(request.analyzer, request.file, value, request.work)
        }
        BoundedResolution::Cancelled { .. } => CallDispatchLookup {
            cancelled: true,
            work: request.work,
            ..Default::default()
        },
        BoundedResolution::Exceeded { .. } => CallDispatchLookup {
            budget_exhausted: true,
            truncated: true,
            work: request.work,
            ..Default::default()
        },
        BoundedResolution::Unavailable { reason, .. } => unresolved_dispatch_lookup(
            DefinitionLookupStatus::Unavailable,
            reason.into(),
            request.work,
        ),
    })
}

/// The production implicit-close lookup: the same bound-member resolver an
/// explicit call uses, on the resource node as its written receiver.
fn shared_implicit_resource_close(
    request: &brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLanguageRequest<
        '_,
    >,
    node: Node<'_>,
    object: Node<'_>,
) -> BoundedResolution<JavaDefinitionResolution> {
    use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
    let support = AnalyzerDefinitionLookup::new(request.analyzer, Language::Java);
    let session = JavaResolutionSession::bounded(
        &support,
        ReceiverAnalysisBudget::default(),
        request.cancellation,
    );
    session.type_names.activate(request.analyzer);
    let root = request.tree.root_node();
    let binding = java_bound_method_invocation_binding(
        request.analyzer,
        request.token,
        &session,
        root,
        JavaMemberInvocation {
            call_site: JavaCallSite {
                file: request.file,
                source: request.source,
                arguments: Some(&[]),
                has_explicit_type_arguments: false,
                interface_static_qualifier: false,
                lexical_owner: false,
                remaining: crate::analyzer::java::JAVA_EXPRESSION_DEPTH_LIMIT,
            },
            node,
            object,
            name_node: node,
            name: "close",
            arity: 0,
        },
    );
    session.finish_definition(
        request.analyzer,
        JavaDefinitionResolution {
            outcome: binding.outcome,
            evidence: binding.evidence,
        },
    )
}

fn implicit_resource_close_resolution(
    request: &brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLanguageRequest<
        '_,
    >,
    node: Node<'_>,
    object: Node<'_>,
) -> BoundedResolution<DefinitionResolution> {
    #[cfg(any(test, feature = "test-support"))]
    if std::env::var_os("BIFROST_TRIAL_NATIVE_JAVA").is_some() {
        return trial_implicit_resource_close(request, node);
    }
    match shared_implicit_resource_close(request, node, object) {
        BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
            value: DefinitionResolution {
                outcome: value.outcome,
                evidence: value.evidence,
                call_binding_discharge_digests: Vec::new(),
            },
            work,
        },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
    }
}

#[cfg(any(test, feature = "test-support"))]
fn trial_implicit_resource_close(
    request: &brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLanguageRequest<
        '_,
    >,
    node: Node<'_>,
) -> BoundedResolution<DefinitionResolution> {
    let site = ResolvedReferenceSite {
        path: request.file.to_string(),
        text: "close".into(),
        range: node_range(node),
        focus_start_byte: node.start_byte(),
        focus_end_byte: node.end_byte(),
    };
    let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
        analyzer: request.analyzer,
        file: request.file,
        source: request.source,
        tree: Some(request.tree),
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: request.cancellation,
    };
    match crate::analyzer::java::native_points::resolve_java_convention_close(query) {
        BoundedResolution::Complete { mut value, work } => {
            if matches!(
                value.outcome.status,
                DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::NotAReference
                    | DefinitionLookupStatus::Unavailable
                    | DefinitionLookupStatus::Incomplete
            ) {
                value.outcome.status = DefinitionLookupStatus::Incomplete;
                value.outcome.diagnostics.push(DefinitionLookupDiagnostic {
                    kind: "java-implicit-close-native-selection-incomplete".into(),
                    message: "native implicit close selection did not prove a target".into(),
                    claim: None,
                });
            }
            BoundedResolution::Complete {
                value: DefinitionResolution {
                    outcome: value.outcome,
                    evidence: value.evidence,
                    call_binding_discharge_digests: value.call_binding_reason_digests,
                },
                work,
            }
        }
        BoundedResolution::Unavailable { reason, work } => {
            let mut outcome = no_definition(
                "java-implicit-close-native-selection-incomplete",
                format!("native implicit close selection is unavailable: {reason}"),
            );
            outcome.status = DefinitionLookupStatus::Incomplete;
            BoundedResolution::Complete {
                value: DefinitionResolution {
                    outcome,
                    evidence: CallEvidence::default(),
                    call_binding_discharge_digests: Vec::new(),
                },
                work,
            }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
    }
}

fn resolve_java_method_invocation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> (DefinitionLookupOutcome, CallEvidence) {
    let binding =
        java_method_invocation_binding(analyzer, token, session, file, source, root, node);
    (binding.outcome, binding.evidence)
}

#[cfg(test)]
thread_local! {
    static INVOCATION_BINDING_ENTRIES: Cell<usize> = const { Cell::new(0) };
}

fn java_method_invocation_binding(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> JavaInvocationBinding {
    #[cfg(test)]
    INVOCATION_BINDING_ENTRIES.with(|count| count.set(count.get() + 1));
    let Some(name_node) = node.child_by_field_name("name") else {
        return JavaInvocationBinding::without_receiver(no_definition(
            "no_method_name",
            "Java method invocation has no name",
        ));
    };
    let name = java_node_text(name_node, source);
    if name.is_empty() {
        return JavaInvocationBinding::without_receiver(no_definition(
            "no_method_name",
            "Java method invocation has a blank name",
        ));
    }
    // The one Java argument count. tree-sitter spells a comment as an `extra`
    // named node, so a comment written between two arguments used to be
    // counted as an argument here and no overload accepted the call. The
    // inverse usage scan has always excluded extras, so the two surfaces
    // disagreed about the same call (#2046).
    let arity = argument_list_arity(node);
    let arguments = node
        .child_by_field_name("arguments")
        .filter(|arguments| !arguments.has_error() && !arguments.is_missing())
        .map(|arguments| {
            brokk_bifrost_core::analyzer::tree_walk::named_children(arguments)
                .into_iter()
                .filter(|node| !node.is_extra())
                .collect::<Vec<_>>()
        });
    let call_site = JavaCallSite {
        file,
        source,
        arguments: arguments.as_deref(),
        has_explicit_type_arguments: node.child_by_field_name("type_arguments").is_some(),
        interface_static_qualifier: false,
        lexical_owner: false,
        remaining: session
            .expression_budget
            .get()
            .saturating_sub(session.receiver_depth.get()),
    };

    if let Some(object) = node.child_by_field_name("object") {
        return java_bound_method_invocation_binding(
            analyzer,
            token,
            session,
            root,
            JavaMemberInvocation {
                call_site,
                node,
                object,
                name_node,
                name,
                arity,
            },
        );
    }

    let call_site = Some(call_site);
    let (initial_static_context, outer_static_context) =
        session.enclosing_static_context(analyzer, file, name_node);
    let enclosing = java_member_candidates_in_enclosing_chain(
        analyzer,
        token,
        session,
        session.enclosing_units(analyzer, file, name_node.start_byte()),
        initial_static_context,
        outer_static_context,
        name,
        JavaMemberLookupKind::Method,
        Some(arity),
        call_site,
        None,
    );
    // Java's implicit-this member ladder shadows static imports. A failed
    // overload or static-context check is still an adjudicated member name,
    // not permission to bind a same-named imported method.
    if !enclosing.static_import_fallback_allowed {
        return JavaInvocationBinding::without_receiver(enclosing.outcome);
    }

    let static_import = java_static_import_candidates(
        analyzer,
        token,
        session,
        file,
        name,
        JavaMemberLookupKind::Method,
        Some(arity),
        call_site,
    );
    // The tier took the call's arity, so anything it names already accepts the
    // argument list. A static-import boundary claim carries its structured
    // owner through `reference` so downstream summary lookup can use the full
    // owner/member/arity identity (#2736).
    if static_import.outcome.status != DefinitionLookupStatus::NoDefinition {
        let JavaStaticImportResolution {
            mut outcome,
            external_owner,
            evidence,
        } = static_import;
        if outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary
            && let Some(owner) = external_owner
        {
            outcome.reference = Some(ResolvedReferenceSite {
                path: file.to_string(),
                text: format!("{owner}.{name}"),
                range: node_range(node),
                focus_start_byte: name_node.start_byte(),
                focus_end_byte: name_node.end_byte(),
            });
        }
        return JavaInvocationBinding::with_evidence(outcome, evidence);
    }

    JavaInvocationBinding::without_receiver(no_definition(
        "no_indexed_definition",
        format!("`{name}` did not resolve to an indexed Java method"),
    ))
}

pub(crate) enum JavaSourceInvocationReturn {
    /// One exact source declaration with a statically applicable zero-argument
    /// call shape. This proves a declared return type, not runtime dispatch.
    Source { declaration: CodeUnit, range: Range },
    /// The bounded source lookup completed without selecting a source callable.
    /// An independent external resolver may still prove an external declaration.
    NoSourceDeclaration,
    /// More than one source callable remains possible; external fallback must
    /// not turn that ambiguity into a singleton.
    Ambiguous,
    /// A source callable was found, but this resolver cannot prove that its
    /// signature applies to the written arguments.
    UnprovenApplicability,
    /// Resolution, syntax, metadata, or the work budget did not produce a
    /// complete answer.
    Incomplete,
}

fn java_source_invocation_binding(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
) -> Result<(JavaInvocationBinding, CodeUnit), JavaSourceInvocationReturn> {
    if call.kind() != "method_invocation" || call.has_error() || call.is_missing() {
        return Err(JavaSourceInvocationReturn::Incomplete);
    }

    let mut root = call;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let binding =
        java_method_invocation_binding(analyzer, token, session, file, source, root, call);
    if session.is_stopped() {
        return Err(JavaSourceInvocationReturn::Incomplete);
    }
    if binding.outcome.status == DefinitionLookupStatus::Ambiguous {
        return Err(JavaSourceInvocationReturn::Ambiguous);
    }
    if binding.outcome.definitions.is_empty() {
        return Err(match binding.outcome.status {
            DefinitionLookupStatus::NoDefinition
            | DefinitionLookupStatus::UnresolvableImportBoundary => {
                JavaSourceInvocationReturn::NoSourceDeclaration
            }
            _ => JavaSourceInvocationReturn::Incomplete,
        });
    }
    if binding.outcome.status != DefinitionLookupStatus::Resolved {
        return Err(JavaSourceInvocationReturn::Incomplete);
    }

    let [callable] = binding.outcome.definitions.as_slice() else {
        return Err(JavaSourceInvocationReturn::Ambiguous);
    };
    let callable = callable.clone();
    if callable.kind() != CodeUnitType::Function
        || callable.is_synthetic()
        || callable.source().language() != Language::Java
    {
        return Err(JavaSourceInvocationReturn::Incomplete);
    }
    Ok((binding, callable))
}

/// Resolve a Java invocation through the existing bounded source resolver and
/// expose only a source callable whose zero-argument applicability is proven.
/// This is static return-type evidence only; it does not prove that the body
/// executes or identify a runtime dispatch target. Non-zero argument calls
/// remain unknown until complete source-signature conversions are available.
pub(crate) fn java_source_invocation_return_declaration(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
) -> JavaSourceInvocationReturn {
    let (binding, callable) =
        match java_source_invocation_binding(analyzer, token, session, file, source, call) {
            Ok(selected) => selected,
            Err(reason) => return reason,
        };
    if argument_list_arity(call) != 0 {
        return JavaSourceInvocationReturn::UnprovenApplicability;
    }
    let metadata = session.signature_metadata(analyzer, &callable);
    if session.is_stopped() {
        return JavaSourceInvocationReturn::Incomplete;
    }
    let [metadata] = metadata.as_slice() else {
        return if metadata.is_empty() {
            JavaSourceInvocationReturn::Incomplete
        } else {
            JavaSourceInvocationReturn::Ambiguous
        };
    };
    if !metadata
        .callable_arity()
        .is_some_and(|arity| arity.accepts(0))
    {
        return JavaSourceInvocationReturn::Incomplete;
    }

    if metadata
        .callable_arity()
        .is_some_and(|arity| arity.is_repeated())
        && !argument_bearing_overload_set_is_complete(
            analyzer, token, session, &binding, &callable, file, call, source, true,
        )
    {
        return if session.is_stopped() {
            JavaSourceInvocationReturn::Incomplete
        } else {
            JavaSourceInvocationReturn::UnprovenApplicability
        };
    }

    let mut ranges = session.ranges(analyzer, &callable);
    if session.is_stopped() || ranges.len() != 1 {
        return JavaSourceInvocationReturn::Incomplete;
    }
    JavaSourceInvocationReturn::Source {
        declaration: callable,
        range: ranges.pop().expect("one declaration range exists"),
    }
}

/// Resolve a Java invocation through the existing bounded source resolver and
/// expose only a source callable whose applicability is proven. This is static
/// return-type evidence only; it does not prove that the body executes or
/// identify a runtime dispatch target.
///
/// Argument-bearing calls and zero-argument variable-arity selections are
/// accepted only when the call's receiver names a
/// complete indexed overload set: the member walk binds at the nearest
/// hierarchy level that accepts the call, but Java chooses among all inherited
/// members at once, so an ancestor's same-named member could otherwise be the
/// selected overload and carry a different return type (#14261). An ambiguous
/// overload set or a hierarchy that leaves the indexed workspace keeps
/// `UnprovenApplicability`.
pub(crate) fn a2_java_source_invocation_return_declaration(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
) -> JavaSourceInvocationReturn {
    let (binding, callable) =
        match java_source_invocation_binding(analyzer, token, session, file, source, call) {
            Ok(selected) => selected,
            Err(reason) => return reason,
        };
    let arity = argument_list_arity(call);
    let metadata = session.signature_metadata(analyzer, &callable);
    if session.is_stopped() {
        return JavaSourceInvocationReturn::Incomplete;
    }
    let [metadata] = metadata.as_slice() else {
        return if metadata.is_empty() {
            JavaSourceInvocationReturn::Incomplete
        } else {
            JavaSourceInvocationReturn::Ambiguous
        };
    };
    if !metadata
        .callable_arity()
        .is_some_and(|accepted| accepted.accepts(arity))
    {
        return JavaSourceInvocationReturn::Incomplete;
    }
    if (call.child_by_field_name("object").is_none()
        || arity != 0
        || metadata
            .callable_arity()
            .is_some_and(|arity| arity.is_repeated()))
        && !argument_bearing_overload_set_is_complete(
            analyzer,
            token,
            session,
            &binding,
            &callable,
            file,
            call,
            source,
            metadata
                .callable_arity()
                .is_some_and(|arity| arity.is_repeated()),
        )
    {
        return if session.is_stopped() {
            JavaSourceInvocationReturn::Incomplete
        } else {
            JavaSourceInvocationReturn::UnprovenApplicability
        };
    }

    let mut ranges = session.ranges(analyzer, &callable);
    if session.is_stopped() || ranges.len() != 1 {
        return JavaSourceInvocationReturn::Incomplete;
    }
    JavaSourceInvocationReturn::Source {
        declaration: callable,
        range: ranges.pop().expect("one declaration range exists"),
    }
}

/// Whether the receiver of an argument-bearing call names a complete indexed
/// overload set, so the selected declaration is the one Java's overload
/// resolution would choose. An inherited same-named member keeps the set open
/// because the member walk stops at the nearest accepting hierarchy level.
#[allow(clippy::too_many_arguments)] // The selected signature and receiver lookup are independent evidence.
fn argument_bearing_overload_set_is_complete(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    binding: &JavaInvocationBinding,
    callable: &CodeUnit,
    file: &ProjectFile,
    call: Node<'_>,
    source: &str,
    variadic: bool,
) -> bool {
    let Some(name_node) = call.child_by_field_name("name") else {
        return false;
    };
    let name = java_node_text(name_node, source);
    if name.is_empty() {
        return false;
    }
    // Implicit lookup must cover every branch of the calling class hierarchy
    // and each lexically enclosing class, not only the selected owner's chain.
    // A sole variadic candidate proves selection only with no argument
    // conversions to check.
    if call.child_by_field_name("object").is_none() {
        if variadic && argument_list_arity(call) != 0 {
            return false;
        }
        if brokk_bifrost_resolution::resolution::fact_source::language_implicit_root_member_names(
            Language::Java,
        )
        .contains(&name)
        {
            return false;
        }
        let owners = session.enclosing_units(analyzer, file, call.start_byte());
        let syntax_owners = std::iter::successors(call.parent(), |node| node.parent())
            .filter(|node| {
                matches!(
                    node.kind(),
                    "class_declaration"
                        | "interface_declaration"
                        | "enum_declaration"
                        | "record_declaration"
                        | "annotation_type_declaration"
                )
            })
            .count();
        if owners.is_empty() || owners.len() != syntax_owners || session.is_stopped() {
            return false;
        }
        let Some(provider) = analyzer.type_hierarchy_provider() else {
            return false;
        };
        let support: &dyn BoundedDefinitionLookup = session;
        let mut seen = HashSet::default();
        let mut queue = VecDeque::from(owners.clone());
        let mut candidates = HashSet::default();
        for owner in &owners {
            if java_hierarchy_crosses_external_or_unindexed_supertype(
                analyzer, token, session, owner,
            ) {
                return false;
            }
        }
        while let Some(owner) = queue.pop_front() {
            if !session.observe_cancellation() {
                return false;
            }
            if !seen.insert(owner.clone()) {
                continue;
            }
            let mut owned = java_owned_member_candidates(
                support.fqn(&format!("{}.{}", owner.fq_name(), name)),
                JavaMemberLookupKind::Method,
                &owner,
            );
            if !owners.contains(&owner)
                && !java_remove_uninherited_methods(analyzer, session, &owner, &mut owned)
            {
                return false;
            }
            candidates.extend(owned);
            let Ok(ancestors) = session.direct_ancestors(analyzer, provider, &owner) else {
                return false;
            };
            queue.extend(ancestors);
        }
        return !session.is_stopped() && candidates.len() == 1 && candidates.contains(callable);
    }
    // An explicit receiver must have a proven static type.
    let owner = match binding.receiver.as_slice() {
        [receiver] => receiver.unit.clone(),
        _ => return false,
    };
    if variadic {
        let support: &dyn BoundedDefinitionLookup = session;
        let candidates = java_owned_member_candidates(
            support.fqn(&format!("{}.{}", owner.fq_name(), name)),
            JavaMemberLookupKind::Method,
            &owner,
        );
        if session.is_stopped() || candidates.iter().any(|candidate| candidate != callable) {
            return false;
        }
    }
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        return false;
    };
    let Ok(ancestors) = session.direct_ancestors(analyzer, provider, &owner) else {
        return false;
    };
    let seen = HashSet::from_iter([owner.clone()]);
    java_overload_set_is_complete(
        analyzer,
        token,
        session,
        &owner,
        ancestors,
        &seen,
        name,
        |candidate| candidate != callable,
    )
}

struct JavaMemberInvocation<'source, 'tree> {
    call_site: JavaCallSite<'source, 'tree>,
    node: Node<'tree>,
    object: Node<'tree>,
    name_node: Node<'tree>,
    name: &'source str,
    arity: usize,
}

fn java_bound_method_invocation_binding(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    root: Node<'_>,
    invocation: JavaMemberInvocation<'_, '_>,
) -> JavaInvocationBinding {
    let JavaMemberInvocation {
        call_site,
        node,
        object,
        name_node,
        name,
        arity,
    } = invocation;
    let JavaCallSite { file, source, .. } = call_site;
    let call_site = Some(call_site);
    if let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) {
        match java_type_qualifier(analyzer, token, java, session, file, source, root, object) {
            JavaTypeQualifier::Resolved(owner) => {
                let outcome = java_member_candidates(
                    analyzer,
                    token,
                    session,
                    &owner,
                    name,
                    JavaMemberLookupKind::Method,
                    Some(arity),
                    call_site.map(|site| JavaCallSite {
                        interface_static_qualifier: true,
                        ..site
                    }),
                );
                return JavaInvocationBinding {
                    outcome: java_static_context_member_outcome(
                        analyzer,
                        session,
                        outcome,
                        JavaMemberLookupKind::Method,
                        name,
                    ),
                    receiver: vec![JavaReceiverType::plain(owner)],
                    evidence: CallEvidence::default(),
                };
            }
            JavaTypeQualifier::Incomplete(blame) => {
                return JavaInvocationBinding::without_receiver(java_hierarchy_unavailable(&blame));
            }
            JavaTypeQualifier::Blocked => {
                return JavaInvocationBinding::without_receiver(no_definition(
                    "unsupported_java_receiver",
                    format!("receiver for Java method `{name}` is not resolved"),
                ));
            }
            JavaTypeQualifier::Unbound => {}
        }
    }
    let receiver = match java_receiver_types(analyzer, token, session, file, source, root, object) {
        Ok(types) => types,
        Err(refusal) => return JavaInvocationBinding::without_receiver(*refusal),
    };
    if !receiver.is_empty() {
        let outcome = java_member_candidates_across(
            analyzer,
            token,
            session,
            &receiver,
            name,
            JavaMemberLookupKind::Method,
            Some(arity),
            call_site,
        );
        return JavaInvocationBinding {
            outcome: java_super_member_access_outcome(analyzer, session, file, object, outcome),
            receiver,
            evidence: CallEvidence::default(),
        };
    }
    let (outcome, evidence) = java_unresolved_receiver_outcome(
        analyzer,
        token,
        session,
        file,
        source,
        root,
        node,
        object,
        name_node,
        name,
        format!("receiver for Java method `{name}` is not resolved"),
        Some(arity),
    );
    JavaInvocationBinding::with_evidence(outcome, evidence)
}

/// Member lookup against every type a receiver can have.
///
/// One type is the ordinary case and keeps its own outcome exactly. Several
/// types are an intersection bound (JLS 4.9): the receiver names every bound's
/// members at once, so the answer is their union, and a member more than one
/// bound declares is honestly ambiguous rather than resolved to whichever bound
/// was written first. A bound whose own lookup stays open keeps the union open.
#[allow(clippy::too_many_arguments)]
fn java_member_candidates_across(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    receiver: &[JavaReceiverType],
    member: &str,
    kind: JavaMemberLookupKind,
    arity: Option<usize>,
    call_site: Option<JavaCallSite<'_, '_>>,
) -> DefinitionLookupOutcome {
    let mut outcomes = receiver
        .iter()
        .map(|candidate| {
            let outcome = java_member_candidates(
                analyzer,
                token,
                session,
                &candidate.unit,
                member,
                kind,
                arity,
                call_site,
            );
            // A qualified miss can still name a member inherited through a
            // supertype outside the workspace (#23658). Bare names and enum
            // labels keep their own rules; an interrupted lookup keeps its stop.
            if arity.is_some()
                || outcome.status != DefinitionLookupStatus::NoDefinition
                || !outcome
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "no_indexed_definition")
            {
                return outcome;
            }
            let owner = &candidate.unit;
            let open = java_hierarchy_crosses_external_or_unindexed_supertype(
                analyzer, token, session, owner,
            );
            if session.is_stopped() {
                return no_definition(
                    "java_resolution_interrupted",
                    "Java member hierarchy resolution was interrupted",
                );
            }
            let subject = format!("{}.{member}", owner.fq_name());
            gated_boundary(
                || !open,
                format!(
                    "`{subject}` may be inherited from a Java supertype not indexed in this workspace"
                ),
                UnindexedClaim::unindexed_owner(subject.clone(), ClaimSubjectRole::Member),
                "no_indexed_definition",
                format!("`{subject}` is not indexed as a Java definition"),
            )
        })
        .collect::<Vec<_>>();
    if outcomes.len() == 1 {
        return outcomes.remove(0);
    }
    // A bound whose lookup is not a complete answer (a found set, an honest
    // ambiguity or a proven miss) leaves the member surface open: its
    // unindexed supertype may declare the member, or a more specific overload
    // of it, so another bound's declaration is a partial answer, never exact.
    let is_open = |outcome: &DefinitionLookupOutcome| {
        !matches!(
            outcome.status,
            DefinitionLookupStatus::Resolved
                | DefinitionLookupStatus::Ambiguous
                | DefinitionLookupStatus::NoDefinition
        )
    };
    // How the most severe open bound stopped is how the union stopped: an
    // operational stop outranks missing metadata, which outranks content doubt.
    let severity = |status: DefinitionLookupStatus| match status {
        DefinitionLookupStatus::Cancelled => 4,
        DefinitionLookupStatus::ExceededBudget(_) => 3,
        DefinitionLookupStatus::Unavailable => 2,
        DefinitionLookupStatus::Incomplete => 1,
        _ => 0,
    };
    let mut worst: Option<usize> = None;
    for (index, outcome) in outcomes.iter().enumerate() {
        if is_open(outcome)
            && worst.is_none_or(|kept| severity(outcomes[kept].status) < severity(outcome.status))
        {
            worst = Some(index);
        }
    }
    // An open bound's indexing claim names that bound's member; beside another
    // bound's answer it is no longer the whole report, so only its doubt carries.
    let unclaimed = |diagnostics: Vec<DefinitionLookupDiagnostic>| {
        diagnostics
            .into_iter()
            .map(|diagnostic| DefinitionLookupDiagnostic {
                claim: None,
                ..diagnostic
            })
    };
    let union = outcomes
        .iter()
        .flat_map(|outcome| outcome.definitions.iter().cloned())
        .collect::<Vec<_>>();
    let Some(index) = worst else {
        if !union.is_empty() {
            return candidates_outcome(union);
        }
        return outcomes.into_iter().next().unwrap_or_else(|| {
            no_definition(
                "no_indexed_definition",
                format!("`{member}` did not resolve to an indexed Java member"),
            )
        });
    };
    if severity(outcomes[index].status) < severity(DefinitionLookupStatus::Unavailable)
        && !union.is_empty()
    {
        let mut combined = candidates_outcome(union);
        combined.status = DefinitionLookupStatus::Incomplete;
        combined.diagnostics.extend(
            outcomes
                .into_iter()
                .filter(|outcome| is_open(outcome))
                .flat_map(|outcome| unclaimed(outcome.diagnostics)),
        );
        return combined;
    }
    // A stop (cancellation, an exhausted budget, missing metadata) names no
    // definition, so it answers whatever another bound found. With nothing
    // found, the most severe open bound is the strongest report and wins over
    // a plain miss on another bound. Either way it keeps its own claim, and a
    // rival open bound keeps its doubt beside it.
    let mut selected = outcomes.remove(index);
    selected.diagnostics.extend(
        outcomes
            .into_iter()
            .filter(|outcome| is_open(outcome))
            .flat_map(|outcome| unclaimed(outcome.diagnostics)),
    );
    selected
}

#[allow(clippy::too_many_arguments)]
fn resolve_java_method_reference(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let Some(receiver_node) = java_method_reference_receiver_node(node) else {
        return no_definition(
            "malformed_java_method_reference",
            "Java method reference has no receiver",
        );
    };
    let receiver_text = java_node_text(receiver_node, source);
    if receiver_text.is_empty() {
        return no_definition(
            "malformed_java_method_reference",
            "Java method reference has a blank receiver",
        );
    }
    let mut owner =
        match java_receiver_types(analyzer, token, session, file, source, root, receiver_node) {
            Ok(types) => types,
            Err(refusal) => return *refusal,
        };
    // An explicit `super` is a receiver, never a type name: resolving its text
    // as a type would ask the type resolver about a type called `super` after
    // receiver typing already found the superclass open (#9703).
    if owner.is_empty() && receiver_node.kind() != "super" {
        let normalized_receiver = normalize_java_type_text(receiver_text);
        match java_contextual_type_at_site(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            normalized_receiver,
            receiver_node,
        ) {
            JavaContextualTypeOutcome::Resolved { unit, .. } => {
                owner = vec![JavaReceiverType::plain(unit)];
            }
            JavaContextualTypeOutcome::Incomplete(blame) => {
                return java_hierarchy_unavailable(&blame);
            }
            // In an expression a field obscures a type or package of the same
            // name (JLS 6.4.2), and a supertype nothing resolves may declare
            // that field as well as a member type. The field lookup cannot see
            // through it, so the open supertype stays a refusal here.
            JavaContextualTypeOutcome::OpenSupertype(open) => {
                return java_hierarchy_unavailable(&open.declaration);
            }
            JavaContextualTypeOutcome::ResolvedExternal { .. }
            | JavaContextualTypeOutcome::Ambiguous(_)
            | JavaContextualTypeOutcome::AmbiguousExternal(_)
            | JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
            | JavaContextualTypeOutcome::ShadowedByTypeParameter => {}
            JavaContextualTypeOutcome::Unbound => {
                owner = java_type_text_with_context(
                    analyzer,
                    token,
                    java,
                    session,
                    file,
                    source,
                    normalized_receiver,
                    receiver_node,
                )
                .map(JavaReceiverType::plain)
                .into_iter()
                .collect();
            }
        }
    }
    if java_method_reference_is_constructor(session, node) {
        // A constructor reference names one type. An intersection bound has no
        // constructor of its own, so several owners are not a target.
        if let [only] = owner.as_slice() {
            return java_constructor_outcome(analyzer, java, session, only.unit.clone(), None);
        }
        return no_definition(
            "unsupported_java_receiver",
            "receiver for Java constructor reference is not resolved",
        );
    }

    let Some(member_node) = java_method_reference_member_node(session, node) else {
        return no_definition(
            "malformed_java_method_reference",
            "Java method reference has no member",
        );
    };
    let member = java_node_text(member_node, source);
    if member.is_empty() {
        return no_definition(
            "malformed_java_method_reference",
            "Java method reference has a blank member",
        );
    }
    if !owner.is_empty() {
        return java_super_member_access_outcome(
            analyzer,
            session,
            file,
            receiver_node,
            java_member_candidates_across(
                analyzer,
                token,
                session,
                &owner,
                member,
                JavaMemberLookupKind::Method,
                None,
                None,
            ),
        );
    }

    no_definition(
        "unsupported_java_receiver",
        format!("receiver for Java method reference `{member}` is not resolved"),
    )
}

fn java_method_reference_receiver_node(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "method_reference")
        .then(|| node.named_child(0))
        .flatten()
}

fn java_method_reference_member_node<'tree>(
    session: &JavaResolutionSession<'_>,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    let receiver = java_method_reference_receiver_node(node)?;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor).skip(1) {
        if !session.charge_scope_step() {
            return None;
        }
        if child.id() != receiver.id() && child.kind() == "identifier" {
            return Some(child);
        }
    }
    None
}

fn java_method_reference_is_constructor(
    session: &JavaResolutionSession<'_>,
    node: Node<'_>,
) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !session.charge_scope_step() {
            return false;
        }
        if child.kind() == "new" {
            return true;
        }
    }
    false
}

/// The created nominal type, only when the creation head is structurally sound.
/// Argument expressions and anonymous bodies are outside this syntax check.
fn java_creation_type_name<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, String)> {
    let type_node = node.child_by_field_name("type")?;
    if type_node.has_error() || type_node.is_missing() {
        return None;
    }
    if node
        .child_by_field_name("type_arguments")
        .is_some_and(|arguments| arguments.has_error() || arguments.is_missing())
    {
        return None;
    }
    let arguments = node.child_by_field_name("arguments");
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if Some(child) == arguments {
            break;
        }
        if child.is_error() || child.is_missing() {
            return None;
        }
    }
    let name =
        brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(type_node, source)?;
    Some((type_node, name))
}

fn resolve_java_constructor_call(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> (DefinitionLookupOutcome, CallEvidence) {
    let Some((type_node, type_name)) = java_creation_type_name(node, source) else {
        return (
            diagnostic_outcome(
                DefinitionLookupStatus::Incomplete,
                "incomplete_java_type_syntax",
                "Java constructor has incomplete type syntax".to_owned(),
            ),
            CallEvidence::default(),
        );
    };
    let pinned =
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(analyzer);
    let _model_scope =
        brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_input(
            analyzer,
            pinned.clone(),
        );
    // Explicit constructor type arguments are not certified by the external
    // constructor routes. Still allow the normal workspace-owner lookup below.
    let is_unqualified = node.child_by_field_name("type_arguments").is_none()
        && brokk_bifrost_jvm::java::graph_support::java_object_creation_enclosing_expression(
            node, type_node,
        )
        .is_none();
    let mut contextual_external = None;
    if is_unqualified {
        match java_contextual_type_at_site(
            analyzer, token, java, session, file, source, &type_name, type_node,
        ) {
            JavaContextualTypeOutcome::Resolved { unit, .. } => {
                return (
                    java_constructor_outcome(
                        analyzer,
                        java,
                        session,
                        unit,
                        Some(argument_list_arity(node)),
                    ),
                    CallEvidence::default(),
                );
            }
            JavaContextualTypeOutcome::ResolvedExternal { external, .. } => {
                if let Some(proved) = java_certified_external_constructor(
                    analyzer,
                    token,
                    java,
                    session,
                    file,
                    source,
                    node,
                    external.fqn(),
                    &pinned,
                ) {
                    return proved;
                }
                // Not applicable to this owner: keep the site-selected type
                // for the ordinary constructor family, including inherited
                // member types that file-level lookup cannot rediscover.
                contextual_external = Some(external);
            }
            JavaContextualTypeOutcome::Ambiguous(_)
            | JavaContextualTypeOutcome::AmbiguousExternal(_)
            | JavaContextualTypeOutcome::Incomplete(_)
            | JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
            | JavaContextualTypeOutcome::ShadowedByTypeParameter => {
                return (
                    resolve_java_type_reference(analyzer, java, session, file, source, type_node),
                    CallEvidence::default(),
                );
            }
            JavaContextualTypeOutcome::Unbound | JavaContextualTypeOutcome::OpenSupertype(_) => {}
        }
    }
    let owner = java_type_text_with_context(
        analyzer, token, java, session, file, source, &type_name, type_node,
    );
    if let Some(owner) = owner {
        return (
            java_constructor_outcome(
                analyzer,
                java,
                session,
                owner,
                Some(argument_list_arity(node)),
            ),
            CallEvidence::default(),
        );
    }
    if is_unqualified
        && contextual_external.is_none()
        && let Some(name) = JavaTypeName::from_normalized_spelling(&type_name)
    {
        let site = UseSite {
            token,
            source,
            node: type_node,
        };
        if let Some(TypeNameOutcome::Resolved(JavaTypeResolution::External(owner))) = session
            .query_optional_row(|| {
                Some(java_resolve_type_with_selected_jdk(
                    analyzer,
                    token,
                    java,
                    file,
                    &name,
                    Some(&site),
                    session,
                ))
            })
            && let Some(proved) = java_certified_external_constructor(
                analyzer,
                token,
                java,
                session,
                file,
                source,
                node,
                owner.fqn(),
                &pinned,
            )
        {
            return proved;
        }
    }
    let Some(family) = java_external_constructor_family(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        node,
        type_node,
        &type_name,
        contextual_external.as_ref(),
    ) else {
        let outcome = contextual_external.as_ref().map_or_else(
            || resolve_java_type_reference(analyzer, java, session, file, source, type_node),
            |owner| external_type_boundary_outcome(owner.fqn()),
        );
        return (outcome, CallEvidence::default());
    };
    // The created type is external, so the callee is one of its declared
    // constructors, never the type itself: a type boundary here would read as
    // a resolved call with no target (#10000).
    let (owner, member, parameter_count) = match family {
        JavaExternalConstructorFamily::Unique {
            owner,
            member,
            parameter_count,
        }
        | JavaExternalConstructorFamily::Arity {
            owner,
            member,
            parameter_count,
        } => (owner, member, Some(parameter_count)),
        JavaExternalConstructorFamily::Open { owner, member } => (owner, member, None),
    };
    let canonical = format!("{owner}.{member}");
    let outcome =
        brokk_bifrost_analysis::analyzer::usages::get_definition::external_member_boundary_outcome(
            canonical.clone(),
            format!("`{canonical}` names an external Java constructor declaration"),
            Some(ResolvedReferenceSite {
                path: file.to_string(),
                text: canonical,
                range: node_range(node),
                focus_start_byte: type_node.start_byte(),
                focus_end_byte: type_node.end_byte(),
            }),
        );
    // Without an arity proof the callee identity stays open. With one, model
    // binding still selects the overload from the argument types, as for an
    // external method overload family.
    let Some(parameter_count) = parameter_count else {
        return (outcome, CallEvidence::default());
    };
    let proof = ExactExternalCallProof::java_external_constructor(&owner, &member, parameter_count);
    let evidence = CallEvidence {
        source_member_evidence: None,
        fixed_array_source: None,
        native_resolution: None,
        model_member_selection: None,
        call_application: proof.call_application(),
        dispatch_extensibility: proof.dispatch_extensibility(),
        exact_external_call: Some(proof),
        external_callee_identity: Some(ResolverOwnedExternalCalleeIdentity::new(
            Language::Java,
            owner,
            member,
        )),
        authority: DefinitionResolutionAuthority::Incumbent,
        selection_callable: false,
        binding_external_call: None,
        member_value_unproven: false,
    };
    (outcome, evidence)
}

/// Select a constructor only from the classpath-selected original owner's
/// certified local binary family. The public hierarchy stays redacted.
#[allow(clippy::too_many_arguments)]
fn java_certified_external_constructor(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    owner: &str,
    pinned: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput,
) -> Option<(DefinitionLookupOutcome, CallEvidence)> {
    let type_node = node.child_by_field_name("type")?;
    if node.child_by_field_name("type_arguments").is_some() {
        return Some((
            external_type_boundary_outcome(owner),
            CallEvidence::default(),
        ));
    }
    if type_node.kind() == "generic_type" || node.has_error() {
        return None;
    }
    let mut cursor = node.walk();
    if node
        .named_children(&mut cursor)
        .any(|child| child.kind() == "class_body")
    {
        return None;
    }
    let Some(active) = pinned.snapshot().cloned() else {
        return Some((
            external_type_boundary_outcome(owner),
            CallEvidence::default(),
        ));
    };
    let Some(packs) =
        crate::analyzer::jvm::external::ConsumedJvmModels::from_snapshot(analyzer, &active)
    else {
        return Some((
            external_type_boundary_outcome(owner),
            CallEvidence::default(),
        ));
    };
    let cancellation = java.active_query_cancellation();
    let actuals = session.identity_tree.borrow().clone().and_then(|tree| {
        let pattern_names =
            java_identity_pattern_names(java, session, source, type_node, cancellation.as_ref())?;
        java_external_call_actual_types(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            tree.root_node(),
            node,
            &pattern_names,
        )
    });
    let selected = java
        .selected_jdk_home_for_file(file)
        .ok()
        .and_then(|home| active.jdk_artifact_for_home(home))
        .cloned();
    let explicit_digest = java.selected_jdk_identity_for_file(analyzer, file);
    let default_digest = if explicit_digest.is_none() {
        java.unique_default_jdk_identity()
    } else {
        None
    };
    let digest = explicit_digest.or_else(|| default_digest.clone());
    let surface = session
        .query_external_optional(|| {
            match digest.as_ref() {
                Some(digest) => java.external_declarations_for_jdk_identity(packs, digest),
                None => java.external_declarations(packs),
            }
            .map(Some)
        })?
        .with_active_models(Some(std::sync::Arc::clone(active.active_models())));
    if default_digest.is_some() && surface.override_possible() {
        return Some((
            external_type_boundary_outcome(owner),
            CallEvidence::default(),
        ));
    }
    let recorder = crate::analyzer::jvm::external::QueryGapRecorder::new(java);
    let uncancelled = CancellationToken::new();
    let proof_scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let constructor_actual_types = actuals.as_ref().map(|values| {
        values
            .iter()
            .map(|value| value.ty.clone())
            .collect::<Vec<_>>()
    });
    let (affected, proved) = surface.local_constructor_invocation(
        &recorder,
        owner,
        constructor_actual_types.as_deref().unwrap_or(&[]),
        None,
        cancellation.as_ref().unwrap_or(&uncancelled),
    );
    if !session.observe_cancellation() {
        return Some((
            no_definition("java_resolution_cancelled", "Java resolution was cancelled"),
            CallEvidence::default(),
        ));
    }
    if java_typed_proof_blocks_fallback(&proof_scope.captured_read_incompleteness()) {
        return Some((
            external_type_boundary_outcome(owner),
            CallEvidence::default(),
        ));
    }
    if !affected {
        return None;
    }
    let Some(proved) = proved.filter(|_| actuals.is_some()) else {
        // The caller already selected this external owner. A stopped family
        // proof must not repeat the type lookup under an exhausted session.
        return Some((
            external_type_boundary_outcome(owner),
            CallEvidence::default(),
        ));
    };
    let mut proof =
        ExactExternalCallProof::java_external_constructor(owner, "<init>", proved.parameter_count)
            .with_external_member_identity(Some(proved.identity))
            .with_source_jdk_artifact(selected.filter(|artifact| {
                proved
                    .jdk_artifact_sha256
                    .as_deref()
                    .is_some_and(|digest| artifact.contains_raw_sha256(digest))
            }));
    proof.fixed_array_invocation = proved.fixed_array_invocation;
    let canonical = format!("{owner}.<init>");
    let outcome =
        brokk_bifrost_analysis::analyzer::usages::get_definition::external_member_boundary_outcome(
            canonical.clone(),
            format!("`{canonical}` names an external Java constructor declaration"),
            Some(ResolvedReferenceSite {
                path: file.to_string(),
                text: canonical,
                range: node_range(node),
                focus_start_byte: type_node.start_byte(),
                focus_end_byte: type_node.end_byte(),
            }),
        );
    let evidence = CallEvidence::selected_external_call(
        Language::Java,
        proof,
        owner,
        "<init>",
        DefinitionResolutionAuthority::Incumbent,
    );
    Some((outcome, evidence))
}

/// Select the one declared external constructor that arity alone selects.
/// Argument conversions remain a separate obligation.
pub(crate) fn java_external_constructor(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> Option<(String, String, u32)> {
    let (type_node, type_name) = java_creation_type_name(node, source)?;
    match java_external_constructor_family(
        analyzer, token, java, session, file, source, node, type_node, &type_name, None,
    )? {
        JavaExternalConstructorFamily::Unique {
            owner,
            member,
            parameter_count,
        } => Some((owner, member, parameter_count)),
        JavaExternalConstructorFamily::Arity { .. }
        | JavaExternalConstructorFamily::Open { .. } => None,
    }
}

enum JavaExternalConstructorFamily {
    /// Exactly one declared fixed-arity constructor accepts the call's arity.
    Unique {
        owner: String,
        member: String,
        parameter_count: u32,
    },
    /// Several fixed-arity constructors accept the arity, or the creation
    /// names type arguments. Arity selects no declaration, but it proves the
    /// callee identity: a constructor is not inherited or overridden, so the
    /// call targets `owner.member` with exactly `parameter_count` formals.
    Arity {
        owner: String,
        member: String,
        parameter_count: u32,
    },
    /// A variadic constructor accepts the arity, so the formal count of the
    /// target is not proven.
    Open { owner: String, member: String },
}

/// The declared constructor family of an external created type, never an
/// inherited method with the same spelling.
#[allow(clippy::too_many_arguments)]
fn java_external_constructor_family(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    type_node: Node<'_>,
    type_name: &str,
    selected_owner: Option<&JvmExternalType>,
) -> Option<JavaExternalConstructorFamily> {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelCallableKey, SemanticModelSymbolKind,
    };
    // Qualified-inner construction needs an enclosing-instance contract.
    if !matches!(
        type_node.kind(),
        "type_identifier" | "scoped_type_identifier" | "generic_type"
    ) || node.child_by_field_name("type_arguments").is_some()
        || brokk_bifrost_jvm::java::graph_support::java_object_creation_enclosing_expression(
            node, type_node,
        )
        .is_some()
        || java_type_text_with_context(
            analyzer, token, java, session, file, source, type_name, type_node,
        )
        .is_some()
    {
        return None;
    }
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let owner = if let Some(owner) = selected_owner {
        owner.clone()
    } else {
        let parsed_name = JavaTypeName::from_normalized_spelling(type_name)?;
        let site = UseSite {
            token,
            source,
            node: type_node,
        };
        let TypeNameOutcome::Resolved(JavaTypeResolution::External(owner)) = session
            .query_optional_row(|| {
                Some(java_resolve_type_with_selected_jdk(
                    analyzer,
                    token,
                    java,
                    file,
                    &parsed_name,
                    Some(&site),
                    session,
                ))
            })?
        else {
            return None;
        };
        owner.into_type()
    };
    let arity = argument_list_arity(node);
    let crate::analyzer::jvm::external::JvmExternalDeclarationSource::SemanticPack {
        declaration_id,
        ..
    } = owner.source()
    else {
        return None;
    };
    let members = session.structured_query(|| overlay.members_of(declaration_id))?;
    if matches!(
        members.disposition,
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
    ) {
        return None;
    }
    let members = session.track_rows(members.records);
    // A variadic constructor of n formals accepts n - 1 or more arguments.
    let accepting = members
        .iter()
        .filter_map(|symbol| {
            let signature = symbol.structured_signature.as_ref()?;
            let variadic = signature
                .parameters
                .iter()
                .any(|parameter| parameter.variadic);
            let accepts = if variadic {
                arity + 1 >= signature.parameters.len()
            } else {
                arity == signature.parameters.len()
            };
            (symbol.language == "java"
                && symbol.kind == SemanticModelSymbolKind::Constructor
                && !symbol.has_receiver()
                && symbol.visibility
                    == brokk_bifrost_analysis::analyzer::semantic_model::Visibility::Public
                && accepts)
                .then_some((symbol, variadic))
        })
        .collect::<Vec<_>>();
    // Producers may name a constructor with its source name or the JVM
    // <init> member name. Kind and owner identity select the declaration;
    // its recorded name then supplies the shared callable key.
    let (selected, _) = *accepting.first()?;
    debug_assert!(
        accepting
            .iter()
            .all(|(symbol, _)| symbol.name == selected.name),
        "one producer names every constructor of {} alike: {accepting:?}",
        owner.fqn()
    );
    let open = JavaExternalConstructorFamily::Open {
        owner: owner.fqn().to_owned(),
        member: selected.name.clone(),
    };
    if accepting.iter().any(|(_, variadic)| *variadic) {
        return Some(open);
    }
    let arity = u32::try_from(arity).ok()?;
    let key = SemanticModelCallableKey::new("java", owner.fqn(), &selected.name, false, arity);
    if session
        .query_optional_row(|| overlay.callable_family_id_for_target(key))
        .is_none()
    {
        return Some(open);
    }
    let (owner, member) = (owner.fqn().to_owned(), selected.name.clone());
    // Explicit or diamond type arguments need substitution before a formal
    // shape can be published.
    Some(
        if accepting.len() > 1 || type_node.kind() == "generic_type" {
            JavaExternalConstructorFamily::Arity {
                owner,
                member,
                parameter_count: arity,
            }
        } else {
            JavaExternalConstructorFamily::Unique {
                owner,
                member,
                parameter_count: arity,
            }
        },
    )
}

/// The constructors of a workspace class that a creation's argument count
/// reaches. Selection reads arity only; argument conversions stay a separate
/// obligation of each consumer.
pub(crate) enum JavaConstructorSelection {
    /// The declared constructors that accept the call's arity.
    Declared(Vec<CodeUnit>),
    /// No constructor is declared, and the owner's implicit default or record
    /// canonical constructor accepts the call's arity.
    Implicit,
    /// An active Java semantic model supplies the constructor.
    Modeled,
    /// No declared, implicit or modeled constructor accepts the call's arity.
    NoneApplicable,
    /// The canonical constructor facts are absent or conflicting.
    Unavailable,
    /// The active Java semantic model's member list for the owner is open, so
    /// whether it supplies the constructor is undecided.
    ModelUnavailable,
}

pub(crate) fn java_constructor_selection(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    arity: Option<usize>,
) -> JavaConstructorSelection {
    let support: &dyn BoundedDefinitionLookup = session;
    let candidates = support
        .fqn(&format!("{}.{}", owner.fq_name(), owner.identifier()))
        .into_iter()
        .filter(|unit| {
            unit.is_function() && !unit.is_synthetic() && unit.source() == owner.source()
        })
        .collect::<Vec<_>>();
    let Some(context) = java.constructor_context(owner, candidates, arity) else {
        return JavaConstructorSelection::Unavailable;
    };
    let constructors =
        java_filter_candidates_by_arity(analyzer, session, context.constructors, arity);
    if !constructors.is_empty() {
        return JavaConstructorSelection::Declared(constructors);
    }
    let Some(modeled_constructor_exists) =
        java_modeled_constructor_exists(analyzer, session, owner, arity)
    else {
        return JavaConstructorSelection::ModelUnavailable;
    };
    if modeled_constructor_exists {
        JavaConstructorSelection::Modeled
    } else if context.owner_shape_accepts {
        JavaConstructorSelection::Implicit
    } else {
        JavaConstructorSelection::NoneApplicable
    }
}

fn java_constructor_outcome(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: CodeUnit,
    arity: Option<usize>,
) -> DefinitionLookupOutcome {
    match java_constructor_selection(analyzer, java, session, &owner, arity) {
        JavaConstructorSelection::Declared(constructors) => candidates_outcome(constructors),
        JavaConstructorSelection::Implicit => candidates_outcome(vec![owner]),
        JavaConstructorSelection::Modeled => no_definition(
            "modeled_java_constructor",
            format!(
                "`{}.{}` is supplied by an active Java semantic model",
                owner.fq_name(),
                owner.identifier()
            ),
        ),
        JavaConstructorSelection::NoneApplicable => no_definition(
            "no_applicable_java_constructor",
            format!(
                "`{}` has no indexed constructor matching this call",
                owner.fq_name()
            ),
        ),
        JavaConstructorSelection::Unavailable => diagnostic_outcome(
            DefinitionLookupStatus::Unavailable,
            "unavailable_java_constructor_facts",
            format!(
                "canonical constructor metadata for `{}` is absent or conflicting",
                owner.fq_name()
            ),
        ),
        JavaConstructorSelection::ModelUnavailable => diagnostic_outcome(
            DefinitionLookupStatus::Unavailable,
            "unavailable_java_constructor_model",
            format!(
                "active constructor model for `{}` is incomplete",
                owner.fq_name()
            ),
        ),
    }
}

pub(crate) fn java_modeled_constructor_exists(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    arity: Option<usize>,
) -> Option<bool> {
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return Some(false);
    };
    let members = session.structured_query(|| overlay.members_of(&owner.fq_name()))?;
    if matches!(
        members.disposition,
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
    ) {
        return None;
    }
    Some(session.track_rows(members.records)
        .into_iter()
        .any(|symbol| {
            symbol.language == "java"
                && symbol.kind
                    == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Constructor
                && symbol.name == owner.identifier()
                && arity.is_none_or(|arity| {
                    symbol
                        .structured_signature
                        .as_ref()
                        .is_some_and(|signature| signature.parameters.len() == arity)
                })
        }))
}

fn java_enclosing_object_creation<'tree>(
    session: &JavaResolutionSession<'_>,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if !session.charge_scope_step() {
            return None;
        }
        if matches!(
            parent.kind(),
            "type_identifier" | "scoped_type_identifier" | "generic_type"
        ) {
            current = parent;
            continue;
        }
        if parent.kind() == "object_creation_expression"
            && parent.child_by_field_name("type") == Some(current)
        {
            return Some(parent);
        }
        return None;
    }
    None
}

fn java_object_creation_focus_is_terminal_type(
    session: &JavaResolutionSession<'_>,
    creation: Node<'_>,
    focus: Node<'_>,
) -> bool {
    let Some(mut terminal) = creation.child_by_field_name("type") else {
        return false;
    };
    loop {
        let next = match terminal.kind() {
            "scoped_type_identifier" => {
                let mut cursor = terminal.walk();
                let mut last = None;
                for child in terminal.named_children(&mut cursor) {
                    if !session.charge_scope_step() {
                        return false;
                    }
                    if !matches!(child.kind(), "annotation" | "marker_annotation") {
                        last = Some(child);
                    }
                }
                last
            }
            "generic_type" => {
                let mut cursor = terminal.walk();
                let mut found = None;
                for child in terminal.named_children(&mut cursor) {
                    if !session.charge_scope_step() {
                        return false;
                    }
                    if child.kind() != "type_arguments" {
                        found = Some(child);
                        break;
                    }
                }
                found
            }
            "annotated_type" => {
                let mut cursor = terminal.walk();
                let mut found = None;
                for child in terminal.named_children(&mut cursor) {
                    if !session.charge_scope_step() {
                        return false;
                    }
                    if !matches!(child.kind(), "annotation" | "marker_annotation") {
                        found = Some(child);
                        break;
                    }
                }
                found
            }
            _ => None,
        };
        let Some(next) = next else {
            break;
        };
        terminal = next;
    }
    node_contains_focus(terminal, focus)
}

/// One Java method invocation whose argument expressions may refine overload
/// selection. A caller passes it only when the candidate set it asks about is
/// every method named at the site that Java overload resolution would
/// consider; see [`java_overload_set_is_complete`].
#[derive(Clone, Copy)]
struct JavaCallSite<'source, 'tree> {
    file: &'source ProjectFile,
    source: &'source str,
    arguments: Option<&'source [Node<'tree>]>,
    has_explicit_type_arguments: bool,
    interface_static_qualifier: bool,
    lexical_owner: bool,
    remaining: usize,
}

/// The one Java applicability check (#1478 M3).
///
/// Every Java seam that discriminates overloads calls this, and it returns both
/// halves of the answer in one value: the candidates the resolver binds
/// (`winners`) and the per-candidate verdict with its typed rejection reason
/// (`verdicts`). Before this factoring the same check ran twice in spirit --
/// once as a `filter` that produced the binding and once as a trace loop that
/// re-derived who had lost -- and only the survivors escaped. There is now one
/// computation, so the rows a policy reads and the declaration the resolver
/// bound cannot drift apart.
// Argument ranking needs a complete set of accessible declarations. Prove
// only public owner chains or a call inside the same top-level declaration.
fn java_candidate_access_proven(
    analyzer: &dyn IAnalyzer,
    candidate: &CodeUnit,
    site: JavaCallSite<'_, '_>,
    parsed: &mut HashMap<ProjectFile, Option<(String, tree_sitter::Tree)>>,
) -> bool {
    fn top_level(mut node: Node<'_>) -> Option<Node<'_>> {
        loop {
            let parent = node.parent()?;
            if parent.kind() == "program" {
                return Some(node);
            }
            node = parent;
        }
    }
    let Some((source, tree)) = parsed
        .entry(candidate.source().clone())
        .or_insert_with(|| {
            crate::analyzer::java::parse_declaring_file(analyzer, candidate.source())
        })
        .as_ref()
    else {
        return false;
    };
    let ranges = analyzer.ranges_of(candidate);
    let [range] = ranges.as_slice() else {
        return false;
    };
    let Some(mut method) = tree
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)
    else {
        return false;
    };
    while !matches!(
        method.kind(),
        "method_declaration" | "constructor_declaration" | "compact_constructor_declaration"
    ) {
        let Some(parent) = method.parent() else {
            return false;
        };
        method = parent;
    }
    if method.has_error()
        || method.is_missing()
        || method
            .child_by_field_name("name")
            .is_none_or(|name| java_node_text(name, source) != candidate.identifier())
    {
        return false;
    }
    if candidate.source() == site.file
        && let Some(actual) = site.arguments.and_then(|args| args.first())
        && let (Some(left), Some(right)) = (top_level(method), top_level(*actual))
        && left.start_byte() == right.start_byte()
        && left.end_byte() == right.end_byte()
    {
        return true;
    }
    if !brokk_bifrost_jvm::java::declarations::java_modifier_keywords(method)
        .any(|modifier| modifier == "public")
    {
        return false;
    }
    let mut current = method.parent();
    let mut owner = false;
    while let Some(node) = current {
        if matches!(
            node.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ) {
            owner = true;
            if node.has_error()
                || !brokk_bifrost_jvm::java::declarations::java_modifier_keywords(node)
                    .any(|modifier| modifier == "public")
            {
                return false;
            }
        }
        current = node.parent();
    }
    owner
}

fn java_candidate_applicability(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    candidates: &[CodeUnit],
    arity: Option<usize>,
    call_site: Option<JavaCallSite<'_, '_>>,
) -> ApplicabilityOutcome {
    let arity_result = arity_applicability(candidates, arity, |unit| {
        java_declared_arity(analyzer, Some(session), unit)
    });
    if arity_result.winners.len() < 2 {
        return arity_result;
    }
    let Some(site) = call_site else {
        return arity_result;
    };
    if let Some(strict) =
        java_strict_primitive_applicability(analyzer, session, &arity_result.winners, site)
    {
        return arity_result.then(strict);
    }
    if site.arguments.is_none() {
        return arity_result;
    }
    let mut parsed = HashMap::default();
    if arity_result.winners.iter().any(|candidate| {
        java_declared_arity(analyzer, Some(session), candidate)
            .is_none_or(|arity| arity.is_repeated())
    }) {
        return arity_result;
    }
    if !arity_result
        .winners
        .iter()
        .all(|candidate| java_candidate_access_proven(analyzer, candidate, site, &mut parsed))
    {
        return arity_result;
    }
    match java_source_reference_applicability(
        analyzer,
        session,
        &arity_result.winners,
        site,
        &mut parsed,
    ) {
        Some(result) => arity_result.then(result),
        None => arity_result,
    }
}

/// Java's first overload phase for a call whose every argument is a primitive
/// expression (JLS 15.12.2.2 and 15.12.2.5).
///
/// A primitive formal that the actual cannot reach by identity or widening
/// rejects the candidate in every phase, because narrowing is never an
/// invocation conversion. A reference formal needs boxing, so that candidate
/// loses to any candidate applicable by strict invocation. Among strict
/// candidates the most specific one wins, where primitive subtyping is
/// exactly widening (JLS 4.10.1). An unreadable formal list keeps its
/// candidate undecided, and then no specificity pruning happens, because the
/// undecided candidate could be the most specific one. `None` means an actual
/// is not a readable primitive expression and the arity answer stands.
fn java_strict_primitive_applicability(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    candidates: &[CodeUnit],
    call_site: JavaCallSite<'_, '_>,
) -> Option<ApplicabilityOutcome> {
    use crate::analyzer::java::JavaFormalShape;

    use brokk_bifrost_jvm::java::primitives::primitive_converts;

    let actuals = call_site
        .arguments?
        .iter()
        .copied()
        .map(|node| {
            crate::analyzer::java::primitive_actual_type(
                analyzer,
                call_site.file,
                node,
                call_site.source,
                call_site.remaining,
                &session.type_names,
            )
        })
        .collect::<Option<Vec<_>>>()?;

    let mut parsed = HashMap::default();
    let mut verdicts = Vec::with_capacity(candidates.len());
    let mut strict = Vec::new();
    let mut boxing = Vec::new();
    let mut undecided = false;
    for candidate in candidates {
        let file = candidate.source();
        let declaring = parsed
            .entry(file.clone())
            .or_insert_with(|| crate::analyzer::java::parse_declaring_file(analyzer, file));
        let shapes = declaring.as_ref().and_then(|(source, tree)| {
            crate::analyzer::java::formal_shapes(analyzer, candidate, tree.root_node(), source)
        });
        let Some(shapes) = shapes.filter(|shapes| shapes.len() == actuals.len()) else {
            undecided = true;
            verdicts.push(CandidateApplicability::unknown(candidate.clone()));
            continue;
        };
        let mismatched = actuals.iter().zip(&shapes).any(|(&actual, shape)| {
            matches!(shape, JavaFormalShape::Primitive(formal) if !primitive_converts(actual, *formal))
        });
        if mismatched {
            verdicts.push(CandidateApplicability::inapplicable(
                candidate.clone(),
                CallableRejectionReason::PrimitiveTypeMismatch,
            ));
            continue;
        }
        let primitives = shapes
            .iter()
            .map(|shape| match shape {
                JavaFormalShape::Primitive(formal) => Some(*formal),
                JavaFormalShape::Reference => None,
            })
            .collect::<Option<Vec<_>>>();
        match primitives {
            Some(formals) => {
                strict.push((verdicts.len(), formals));
                verdicts.push(CandidateApplicability::applicable(candidate.clone()));
            }
            // Boxing belongs to a later phase, which is reached only when no
            // candidate applies by strict invocation.
            None => {
                boxing.push(verdicts.len());
                verdicts.push(CandidateApplicability::unknown(candidate.clone()));
            }
        }
    }
    if !strict.is_empty() {
        for index in boxing {
            verdicts[index].verdict = ApplicabilityVerdict::Inapplicable;
            verdicts[index].reason = Some(CallableRejectionReason::RequiresBoxing);
        }
    }
    if !undecided {
        for (index, formals) in &strict {
            let dominated = strict.iter().any(|(other, other_formals)| {
                other != index
                    && other_formals != formals
                    && other_formals
                        .iter()
                        .zip(formals)
                        .all(|(&narrow, &wide)| primitive_converts(narrow, wide))
            });
            if dominated {
                verdicts[*index].verdict = ApplicabilityVerdict::Inapplicable;
                verdicts[*index].reason =
                    Some(CallableRejectionReason::LessSpecificPrimitiveOverload);
            }
        }
    }
    Some(ApplicabilityOutcome::from_verdicts(verdicts))
}

/// Select a complete source family when its actuals and formals are structured.
fn java_source_reference_applicability(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    candidates: &[CodeUnit],
    call_site: JavaCallSite<'_, '_>,
    parsed: &mut HashMap<ProjectFile, Option<(String, tree_sitter::Tree)>>,
) -> Option<ApplicabilityOutcome> {
    use crate::analyzer::java::invocation::{
        JavaExternalApplicability, JavaExternalInvocationFailure, JavaExternalSignature,
        JavaInvocationActual, JavaInvocationOracle, has_unproven_nested_arguments,
        select_java_invocation_with_cancel, shared_ground_formals,
    };
    use crate::analyzer::jvm::external::{ExternalInvocationOracle, JavaExternalConversion};
    use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
    use brokk_bifrost_semantic::analyzer::semantic::call_conversion::ConversionUnknown;

    if call_site.has_explicit_type_arguments {
        return None;
    }
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let selected = java
        .selected_jdk_identity_for_file(analyzer, call_site.file)
        .or_else(|| java.unique_default_jdk_identity());
    let query_scope = AnalyzerQueryScope::new(analyzer);
    let snapshot = analyzer.active_semantic_model_snapshot();
    let surface = session
        .query_external_optional(|| {
            match selected.as_ref() {
                Some(digest) => java.external_declarations_for_jdk_identity(packs, digest),
                None => java.external_declarations(packs),
            }
            .map(Some)
        })?
        .with_active_models(
            snapshot
                .as_ref()
                .map(|snapshot| std::sync::Arc::clone(snapshot.active_models())),
        );
    fn contains_workspace_type(ty: &TypeRef) -> bool {
        let mut pending = vec![ty];
        while let Some(current) = pending.pop() {
            match current {
                TypeRef::Declared { .. } => return true,
                TypeRef::Named { arguments, .. } => pending.extend(arguments),
                TypeRef::Array { element } => pending.push(element),
                _ => {}
            }
        }
        false
    }
    fn workspace_dependent(left: &TypeRef, right: &TypeRef) -> bool {
        matches!(left, TypeRef::Declared { .. } | TypeRef::Array { .. })
            && contains_workspace_type(left)
            || matches!(right, TypeRef::Declared { .. } | TypeRef::Array { .. })
                && contains_workspace_type(right)
            || matches!(right, TypeRef::Named { arguments, .. } if !arguments.is_empty())
                && (contains_workspace_type(left) || contains_workspace_type(right))
    }
    struct SourceOracle<'a, 'b> {
        base: ExternalInvocationOracle<'a, 'b>,
        analyzer: &'a dyn IAnalyzer,
        java: &'a JavaAnalyzer,
        session: &'a JavaResolutionSession<'a>,
        token: QueryToken<'a>,
        workspace: HashMap<String, CodeUnit>,
        recorder: crate::analyzer::jvm::external::QueryGapRecorder<'a>,
        access_package: String,
        cancellation: Option<CancellationToken>,
        closures: std::cell::RefCell<
            HashMap<String, Option<crate::analyzer::jvm::external::CertifiedConversionGraph>>,
        >,
    }
    impl SourceOracle<'_, '_> {
        fn closure_excludes(&self, source: &str, target: &str) -> Option<bool> {
            let surface = self.base.0?;
            let mut closures = self.closures.borrow_mut();
            let graph = closures.entry(source.to_owned()).or_insert_with(|| {
                surface.certify_external_source_closure(
                    &self.recorder,
                    &self.access_package,
                    source,
                    self.cancellation.as_ref(),
                )
            });
            graph.as_ref()?.excludes_workspace_name(target)
        }

        fn workspace_relation(&self, start: &CodeUnit, target: &TypeRef) -> Option<bool> {
            if matches!(target, TypeRef::Named { name, arguments, .. } if name == "java.lang.Object" && arguments.is_empty())
            {
                return Some(true);
            }
            let target_name = match target {
                TypeRef::Declared { id, .. } => self.workspace.get(id)?.fq_name(),
                TypeRef::Named { name, .. } => name.clone(),
                _ => return None,
            };
            if target_name == "java.lang.Object" {
                return None;
            }
            let mut pending = VecDeque::from([start.clone()]);
            let mut seen = HashSet::default();
            while let Some(unit) = pending.pop_front() {
                if !self.session.observe_cancellation() {
                    return None;
                }
                if !seen.insert(unit.clone()) {
                    continue;
                }
                if let TypeRef::Declared { id, .. } = target
                    && unit.declaration_id().as_str() == id
                {
                    return Some(true);
                }
                // Enums, records and synthetic types have implicit parents that
                // raw_supertypes_of does not necessarily enumerate.
                let (source, tree) =
                    crate::analyzer::java::parse_declaring_file(self.analyzer, unit.source())?;
                let ranges = self.analyzer.ranges_of(&unit);
                let [range] = ranges.as_slice() else {
                    return None;
                };
                let mut node = tree
                    .root_node()
                    .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
                while !matches!(
                    node.kind(),
                    "class_declaration"
                        | "interface_declaration"
                        | "record_declaration"
                        | "enum_declaration"
                ) {
                    node = node.parent()?;
                }
                if !matches!(node.kind(), "class_declaration" | "interface_declaration")
                    || node.has_error()
                    || node.is_missing()
                {
                    return None;
                }
                let name = node.child_by_field_name("name")?;
                if java_node_text(name, &source) != unit.identifier() {
                    return None;
                }
                let mut roots = Vec::new();
                if let Some(superclass) = node.child_by_field_name("superclass") {
                    roots.push(superclass);
                }
                if let Some(interfaces) = node.child_by_field_name("interfaces") {
                    roots.push(interfaces);
                }
                let mut cursor = node.walk();
                roots.extend(
                    node.named_children(&mut cursor)
                        .filter(|child| child.kind() == "extends_interfaces"),
                );
                let mut type_nodes = Vec::new();
                while let Some(current) = roots.pop() {
                    if current.has_error() || current.is_missing() {
                        return None;
                    }
                    match current.kind() {
                        "type_identifier" | "scoped_type_identifier" | "generic_type" => {
                            type_nodes.push(current)
                        }
                        "superclass" | "super_interfaces" | "extends_interfaces" | "type_list" => {
                            let mut cursor = current.walk();
                            roots.extend(current.named_children(&mut cursor));
                        }
                        _ => return None,
                    }
                }
                self.session
                    .observe_peer_supertypes(self.analyzer, self.token, self.java, &unit);
                if self.java.raw_supertypes_of(&unit).len() != type_nodes.len() {
                    return None;
                }
                for type_node in type_nodes {
                    let resolved = java_resolve_supertype_node(
                        self.analyzer,
                        self.token,
                        self.java,
                        &unit,
                        &source,
                        type_node,
                        self.session,
                    )?;
                    match resolved {
                        JavaTypeResolution::Source(parent) => pending.push_back(parent),
                        JavaTypeResolution::External(hit) => {
                            let external = hit.into_type();
                            if let TypeRef::Named { name, .. } = target
                                && self.base.0?.get(&self.recorder, name).as_ref()
                                    == Some(&external)
                            {
                                return Some(true);
                            }
                            if self.closure_excludes(external.fqn(), &target_name) != Some(false) {
                                return None;
                            }
                        }
                    }
                }
            }
            Some(false)
        }

        fn final_workspace_class(&self, unit: &CodeUnit) -> Option<bool> {
            let (source, tree) =
                crate::analyzer::java::parse_declaring_file(self.analyzer, unit.source())?;
            let ranges = self.analyzer.ranges_of(unit);
            let [range] = ranges.as_slice() else {
                return None;
            };
            let mut node = tree
                .root_node()
                .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
            while !matches!(
                node.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "record_declaration"
                    | "enum_declaration"
            ) {
                node = node.parent()?;
            }
            if node.kind() != "class_declaration" || node.has_error() || node.is_missing() {
                return None;
            }
            if java_node_text(node.child_by_field_name("name")?, &source) != unit.identifier() {
                return None;
            }
            Some(
                brokk_bifrost_jvm::java::declarations::java_modifier_keywords(node)
                    .any(|modifier| modifier == "final"),
            )
        }

        fn disjoint(&self, left: &TypeRef, right: &TypeRef) -> Option<bool> {
            let surface = self.base.0?;
            if let TypeRef::Declared { id, .. } = right
                && let Some(target) = self.workspace.get(id)
                && self.final_workspace_class(target) == Some(true)
            {
                let distinct = match left {
                    TypeRef::Named { name, .. }
                        if name != "<null>" && name != &target.fq_name() =>
                    {
                        surface.get(&self.recorder, name).is_some()
                    }
                    TypeRef::Declared { id, .. } => self.workspace.get(id).is_some_and(|unit| {
                        unit.declaration_id() != target.declaration_id()
                            && unit.fq_name() != target.fq_name()
                    }),
                    _ => false,
                };
                if distinct {
                    return Some(false);
                }
            }
            if let TypeRef::Named { name: target, .. } = right {
                let different = match left {
                    TypeRef::Named { name, .. } if name != "<null>" && name != target => {
                        surface.get(&self.recorder, name).is_some()
                    }
                    TypeRef::Declared { id, .. } => self
                        .workspace
                        .get(id)
                        .is_some_and(|unit| unit.fq_name() != *target),
                    _ => false,
                };
                if different && surface.proven_final_external_class(&self.recorder, target) {
                    return Some(false);
                }
            }
            if let TypeRef::Declared { id, .. } = left
                && let Some(unit) = self.workspace.get(id)
            {
                return self.workspace_relation(unit, right);
            }
            let source = match left {
                TypeRef::Named { name, .. }
                    if name != "<null>"
                        && brokk_bifrost_jvm::java::primitives::primitive_for_name(name)
                            .is_none() =>
                {
                    Some(name.as_str())
                }
                _ => None,
            };
            let workspace_formal = match right {
                TypeRef::Declared { id, .. } => self.workspace.get(id),
                _ => None,
            };
            if let (Some(source), Some(target)) = (source, workspace_formal) {
                return self.closure_excludes(source, &target.fq_name());
            }
            None
        }
    }
    impl JavaInvocationOracle for SourceOracle<'_, '_> {
        fn conversion(
            &self,
            actual: &JavaInvocationActual<'_>,
            formal: &TypeRef,
        ) -> JavaExternalConversion {
            match self.disjoint(actual.ty, formal) {
                Some(false) => return JavaExternalConversion::Inapplicable,
                Some(true) if !matches!(formal, TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } if !arguments.is_empty()) =>
                {
                    return JavaExternalConversion::Strict;
                }
                Some(true) if self.base.same(actual.ty, formal) => {
                    return JavaExternalConversion::Strict;
                }
                Some(true) => {
                    return JavaExternalConversion::Unknown(ConversionUnknown::GenericSubstitution);
                }
                None => {}
            }
            if matches!(actual.ty, TypeRef::Named { name, .. } if name == "<null>") {
                return self.base.conversion(actual, formal);
            }
            if workspace_dependent(actual.ty, formal) && !self.base.same(actual.ty, formal) {
                return JavaExternalConversion::Unknown(ConversionUnknown::IncompleteHierarchy);
            }
            self.base.conversion(actual, formal)
        }
        fn same(&self, left: &TypeRef, right: &TypeRef) -> bool {
            !has_unproven_nested_arguments(left)
                && !has_unproven_nested_arguments(right)
                && self.base.same(left, right)
        }
        fn reference_subtype(&self, left: &TypeRef, right: &TypeRef) -> Option<bool> {
            let nominal = self.disjoint(left, right);
            if nominal == Some(false) {
                return Some(false);
            }
            if has_unproven_nested_arguments(left) || has_unproven_nested_arguments(right) {
                return None;
            }
            if nominal == Some(true)
                && matches!(right, TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } if !arguments.is_empty())
                && !self.base.same(left, right)
            {
                return None;
            }
            if nominal == Some(true) {
                return Some(true);
            }
            if workspace_dependent(left, right) {
                return self.base.same(left, right).then_some(true);
            }
            self.base.reference_subtype(left, right)
        }
        fn unbounded_method_variable(
            &self,
            signature: &JavaExternalSignature<'_>,
            name: &str,
        ) -> bool {
            signature
                .unbounded_method_variables
                .iter()
                .any(|variable| variable == name)
        }
    }
    let actuals = call_site
        .arguments?
        .iter()
        .map(|node| {
            if let Some(p) =
                crate::analyzer::java::primitive_actual_type_from_syntax(*node, call_site.source)
            {
                return Some(
                    crate::analyzer::java::invocation::JavaTypedActual::from_type_ref(
                        crate::analyzer::java::primitive_type_ref(p),
                    ),
                );
            }
            // Reference literals and lexical identifiers do not recurse into
            // call selection; other expressions keep the family open.
            if !matches!(
                node.kind(),
                "identifier" | "string_literal" | "text_block" | "null_literal" | "class_literal"
            ) {
                return None;
            }
            crate::analyzer::java::legacy_static_argument_with_provenance(
                analyzer,
                call_site.file,
                *node,
                call_site.source,
                &session.type_names,
            )
        })
        .collect::<Option<Vec<_>>>()?;
    let views: Vec<_> = actuals.iter().map(|actual| actual.view()).collect();
    let mut owned_formals = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let (source, tree) = parsed
            .entry(candidate.source().clone())
            .or_insert_with(|| {
                crate::analyzer::java::parse_declaring_file(analyzer, candidate.source())
            })
            .as_ref()?;
        owned_formals.push(crate::analyzer::java::source_invocation_formals(
            analyzer,
            candidate,
            tree.root_node(),
            source,
            &session.type_names,
        )?);
    }
    // Phase-specific rejection evidence for expanded source varargs is not
    // yet available from this adapter, so keep the family open.
    if owned_formals
        .iter()
        .any(|formal| formal.variadic || formal.parameters.len() != views.len())
    {
        return None;
    }
    let mut workspace = HashMap::default();
    for unit in actuals
        .iter()
        .flat_map(|actual| &actual.workspace_types)
        .chain(
            owned_formals
                .iter()
                .flat_map(|formal| &formal.workspace_types),
        )
    {
        let id = unit.declaration_id().as_str().to_owned();
        if workspace.get(&id).is_some_and(|existing| existing != unit) {
            return None;
        }
        workspace.insert(id, unit.clone());
    }
    let oracle = SourceOracle {
        base: ExternalInvocationOracle(Some(&surface)),
        analyzer,
        java,
        session,
        token: query_scope.token(),
        workspace,
        recorder: crate::analyzer::jvm::external::QueryGapRecorder::new(java),
        access_package: java.package_name_of(call_site.file).unwrap_or_default(),
        cancellation: java.active_query_cancellation(),
        closures: std::cell::RefCell::new(HashMap::default()),
    };
    let signatures: Vec<_> = owned_formals
        .iter()
        .map(|formals| JavaExternalSignature {
            parameters: &formals.parameters,
            variadic: formals.variadic,
            has_type_parameters: !formals.method_type_parameters.is_empty(),
            unbounded_method_variables: &formals.unbounded_method_variables,
        })
        .collect();
    let result = select_java_invocation_with_cancel(&views, &signatures, &oracle, &mut || {
        analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
    });
    let (winners, phase) = match result {
        Ok((index, phase)) => (vec![index], phase),
        Err(failure) if failure.cause == JavaExternalInvocationFailure::Ambiguous => {
            (failure.maximal, failure.phase?)
        }
        Err(failure) if failure.cause == JavaExternalInvocationFailure::NoApplicable => {
            return Some(ApplicabilityOutcome::from_verdicts(
                candidates
                    .iter()
                    .cloned()
                    .map(|candidate| {
                        CandidateApplicability::inapplicable(
                            candidate,
                            CallableRejectionReason::ArgumentTypeMismatch,
                        )
                    })
                    .collect(),
            ));
        }
        Err(_) => return None,
    };
    let shared_ground = shared_ground_formals(&signatures, phase, views.len());
    let mut verdicts = Vec::with_capacity(candidates.len());
    for (index, (candidate, signature)) in candidates.iter().zip(&signatures).enumerate() {
        if winners.contains(&index) {
            verdicts.push(CandidateApplicability::applicable(candidate.clone()));
            continue;
        }
        let applicability = signature.applicability_with_shared(
            &views,
            phase,
            &oracle,
            &mut || {
                analyzer
                    .active_query_cancellation()
                    .is_some_and(|token| token.is_cancelled())
            },
            &shared_ground,
        );
        let reason = match applicability {
            JavaExternalApplicability::Applicable => CallableRejectionReason::LessSpecificOverload,
            JavaExternalApplicability::Inapplicable => {
                let conversions = views
                    .iter()
                    .zip(signature.parameters)
                    .map(|(actual, formal)| oracle.conversion(actual, formal))
                    .collect::<Vec<_>>();
                if conversions
                    .iter()
                    .any(|conversion| matches!(conversion, JavaExternalConversion::Inapplicable))
                {
                    CallableRejectionReason::ArgumentTypeMismatch
                } else if conversions
                    .iter()
                    .any(|conversion| matches!(conversion, JavaExternalConversion::Loose))
                {
                    CallableRejectionReason::RequiresBoxing
                } else {
                    return None;
                }
            }
            JavaExternalApplicability::Unknown => return None,
        };
        verdicts.push(CandidateApplicability::inapplicable(
            candidate.clone(),
            reason,
        ));
    }
    Some(ApplicabilityOutcome::from_verdicts(verdicts))
}

/// The parameter list a Java callable declares, when every canonical metadata
/// alternative agrees. A missing or conflicting alternative stays unknown so
/// applicability cannot turn an unavailable read into a false rejection.
fn java_declared_arity(
    analyzer: &dyn IAnalyzer,
    session: Option<&JavaResolutionSession<'_>>,
    unit: &CodeUnit,
) -> Option<brokk_bifrost_core::analyzer::model::CallableArity> {
    let alternatives = java_signature_metadata(analyzer, session, unit);
    let metadata = alternatives.first()?;
    let arity = metadata.callable_arity()?;
    alternatives
        .iter()
        .all(|alternative| alternative.callable_arity() == Some(arity))
        .then_some(arity)
}

/// Narrow `candidates` to the overloads that accept the call, binding nothing
/// when none does.
///
/// An earlier form of this filter kept the whole candidate set when no overload
/// accepted the call. `e9033e203` removed that fallback so a constructor a
/// semantic model supplies -- a Lombok `@NoArgsConstructor`, for example -- can
/// be reported instead of an authored constructor the call cannot reach, and the
/// same answer is what #1478's rule contract states: zero applicable candidates
/// stay unresolved. Every refused candidate therefore becomes a rejected
/// applicability row carrying its typed reason, and the site's selection summary
/// reports `unresolved` rather than a bound set nobody accepted.
fn java_filter_candidates_by_arity(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    candidates: Vec<CodeUnit>,
    arity: Option<usize>,
) -> Vec<CodeUnit> {
    if arity.is_none() {
        return candidates;
    }
    let applicability = java_candidate_applicability(analyzer, session, &candidates, arity, None);
    java_record_callable_applicability(&applicability, &applicability.winners);
    applicability.winners
}

/// Emit the callable-applicability trace for a seam with no member walk behind
/// it, such as a constructor call or a static import.
///
/// A refused candidate the seam did **not** bind becomes a rejected row
/// carrying its typed reason; a candidate the seam bound gets its verdict
/// staged for the outcome constructor. Since `e9033e203` removed the
/// no-accept fallback, every Java seam binds `ApplicabilityOutcome::winners`
/// or nothing, so a bound candidate is never `inapplicable`: a site no overload
/// accepts binds nothing, and its rows are the rejected ones. The one bound
/// verdict that is not `applicable` is `unknown`, which the static-import seam
/// stages when the call's argument count is unreadable and no candidate was
/// measured at all.
fn java_record_callable_applicability(applicability: &ApplicabilityOutcome, bound: &[CodeUnit]) {
    if !trace::recording() {
        return;
    }
    for verdict in &applicability.verdicts {
        if verdict.verdict != ApplicabilityVerdict::Inapplicable
            || bound.contains(&verdict.candidate)
        {
            continue;
        }
        trace::record(
            trace::TraceCandidate::rejected(
                trace::TraceCandidateRef::Unit(verdict.candidate.clone()),
                None,
                RejectionReason::CallableApplicabilityDeferred,
            )
            .with_callable(trace::CallableApplicabilityRecord {
                verdict: verdict.verdict,
                reason: verdict.reason,
            }),
        );
    }
    trace::stage_callable_context(
        applicability
            .verdicts
            .iter()
            .filter(|verdict| bound.contains(&verdict.candidate))
            .map(|verdict| {
                (
                    verdict.candidate.fq_name(),
                    trace::CallableApplicabilityRecord {
                        verdict: verdict.verdict,
                        reason: verdict.reason,
                    },
                )
            })
            .collect(),
    );
}

fn java_signature_metadata(
    analyzer: &dyn IAnalyzer,
    session: Option<&JavaResolutionSession<'_>>,
    unit: &CodeUnit,
) -> Vec<brokk_bifrost_core::analyzer::model::SignatureMetadata> {
    match session {
        Some(session) => session.signature_metadata(analyzer, unit),
        None => analyzer.signature_metadata(unit),
    }
}

fn java_method_reference_receiver_contains_focus(reference: Node<'_>, focus: Node<'_>) -> bool {
    java_method_reference_receiver_node(reference)
        .is_some_and(|receiver| node_contains_focus(receiver, focus))
}

fn resolve_java_field_access(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let support: &dyn BoundedDefinitionLookup = session;
    let Some(field_node) = node.child_by_field_name("field") else {
        return no_definition("no_field_name", "Java field access has no field name");
    };
    let field = java_node_text(field_node, source);
    let Some(object) = node.child_by_field_name("object") else {
        return no_definition("no_field_receiver", "Java field access has no receiver");
    };
    if let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) {
        match java_type_qualifier(analyzer, token, java, session, file, source, root, object) {
            JavaTypeQualifier::Incomplete(blame) => return java_hierarchy_unavailable(&blame),
            JavaTypeQualifier::Blocked => {
                return no_definition(
                    "unsupported_java_receiver",
                    format!("receiver for Java field `{field}` is not resolved"),
                );
            }
            JavaTypeQualifier::Resolved(_) | JavaTypeQualifier::Unbound => {}
        }
    }
    let owner = match java_receiver_types(analyzer, token, session, file, source, root, object) {
        Ok(types) => types,
        Err(refusal) => return *refusal,
    };
    if !owner.is_empty() {
        let mut nested_types = Vec::new();
        let site_enclosing = session.enclosing_units(analyzer, file, node.start_byte());
        for candidate in &owner {
            let qualified_name = format!("{}.{}", candidate.unit.fq_name(), field);
            let members = support.fqn(&qualified_name);
            if members.iter().any(CodeUnit::is_field) {
                nested_types.clear();
                break;
            }
            let direct_classes = members
                .into_iter()
                .filter(CodeUnit::is_class)
                .collect::<Vec<_>>();
            if !direct_classes.is_empty() {
                nested_types.extend(direct_classes);
            } else if java_field_access_is_selector_receiver(node)
                && let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer)
            {
                let env = SessionMemberTypeEnv::new(analyzer, java, session, token);
                match resolve_accessible_member_types_of_owner(
                    &env,
                    &candidate.unit,
                    field,
                    file,
                    &site_enclosing,
                ) {
                    MemberTypeStep::Resolved(unit) => nested_types.push(unit),
                    MemberTypeStep::Ambiguous(units) => nested_types.extend(units),
                    MemberTypeStep::AmbiguousResolutions(resolutions) => {
                        return ambiguous_external_type_outcome(field, resolutions);
                    }
                    MemberTypeStep::Incomplete(blame) => {
                        return java_hierarchy_unavailable(&blame);
                    }
                    MemberTypeStep::ResolvedExternal(_) | MemberTypeStep::Missing => {}
                }
            }
        }
        if !nested_types.is_empty() && java_field_access_is_selector_receiver(node) {
            return candidates_outcome(nested_types);
        }
        return java_super_member_access_outcome(
            analyzer,
            session,
            file,
            object,
            java_member_candidates_across(
                analyzer,
                token,
                session,
                &owner,
                field,
                JavaMemberLookupKind::Field,
                None,
                None,
            ),
        );
    }
    java_unresolved_receiver_outcome(
        analyzer,
        token,
        session,
        file,
        source,
        root,
        node,
        object,
        field_node,
        field,
        format!("receiver for Java field `{field}` is not resolved"),
        None,
    )
    .0
}

/// What a member reference reports when its receiver is not a type this
/// workspace indexes.
///
/// A receiver whose written spelling resolves to an *external* type, on which
/// the external declaration surface declares `member`, is a reference the
/// workspace cannot index rather than one nothing declares. That is the import
/// boundary the resolver actually crossed, and reporting it is what lets the
/// trace name the external declaration the reference landed on (#1900).
/// Anything else keeps the plain unresolved-receiver miss, so a receiver of
/// unknown type and a member no surface declares are both unchanged.
///
/// A receiver typed by a type parameter whose written bound is imported from
/// outside the workspace is the same kind of claim, made one step earlier: the
/// member surface is on the far side of that import, so the report names the
/// bound the walk stopped at instead of claiming nothing declares the member
/// (#2048).
///
/// A receiver typed by an instance *variable* hides the same boundary behind
/// the variable name. Workspace receiver typing has already answered nothing
/// above, so the receiver's written declared type names no indexed class; when
/// the external declaration surface (classpath artifacts plus activated
/// declaration-fact packs) names that type, the call's canonical external
/// identity is `<owner FQN>.<member>` (#2354). That is the one identity an
/// unmaterialized external callee leaves behind, and both consumers must read
/// it from one publication: the call-binding path reads it as the resolved
/// reference text, and the trace publishes it as the boundary row (#3466).
/// Without the row an instance call on an external type
/// (`request.getParameter(...)`) carried only its syntactic receiver *variable*
/// name in the trace, which no summary can match, while `call_bindings`
/// resolved the very same call end to end.
///
/// `call_arity` is `Some` only for a method invocation. Structured call
/// evidence is published only when that arity, the receiver shape, and one
/// recorded external signature agree. The canonical name is still published
/// without that signature; it is not itself the proof (#3522).
///
/// An explicit `super` receiver is answered first and separately. Its members
/// belong to the containing class's direct superclass (JLS 15.11.2), which is
/// neither the enclosing class nor what the receiver's spelling names as a
/// type, so the answer names that superclass boundary instead of formatting the
/// spelling `super.m` (#9703).
#[allow(clippy::too_many_arguments)]
fn java_unresolved_receiver_outcome(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
    object: Node<'_>,
    member_node: Node<'_>,
    member: &str,
    unresolved_message: String,
    call_arity: Option<usize>,
) -> (DefinitionLookupOutcome, CallEvidence) {
    if object.kind() == "super"
        && let Some(JavaSuperReceiver {
            class, superclass, ..
        }) = java_super_receiver(analyzer, session, file, object)
    {
        let fqn = class.fq_name();
        match superclass {
            Err(JavaHierarchyFactError::MetadataUnavailable) => {
                return (java_hierarchy_unavailable(&class), CallEvidence::default());
            }
            Ok(JavaSuperclass::Implicit) => {
                return (
                    no_definition(
                        "no_indexed_definition",
                        format!(
                            "`super.{member}` in `{fqn}` reads a superclass (java.lang.Object, Enum or Record) that this workspace does not declare"
                        ),
                    ),
                    CallEvidence::default(),
                );
            }
            Ok(JavaSuperclass::Open) => {
                return (
                    gated_boundary(
                        || {
                            !java_hierarchy_crosses_unindexed_supertype(
                                analyzer, token, session, &class,
                            )
                        },
                        format!(
                            "`super.{member}` in `{fqn}` reads a Java superclass not indexed in this workspace"
                        ),
                        UnindexedClaim::unindexed_owner(
                            format!("{fqn}.{member}"),
                            ClaimSubjectRole::Member,
                        ),
                        "unresolved_java_super_receiver",
                        format!("the superclass of `{fqn}` is not resolved"),
                    ),
                    CallEvidence::default(),
                );
            }
            // `Indexed` means receiver typing stopped after classifying the
            // superclass (budget or cancellation), which the ordinary
            // unresolved-receiver route below already reports.
            Ok(JavaSuperclass::Indexed(_)) => {}
        }
    }
    let spelling = format!("{}.{}", java_node_text(object, source), member);
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer);
    let imported_bound = java.and_then(|java| {
        java_imported_receiver_bound(analyzer, java, token, session, file, source, root, object)
    });
    // Pin one model snapshot before resolving the receiver, then use the
    // same authority for its inherited family and selected record.
    let pinned_input = call_arity.map(|_| {
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(analyzer)
    });
    let _model_scope = pinned_input.as_ref().map(|input| {
        brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_input(
            analyzer,
            input.clone(),
        )
    });
    let pinned_snapshot = pinned_input
        .as_ref()
        .and_then(|input| input.snapshot().cloned());
    let pinned_models = pinned_snapshot.as_ref().and_then(|snapshot| {
        crate::analyzer::jvm::external::ConsumedJvmModels::from_snapshot(analyzer, snapshot)
    });
    let external_owner = java.and_then(|java| {
        java_external_receiver_owner_fqn(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            root,
            object,
            member,
            JAVA_CHAINED_RECEIVER_LIMIT,
            call_arity,
            pinned_input.as_ref(),
            JvmMemberKind::Unknown,
        )
    });
    let typed_rejected = Cell::new(false);
    let typed_ambiguous = Cell::new(false);
    let typed_evidence = external_owner.as_ref().and_then(|owner| {
        let proof_scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let evidence = (|| {
        if !owner.receiver_proven || !owner.identity_receiver_proven || !java_standalone_receiver(object) || node.child_by_field_name("type_arguments").is_some() || call_arity.is_none() || !session.observe_cancellation() {
            return None;
        }
        if !matches!(owner.form, JavaExternalReceiverForm::BoundValue) {
            return None;
        }
        let java = java?;
        let cancellation = java.active_query_cancellation();
        let pattern_names = java_identity_pattern_names(java, session, source, object, cancellation.as_ref())?;
        let identity_support = brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let identity_session = JavaResolutionSession::bounded(&identity_support, ReceiverAnalysisBudget::default(), cancellation.as_ref()).with_type_names(&session.type_names);
        let session = &identity_session;
        let receiver_type = java_independent_instance_receiver_type(analyzer, token, session, file, source, root, object, &pattern_names)?;
        if !java_identity_written_type_closed(analyzer, token, java, session, file, source, receiver_type) { return None; }
        let hit = owner.resolved_hit.as_ref()?;
        let active = pinned_snapshot.as_ref()?;
        let selected = java.selected_jdk_home_for_file(file).ok()
            .and_then(|home| active.jdk_artifact_for_home(home)).cloned();
        let explicit_digest = java.selected_jdk_identity_for_file(analyzer, file);
        let selected_multi = selected.as_ref().filter(|evidence| evidence.verified_raw_artifacts.len() > 1);
        let default_digest = if explicit_digest.is_none() && selected_multi.is_none() { java.unique_default_jdk_identity() } else { None };
        let selected_digest = explicit_digest.or_else(|| default_digest.clone());
        let packs = pinned_models.clone()?;
        let actuals = java_external_call_actual_types(analyzer, token, java, session, file, source, root, node, &pattern_names)?;
        let surface = session.query_external_optional(|| match selected_digest.as_ref() {
            Some(digest) => java.external_declarations_for_jdk_identity(packs, digest),
            None => java.external_declarations(packs),
        }.map(Some))?
        .with_active_models(Some(std::sync::Arc::clone(active.active_models())));
        // A platform override can supply competing declarations even when the
        // default JDK selection itself is unique.
        if default_digest.is_some() && surface.override_possible() { return None; }
        let recorder = crate::analyzer::jvm::external::QueryGapRecorder::new(java);
        let surface = if let Some(selected) = selected_multi {
            surface.select_jdk_publication(&recorder, selected)?
        } else {
            surface
        };
        let family = surface.complete_invocation_family(
            &recorder,
            hit,
            member,
            &java.package_name_of(file).unwrap_or_default(),
            receiver_type.kind() == "generic_type",
            cancellation.as_ref(),
        )?;
        // Only explicit, resolved type arguments support owner substitution.
        // Raw, diamond, wildcard and unresolved types remain unbound.
        let owner_bindings = if receiver_type.kind() == "generic_type" {
            let ty = receiver_type;
            if ty.has_error() || ty.is_missing() { return None; }
            let arguments = brokk_bifrost_jvm::java::graph_support::java_type_argument_nodes(ty);
            if arguments.is_empty() { return None; }
            let resolved = arguments.into_iter().map(|argument| {
                java_simple_external_type(analyzer, token, java, session, file, source, argument)
            }).collect::<Option<Vec<_>>>()?;
            Some(surface.java_root_owner_bindings(hit, &resolved, cancellation.as_ref())?)
        } else { None };
        let actual_types: Vec<_> = actuals.iter().map(|actual| actual.ty.clone()).collect();
        let graph = surface.certify_invocation_ancestry(&recorder, &java.package_name_of(file).unwrap_or_default(), &family, &actual_types, owner_bindings.as_ref(), cancellation.as_ref())?;
        let surface = surface.with_invocation_conversion_graph(graph);
        let selection = match family.select_complete_invocation_typed(
            &actuals,
            matches!(owner.form, JavaExternalReceiverForm::BoundValue),
            &surface,
            active.active_models(),
            owner_bindings.as_ref(),
            cancellation.as_ref(),
        ) {
            Ok(selection) => {
                // A certified winner supersedes the incumbent arity-only shape,
                // even when its implicit declaration has no publishable record
                // or the selected record cannot be round-tripped.
                typed_rejected.set(true);
                selection?
            }
            Err(crate::analyzer::jvm::external::JavaExternalInvocationFailure::Ambiguous) => {
                typed_rejected.set(true);
                typed_ambiguous.set(true);
                return None;
            }
            Err(
                crate::analyzer::jvm::external::JavaExternalInvocationFailure::NoApplicable
                | crate::analyzer::jvm::external::JavaExternalInvocationFailure::UnsupportedReceiver,
            ) => {
                typed_rejected.set(true);
                return None;
            }
            Err(crate::analyzer::jvm::external::JavaExternalInvocationFailure::Unproven) => {
                return None;
            }
        };
        if !session.observe_cancellation() {
            return None;
        }
        let mut identity = selection.identity;
        let exact_selected_publication = surface.selected_jdk_publication_is_provider(&identity.owner.provider_id);
        let selected_input = selected.clone();
        let selected_owner = if identity.hidden_owner_record_id.is_some() {
            let (receiver_record_id, receiver_pack_digest) = surface.certified_invocation_root_identity(
                &recorder, hit, &java.package_name_of(file).unwrap_or_default(),
            )?;
            identity.hidden_visible_lookup = Some(
                brokk_bifrost_resolution::resolution::fact_source::HiddenExternalMemberLookup {
                    receiver_owner: owner.fqn.as_str().into(),
                    receiver_record_id: receiver_record_id.into(),
                    receiver_pack_digest: receiver_pack_digest.into(),
                    member: member.into(),
                    parameter_count: selection.parameter_count,
                },
            );
            owner.fqn.clone()
        } else {
            identity.owner.owner_fqn.to_string()
        };
        let mut evidence = java_external_call_evidence(
            &selected_owner,
            member,
            owner.form,
            selection.parameter_count,
            selected,
            selection.jdk_artifact_sha256.as_deref(),
        );
        let mut proof = evidence
            .exact_external_call
            .take()?
            .with_external_member_identity(Some(identity));
        if exact_selected_publication {
            proof = proof.with_source_jdk_artifact(selected_input);
        }
        proof.type_argument_bindings = selection.owner_type_argument_bindings.map(|bindings| {
            let mut ordered = bindings.into_iter().filter(|(name, _)| !selection.method_type_parameters.contains(name)).collect::<Vec<_>>();
            ordered.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            ordered
                .into_iter()
                .map(|(name, ty)| (name.into_boxed_str(), ty))
                .collect()
        });
        proof.fixed_array_invocation = selection.fixed_array_invocation;
        proof.declaration_is_abstract = Some(selection.declaration_is_abstract);
        if selection.non_overridable {
            proof.dispatch_extensibility = Some(DispatchExtensibility::Closed);
            evidence.dispatch_extensibility = Some(DispatchExtensibility::Closed);
        }
        evidence.exact_external_call = Some(proof);
        Some((selected_owner, evidence))
        })();
        if java_typed_proof_blocks_fallback(&proof_scope.captured_read_incompleteness()) {
            typed_rejected.set(true);
            return None;
        }
        evidence
    });
    let canonical = typed_evidence
        .as_ref()
        .map(|(owner, _)| format!("{owner}.{member}"))
        .or_else(|| {
            external_owner
                .as_ref()
                .map(|owner| format!("{}.{member}", owner.fqn))
        });
    let mut outcome = if let Some(owner) = external_owner
        .as_ref()
        .filter(|owner| owner.member_declared)
    {
        // gated upstream: `member_declared` is set only by the external
        // declaration surface itself -- the classpath index or an activated
        // declaration-fact pack answered the exact member lookup -- and
        // workspace receiver typing already answered nothing above. A
        // workspace declaration of the owner type or the member would have
        // stopped the walk before this point, so the route is external by
        // construction; a surface that names only the owner type keeps the
        // gate's plain miss instead (#1900).
        //
        // The row is published under the canonical identity rather than the
        // receiver *variable* spelling, so the trace and the call-binding path
        // read one publication (#3466).
        let canonical = canonical
            .clone()
            .unwrap_or_else(|| format!("{}.{member}", owner.fqn));
        brokk_bifrost_analysis::analyzer::usages::get_definition::external_member_boundary_outcome(
            canonical.clone(),
            format!(
                "`{canonical}` names a member of a Java type declared outside the indexed workspace"
            ),
            None,
        )
    } else {
        gated_boundary(
            || {
                let imported_bound_is_none = imported_bound.is_none();
                let member_is_none = java.is_none_or(|java| {
                    let object_site = UseSite {
                        token,
                        source,
                        node: object,
                    };
                    let member = session.query_optional_row(|| {
                        java_resolve_member_with_selected_jdk(
                            analyzer,
                            token,
                            java,
                            file,
                            &spelling,
                            Some(&object_site),
                            JvmMemberKind::Unknown,
                            session,
                        )
                    });
                    member.is_none() && !session.is_stopped()
                });
                imported_bound_is_none && member_is_none
            },
            match &imported_bound {
                Some(bound) => format!(
                    "`{spelling}` reads a receiver bounded by `{bound}`, a Java type imported from outside the indexed workspace"
                ),
                None => format!(
                    "`{spelling}` appears to cross a Java import boundary not indexed in this workspace"
                ),
            },
            UnindexedClaim::external_boundary(spelling.clone(), ClaimSubjectRole::Member),
            "unsupported_java_receiver",
            unresolved_message,
        )
    };
    if typed_ambiguous.get() {
        outcome.status = DefinitionLookupStatus::Ambiguous;
        outcome.diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "ambiguous_definition".into(),
            message: format!(
                "`{}` has ambiguous Java overloads",
                canonical.as_deref().unwrap_or(&spelling)
            ),
        });
    }
    if let Some(canonical) = canonical {
        outcome.reference = Some(ResolvedReferenceSite {
            path: file.to_string(),
            text: canonical,
            range: node_range(node),
            focus_start_byte: member_node.start_byte(),
            focus_end_byte: member_node.end_byte(),
        });
    }
    let evidence = typed_evidence
        .map(|(_, evidence)| evidence)
        .or_else(|| {
            if typed_rejected.get() {
                return None;
            }
            external_owner.as_ref().and_then(|owner| {
                let parameter_count = owner.applicable_parameter_count?;
                let mut evidence = java_external_call_evidence(
                    &owner.fqn,
                    member,
                    owner.form,
                    parameter_count,
                    java.and_then(|java| java.selected_jdk_artifact_for_file(analyzer, file)),
                    owner.jdk_artifact_sha256.as_deref(),
                );
                if let Some(proof) = evidence.exact_external_call.as_mut() {
                    proof.declaration_is_abstract = owner.declaration_is_abstract;
                }
                if owner.dispatch_closed {
                    evidence.dispatch_extensibility = Some(DispatchExtensibility::Closed);
                    if let Some(proof) = evidence.exact_external_call.as_mut() {
                        proof.dispatch_extensibility = Some(DispatchExtensibility::Closed);
                    }
                }
                Some(evidence)
            })
        })
        .unwrap_or_default();
    (outcome, evidence)
}

// Only failures observed by this typed proof prevent its arity-only fallback.
fn java_typed_proof_blocks_fallback(
    reasons: &[brokk_bifrost_analysis::analyzer::QueryReadIncomplete],
) -> bool {
    reasons.iter().any(|reason| {
        reason.is_execution_dependent()
            || matches!(
                reason.base_cause(),
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped { .. }
            )
    })
}

fn java_external_call_evidence(
    owner: &str,
    member: &str,
    form: JavaExternalReceiverForm,
    parameter_count: u32,
    source_jdk_artifact: Option<
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence,
    >,
    callee_jdk_artifact_sha256: Option<&str>,
) -> CallEvidence {
    let proof = match form {
        JavaExternalReceiverForm::BoundValue => {
            ExactExternalCallProof::java_bound_external_member(owner, member, parameter_count)
        }
        JavaExternalReceiverForm::TypeQualifier => {
            ExactExternalCallProof::java_static_external_member(owner, member, parameter_count)
        }
    }
    .with_source_jdk_artifact(source_jdk_artifact.filter(|artifact| {
        callee_jdk_artifact_sha256.is_some_and(|digest| artifact.contains_raw_sha256(digest))
            && callee_jdk_artifact_sha256.is_some()
    }));
    CallEvidence::selected_external_call(
        Language::Java,
        proof,
        owner,
        member,
        DefinitionResolutionAuthority::Incumbent,
    )
}

/// Resolve a structurally selected supertype, rejecting malformed nominal qualifiers.
fn java_resolve_supertype_node(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    unit: &CodeUnit,
    source: &str,
    type_node: Node<'_>,
    session: &JavaResolutionSession<'_>,
) -> Option<JavaTypeResolution> {
    let nominal = if type_node.kind() == "generic_type" {
        let mut cursor = type_node.walk();
        type_node
            .named_children(&mut cursor)
            .find(|child| child.kind() != "type_arguments")?
    } else {
        type_node
    };
    let mut pending = vec![nominal];
    while let Some(current) = pending.pop() {
        if current.kind() == "generic_type" || current.has_error() || current.is_missing() {
            return None;
        }
        let mut cursor = current.walk();
        pending.extend(current.named_children(&mut cursor));
    }
    let components =
        brokk_bifrost_jvm::java::graph::return_type::java_type_name_components(nominal, source)?;
    let parsed = JavaTypeName::from_components(components)?;
    let site = UseSite {
        token,
        source,
        node: type_node,
    };
    match java_resolve_type_with_selected_jdk(
        analyzer,
        token,
        java,
        unit.source(),
        &parsed,
        Some(&site),
        session,
    ) {
        TypeNameOutcome::Resolved(resolved) => Some(resolved),
        _ => None,
    }
}

fn java_resolve_type_with_selected_jdk(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    file: &ProjectFile,
    name: &JavaTypeName,
    site: Option<&UseSite<'_>>,
    session: &JavaResolutionSession<'_>,
) -> TypeNameOutcome {
    java_resolve_type_with_jdk_snapshot(
        analyzer,
        token,
        java,
        session,
        crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
        file,
        name,
        java.selected_jdk_identity_for_file(analyzer, file).as_ref(),
        site,
    )
    .unwrap_or_else(|stop| {
        session.provider_stop.set(Some(stop));
        TypeNameOutcome::Stopped
    })
}

#[allow(clippy::too_many_arguments)]
fn java_resolve_type_with_jdk_snapshot(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    models: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    name: &JavaTypeName,
    identity: Option<&crate::analyzer::jvm::external::SelectedJdkIdentity>,
    site: Option<&UseSite<'_>>,
) -> Result<TypeNameOutcome, brokk_bifrost_jvm::ExternalDataStop> {
    session.observe_peer_type(analyzer, token, java, file, &name.render());
    java.resolve_type_name_outcome_at(
        token,
        models,
        file,
        name,
        identity,
        site,
        &session.type_names,
    )
}

#[allow(clippy::too_many_arguments)]
fn java_resolve_optional_type_with_jdk_snapshot(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    models: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    raw_name: &str,
    identity: Option<&crate::analyzer::jvm::external::SelectedJdkIdentity>,
    site: Option<&UseSite<'_>>,
) -> Result<Option<JavaTypeResolution>, brokk_bifrost_jvm::ExternalDataStop> {
    let Some(name) = JavaTypeName::from_normalized_spelling(raw_name) else {
        return Ok(None);
    };
    Ok(
        match java_resolve_type_with_jdk_snapshot(
            analyzer, token, java, session, models, file, &name, identity, site,
        )? {
            TypeNameOutcome::Resolved(resolution) => Some(resolution),
            TypeNameOutcome::BoundMiss | TypeNameOutcome::Stopped | TypeNameOutcome::Unbound => {
                None
            }
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "resolver context, scope, member kind and stop session are independent lookup inputs"
)]
fn java_resolve_member_with_selected_jdk(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    file: &ProjectFile,
    name: &str,
    site: Option<&UseSite<'_>>,
    kind: JvmMemberKind,
    session: &JavaResolutionSession<'_>,
) -> Option<crate::analyzer::jvm::external::JvmExternalMember> {
    if let Some(parsed) = JavaTypeName::from_normalized_spelling(name) {
        let mut parts = vec![parsed.first().to_owned()];
        parts.extend_from_slice(parsed.rest());
        parts.pop();
        if let Some(owner) = JavaTypeName::from_components(parts) {
            session.observe_peer_type(analyzer, token, java, file, &owner.render());
        }
    }
    java.resolve_member_name_at(
        token,
        crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
        file,
        name,
        java.selected_jdk_identity_for_file(analyzer, file).as_ref(),
        site,
        kind,
        &session.type_names,
    )
    .unwrap_or_else(|stop| {
        session.provider_stop.set(Some(stop));
        None
    })
}

/// The member `member_name` of an owner the type ladder already resolved. A
/// witness-backed owner records only the gaps not attributed to a dependency
/// artifact; any other owner records every gap.
fn java_resolve_member_of_resolved_owner(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    file: &ProjectFile,
    owner: &crate::analyzer::jvm::external::ExplicitImportHit,
    member_name: &str,
    kind: JvmMemberKind,
    session: &JavaResolutionSession<'_>,
) -> Option<crate::analyzer::jvm::external::JvmExternalMember> {
    java.resolve_member_of_hit(
        crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
        file,
        owner,
        member_name,
        java.selected_jdk_identity_for_file(analyzer, file).as_ref(),
        kind,
    )
    .unwrap_or_else(|stop| {
        session.provider_stop.set(Some(stop));
        None
    })
}

/// How many chained calls the receiver ladder walks inward before it refuses
/// (#2454).
///
/// `response.getWriter().println(...)`, the shape 2668 of the 2740 OWASP
/// Benchmark case files are written in, is one rung; `a().b().c()` is two. The
/// bound makes a chain cost a fixed number of external declaration lookups
/// rather than one per written call, and a chain longer than it answers nothing
/// rather than a partial identity.
const JAVA_CHAINED_RECEIVER_LIMIT: usize = 8;

/// The external owner a receiver's written declared type resolves to, and
/// whether that same declaration surface proved the member the call spells.
///
/// The two travel together because the #3466 shared publication needs both:
/// `fqn` is the owner half of the canonical external-callee identity
/// `<owner FQN>.<member>`, and `member_declared` decides whether that identity
/// is a proven boundary crossing or only a spelling. A surface that names the
/// owner type while the member lookup answers nothing proves nothing about the
/// member (#1900), so its call keeps the gate's plain miss and records no
/// route.
/// How the call's object was classified before the external owner was named.
///
/// A value whose written type is external is a bound receiver. A qualifier the
/// type-name ladder accepted is a static call. The two are not interchangeable:
/// an instance signature must not be proved for a type qualifier, or the reverse.
#[derive(Debug, Clone, Copy)]
enum JavaExternalReceiverForm {
    BoundValue,
    TypeQualifier,
}

#[derive(Debug)]
struct JavaExternalOwner {
    /// The selected member is the only runtime target of this call: it is a
    /// final method, or the receiver is an array, which no class can extend.
    dispatch_closed: bool,
    declaration_is_abstract: Option<bool>,
    fqn: String,
    member_declared: bool,
    /// A named declaration and its actual applicability do not prove an
    /// unresolved receiver produced by an earlier chained call.
    receiver_proven: bool,
    form: JavaExternalReceiverForm,
    jdk_artifact_sha256: Option<String>,
    /// Present only when one recorded signature accepts this call's arity and
    /// receiver shape. Canonical owner text does not fill it.
    applicable_parameter_count: Option<u32>,
    /// The witness of the type the owner was resolved to, when it has one.
    /// A type named by the signature of one of its members derives a witness
    /// from it.
    witness: Option<crate::analyzer::jvm::external::UnshadowedJdkOwner>,
    resolved_hit: Option<crate::analyzer::jvm::external::ExplicitImportHit>,
    identity_receiver_proven: bool,
}

impl JavaExternalOwner {
    fn with_witness(
        mut self,
        witness: Option<&crate::analyzer::jvm::external::UnshadowedJdkOwner>,
    ) -> Self {
        self.witness = witness.cloned();
        self
    }

    fn with_receiver_proof(mut self, receiver_proven: bool) -> Self {
        self.receiver_proven = receiver_proven;
        self
    }

    fn with_dispatch_closed(mut self, dispatch_closed: bool) -> Self {
        self.dispatch_closed = dispatch_closed;
        self
    }

    /// The owner type is decided, the member is not.
    fn type_only(fqn: String, form: JavaExternalReceiverForm) -> Self {
        Self {
            fqn,
            member_declared: false,
            receiver_proven: true,
            dispatch_closed: false,
            declaration_is_abstract: None,
            form,
            jdk_artifact_sha256: None,
            applicable_parameter_count: None,
            witness: None,
            resolved_hit: None,
            identity_receiver_proven: true,
        }
    }

    /// The declaration surface that named the owner also declared the member.
    fn with_declared_member(
        fqn: String,
        form: JavaExternalReceiverForm,
        applicable_parameter_count: Option<u32>,
        jdk_artifact_sha256: Option<String>,
    ) -> Self {
        Self {
            fqn,
            member_declared: true,
            receiver_proven: true,
            dispatch_closed: false,
            declaration_is_abstract: None,
            form,
            jdk_artifact_sha256,
            applicable_parameter_count,
            witness: None,
            resolved_hit: None,
            identity_receiver_proven: true,
        }
    }
}

/// A receiver containing a call needs a typed proof for that inner call;
/// the incumbent chain ladder establishes only an arity-based return.
fn java_standalone_receiver(receiver: Node<'_>) -> bool {
    let mut pending = vec![receiver];
    let mut visited = 0;
    while let Some(node) = pending.pop() {
        visited += 1;
        if visited > 256
            || node.has_error()
            || node.is_missing()
            || node.kind() == "method_invocation"
            || node.kind() == "class_body"
        {
            return false;
        }
        let mut cursor = node.walk();
        pending.extend(
            node.named_children(&mut cursor)
                .filter(|child| !child.is_extra()),
        );
    }
    true
}

brokk_bifrost_core::domain_memo_set! {
    pub(crate) struct JavaIdentityBinderMemo {
        entries: brokk_bifrost_core::domain_memo::ReplayingRegion<JavaIdentityBinderKey, JavaIdentityBinderEntry>,
        ; test_only { scans: std::sync::atomic::AtomicUsize }
    }
}

// Each entry pins one tree and owns a fixed, prepaid scope-facts budget.
// The root identity is safe while the tree clone remains alive.
#[derive(Clone, PartialEq, Eq, Hash)]
struct JavaIdentityBinderKey {
    root: usize,
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for JavaIdentityBinderKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct JavaIdentityScopeKey {
    scope: usize,
    start: usize,
    end: usize,
}
const JAVA_BINDER_SCOPE_LIMIT: usize = 256;
const JAVA_BINDER_NAMES_BUDGET: usize = 128 * 1024;
struct JavaIdentityBinderScopes {
    entries: HashMap<JavaIdentityScopeKey, Option<std::sync::Arc<HashSet<String>>>>,
    names_bytes: usize,
}
struct JavaIdentityBinderEntry {
    _tree: Tree,
    scopes: std::sync::Mutex<JavaIdentityBinderScopes>,
    tree_charge: usize,
    slots_charge: usize,
}
impl brokk_bifrost_core::domain_memo::ReplayEntry for JavaIdentityBinderEntry {}
impl brokk_bifrost_core::retention_budget::RetainedBytes for JavaIdentityBinderEntry {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.tree_charge)
            .saturating_add(self.slots_charge)
            .saturating_add(JAVA_BINDER_NAMES_BUDGET)
    }
}
impl JavaIdentityBinderEntry {
    fn new(tree: &Tree, source_len: usize) -> Self {
        let entries =
            HashMap::with_capacity_and_hasher(JAVA_BINDER_SCOPE_LIMIT, Default::default());
        // Account for the table's actual capacity plus conservative control bytes.
        let slots_charge = brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
            JavaIdentityScopeKey,
            Option<std::sync::Arc<HashSet<String>>>,
        )>(entries.capacity());
        Self {
            _tree: tree.clone(),
            scopes: std::sync::Mutex::new(JavaIdentityBinderScopes { entries, names_bytes: 0 }),
            tree_charge: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(source_len),
            slots_charge,
        }
    }
}

fn java_identity_binder_scope(site: Node<'_>) -> Option<Node<'_>> {
    let mut ancestor = site.parent();
    let mut executable = None;
    let mut outer_class = None;
    while let Some(node) = ancestor {
        // Compact record constructors bind component parameters implicitly;
        // the lexical seed has no parameter list from which to prove them.
        if node.kind() == "compact_constructor_declaration" {
            return None;
        }
        if matches!(
            node.kind(),
            "method_declaration" | "constructor_declaration"
        ) {
            executable = Some(node);
        }
        if matches!(
            node.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ) {
            outer_class = Some(node);
        }
        ancestor = node.parent();
    }
    executable.or(outer_class)
}

// The pure AST scan has no external reads to replay. Cancellation never enters
// the memo; deterministic refusal (malformed input or a bound) may be reused.
fn java_identity_pattern_names(
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    source: &str,
    site: Node<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<std::sync::Arc<HashSet<String>>> {
    let tree = session.identity_tree.borrow().clone();
    let memo = java.identity_binder_memo();
    let request = brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request();
    java_identity_pattern_names_with_memo(
        memo.as_deref(),
        request.as_ref().map(|request| request.id()),
        tree.as_ref(),
        source,
        site,
        cancellation,
    )
}

fn java_identity_pattern_names_with_memo(
    memo: Option<&JavaIdentityBinderMemo>,
    request: Option<u64>,
    tree: Option<&Tree>,
    source: &str,
    site: Node<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<std::sync::Arc<HashSet<String>>> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    let scope = java_identity_binder_scope(site)?;
    let scope_key = JavaIdentityScopeKey {
        scope: scope.id(),
        start: scope.start_byte(),
        end: scope.end_byte(),
    };
    let scan = || {
        #[cfg(test)]
        if let Some(memo) = memo {
            memo.scans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        java_scan_identity_binders(source, scope, cancellation).map(std::sync::Arc::new)
    };
    let (Some(memo), Some(_request), Some(tree)) = (memo, request, tree) else {
        return scan();
    };
    // Scope facts depend only on the pinned tree/source pair. The registry can
    // serve overlapping requests with that same tree without charging it twice.
    let key = JavaIdentityBinderKey {
        root: tree.root_node().id(),
    };
    let fallback_token = CancellationToken::new();
    let token = cancellation.unwrap_or(&fallback_token);
    let entry = memo
        .entries
        .get_or_try_build(
            &key,
            token,
            || Ok::<_, std::convert::Infallible>(JavaIdentityBinderEntry::new(tree, source.len())),
            |_| {},
        )
        .ok()
        .flatten()?;
    // A refused tree is request-only. Do not retain mutable facts in it.
    if !matches!(
        &entry,
        brokk_bifrost_core::retention_budget::BudgetedValue::Retained(_)
    ) {
        return scan();
    }
    let mut scopes = entry.scopes.lock().expect("Java binder memo poisoned");
    if token.is_cancelled() {
        return None;
    }
    if let Some(names) = scopes.entries.get(&scope_key) {
        return names.clone();
    }
    let names = scan();
    if token.is_cancelled() {
        return None;
    }
    let bytes = names.as_ref().map_or(0, |names| {
        std::mem::size_of::<HashSet<String>>()
            .saturating_add(2 * std::mem::size_of::<usize>())
            .saturating_add(
                brokk_bifrost_core::hash::allocated_table_slot_bytes::<String>(names.capacity()),
            )
            .saturating_add(names.iter().map(|name| name.capacity()).sum::<usize>())
    });
    if scopes.entries.len() < JAVA_BINDER_SCOPE_LIMIT
        && scopes.names_bytes.saturating_add(bytes) <= JAVA_BINDER_NAMES_BUDGET
    {
        scopes.names_bytes += bytes;
        scopes.entries.insert(scope_key, names.clone());
    }
    names
}

fn java_scan_identity_binders(
    source: &str,
    scope: Node<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<HashSet<String>> {
    const NODE_LIMIT: usize = 16_384;
    let mut names = HashSet::default();
    let mut pending = vec![scope];
    let mut visited = 0usize;
    while let Some(node) = pending.pop() {
        visited += 1;
        if visited + pending.len() + node.named_child_count() > NODE_LIMIT
            || cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            return None;
        }
        if node.is_error() || node.is_missing() {
            return None;
        }
        if let Some(binding) = brokk_bifrost_jvm::java::structural::java_pattern_binding_name(node)
        {
            names.insert(java_node_text(binding, source).to_owned());
        }
        // Spread parameters lack typed bindings. Conservatively include
        // catch and enhanced-for bindings too for captured nested scopes.
        let other_binding = match node.kind() {
            "spread_parameter" => {
                let mut cursor = node.walk();
                let declarator = node
                    .named_children(&mut cursor)
                    .find(|child| child.kind() == "variable_declarator")?;
                Some(declarator.child_by_field_name("name")?)
            }
            "catch_formal_parameter" | "enhanced_for_statement" => {
                Some(node.child_by_field_name("name")?)
            }
            _ => None,
        };
        if let Some(binding) = other_binding {
            names.insert(java_node_text(binding, source).to_owned());
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    Some(names)
}

#[allow(clippy::too_many_arguments)]
fn java_independent_identifier_type<'tree>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'tree>,
    object: Node<'tree>,
    pattern_names: &HashSet<String>,
) -> Option<Node<'tree>> {
    if object.kind() != "identifier" || object.has_error() || object.is_missing() {
        return None;
    }
    let name = java_node_text(object, source);
    if pattern_names.contains(name)
        || java_matching_lambda_parameter(session, root, source, name, object.start_byte())
            .is_some()
        || session.is_stopped()
    {
        return None;
    }
    let ty = java_identifier_declared_type_node(
        analyzer,
        token,
        session,
        file,
        source,
        root,
        name,
        object.start_byte(),
    )
    .ok()
    .flatten()?;
    let mut outer_types = vec![ty];
    while let Some(node) = outer_types.pop() {
        if node.kind() == "type_identifier" && java_node_text(node, source) == "var" {
            return None;
        }
        if node.kind() == "annotated_type" {
            outer_types.extend(node.named_children(&mut node.walk()));
        }
    }
    if session.is_stopped()
        || ty.has_error()
        || ty.is_missing()
        || !java_identity_binding_visible_at_use(ty, object)
        || !java_receiver_has_scalar_declarator(object, ty, source)
    {
        return None;
    }
    Some(ty)
}

// An incumbent type spelling is evidence only if the declaration itself is
// lexically visible here. In particular, colon-switch locals stop at the
// switch block, not at the containing method. Never recover a field's type
// from a local that has gone out of scope.
fn java_identity_binding_visible_at_use(ty: Node<'_>, usage: Node<'_>) -> bool {
    fn executable(mut node: Node<'_>) -> Option<Node<'_>> {
        while let Some(parent) = node.parent() {
            node = parent;
            if matches!(
                node.kind(),
                "method_declaration"
                    | "constructor_declaration"
                    | "lambda_expression"
                    | "class_body"
                    | "class_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "record_declaration"
            ) {
                return Some(node);
            }
        }
        None
    }
    let Some(declaration) = ty.parent() else {
        return false;
    };
    let Some(decl_exec) = executable(declaration) else {
        return false;
    };
    if !matches!(
        decl_exec.kind(),
        "method_declaration" | "constructor_declaration"
    ) || executable(usage) != Some(decl_exec)
    {
        return false;
    }
    match declaration.kind() {
        "formal_parameter" => decl_exec.child_by_field_name("body").is_some_and(|body| {
            body.start_byte() <= usage.start_byte() && usage.end_byte() <= body.end_byte()
        }),
        "local_variable_declaration" => {
            if declaration.end_byte() > usage.start_byte() {
                return false;
            }
            let mut current = declaration.parent();
            while let Some(scope) = current {
                if matches!(
                    scope.kind(),
                    "block"
                        | "switch_block"
                        | "for_statement"
                        | "enhanced_for_statement"
                        | "try_with_resources_statement"
                        | "switch_rule"
                ) {
                    return scope.start_byte() <= usage.start_byte()
                        && usage.end_byte() <= scope.end_byte();
                }
                if scope == decl_exec
                    || matches!(
                        scope.kind(),
                        "lambda_expression"
                            | "class_declaration"
                            | "interface_declaration"
                            | "enum_declaration"
                            | "record_declaration"
                    )
                {
                    return false;
                }
                current = scope.parent();
            }
            false
        }
        _ => false,
    }
}

// In an unqualified creation the first grammar token is `new`. A qualified
// creation starts with its enclosing expression. Comments are extras.
fn java_creation_starts_with_new(object: Node<'_>) -> bool {
    object
        .children(&mut object.walk())
        .find(|child| !child.is_extra())
        .is_some_and(|child| child.kind() == "new")
}

#[allow(clippy::too_many_arguments)]
fn java_independent_instance_receiver_type<'tree>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'tree>,
    object: Node<'tree>,
    pattern_names: &HashSet<String>,
) -> Option<Node<'tree>> {
    match object.kind() {
        "identifier" => java_independent_identifier_type(
            analyzer,
            token,
            session,
            file,
            source,
            root,
            object,
            pattern_names,
        ),
        "object_creation_expression" => {
            let ty = object.child_by_field_name("type")?;
            if object.has_error()
                || object.is_missing()
                || brokk_bifrost_jvm::java::graph_support::java_has_anonymous_class_body(object)
                || !java_creation_starts_with_new(object)
                || !java_receiver_has_scalar_declarator(object, ty, source)
            {
                return None;
            }
            Some(ty)
        }
        _ => None,
    }
}

// A Java declarator can append dimensions after the variable name, outside
// the declared type node. That full shape must be scalar to name its owner.
fn java_receiver_has_scalar_declarator(object: Node<'_>, ty: Node<'_>, source: &str) -> bool {
    if java_type_node_is_array(ty) {
        return false;
    }
    if object.kind() == "resource" {
        return !object
            .named_children(&mut object.walk())
            .any(|child| child.kind() == "dimensions");
    }
    if object.kind() != "identifier" {
        return true;
    }
    ty.parent()
        .is_some_and(|parent| parent.kind() != "enhanced_for_statement")
        && java_declarator_adds_dimensions(object, ty, source) == Some(false)
}

/// Whether the declaration whose type node is `ty` gives the variable `object`
/// array dimensions after its name, or a varargs `...`, so `ty` spells only the
/// element type. `None` when `ty` is not the type of exactly one declarator
/// named `object`.
fn java_declarator_adds_dimensions(object: Node<'_>, ty: Node<'_>, source: &str) -> Option<bool> {
    let parent = ty.parent()?;
    // A catch type alternative sits one level below its declarator.
    let parent = if parent.kind() == "catch_type" {
        parent.parent()?
    } else {
        parent
    };
    let has_dimensions = |node: Node<'_>| {
        node.named_children(&mut node.walk())
            .any(|child| child.kind() == "dimensions")
    };
    match parent.kind() {
        "spread_parameter" => Some(true),
        // A pattern binder takes no dimensions after its name.
        "instanceof_expression" | "type_pattern" | "record_pattern_component" => Some(false),
        "formal_parameter" | "catch_formal_parameter" | "resource" | "enhanced_for_statement" => {
            Some(has_dimensions(parent))
        }
        "local_variable_declaration" | "field_declaration" | "constant_declaration" => {
            let mut cursor = parent.walk();
            let mut matching = parent.named_children(&mut cursor).filter(|child| {
                child.kind() == "variable_declarator"
                    && child.child_by_field_name("name").is_some_and(|name| {
                        java_node_text(name, source) == java_node_text(object, source)
                    })
            });
            let declarator = matching.next()?;
            matching
                .next()
                .is_none()
                .then(|| has_dimensions(declarator))
        }
        _ => None,
    }
}

/// The external type a receiver's written declared type spells, or `None` when
/// no external declaration names it.
///
/// Called only after workspace receiver typing produced nothing, so the
/// spelling here is by construction one that resolved to no indexed class. The
/// answer is the owner half of the canonical external-callee identity
/// `(language, owner FQN, member, arity, has_receiver)` that an activated
/// procedure summary binds by (#1978). A type-parameter spelling names no
/// class and a workspace-source resolution is not external, so both answer
/// `None` and the call keeps the identity-free boundary it had before.
///
/// `chain_budget` is spent only by the #2454 chained-call rung below, which
/// re-enters this function for the inner call's own receiver.
#[allow(clippy::too_many_arguments)]
fn java_external_receiver_owner_fqn(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    object: Node<'_>,
    member_name: &str,
    chain_budget: usize,
    call_arity: Option<usize>,
    pinned_input: Option<&brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput>,
    kind: JvmMemberKind,
) -> Option<JavaExternalOwner> {
    let object = java_resource_receiver(object, source);
    // Calls reached through a var initializer inherit their caller's snapshot.
    // A standalone field/member query pins one only if it reaches a creation.
    let locally_pinned = (pinned_input.is_none() && object.kind() == "object_creation_expression")
        .then(|| {
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(analyzer)
        });
    let pinned_input = pinned_input.or(locally_pinned.as_ref());
    let _local_scope = locally_pinned
        .as_ref()
        .map(|input| AnalyzerQueryScope::with_semantic_model_input(analyzer, input.clone()));
    // A qualified creation names a member of its enclosing expression's
    // type, not a same-named type imported at this use site.
    if object.kind() == "object_creation_expression" && !java_creation_starts_with_new(object) {
        return None;
    }
    let array_owner = || {
        // JLS 10.7: clone and length belong to the array itself. Resolve
        // inherited methods on the absolute root, never on the element
        // or a type named Object in the caller's scope.
        if member_name == "clone" || matches!(kind, JvmMemberKind::Field) || call_arity.is_none() {
            return None;
        }
        use crate::analyzer::jvm::external::{
            ConsumedJvmModels, ExplicitImportHit, QueryGapRecorder,
        };
        let root = brokk_bifrost_jvm::intrinsics::array_receiver_member_root(Language::Java)?;
        let hit = session.query_external_optional(|| {
            let packs = ConsumedJvmModels::read(analyzer);
            let external = match java.selected_jdk_identity_for_file(analyzer, file) {
                Some(digest) => java.external_declarations_for_jdk_identity(packs, &digest),
                None => java.external_declarations(packs),
            }?;
            Ok(external
                .resolve_canonical_jdk_owner(root)
                .map(ExplicitImportHit::Unshadowed)
                .or_else(|| {
                    external
                        .resolve_model_signature_type(&QueryGapRecorder::new(java), root, None)
                        .map(Into::into)
                }))
        })?;
        java_owner_of_external_type(
            analyzer,
            java,
            session,
            file,
            &hit,
            member_name,
            JavaExternalReceiverForm::BoundValue,
            call_arity,
            true,
            JvmMemberKind::Method,
        )
        .filter(|owner| owner.member_declared && owner.fqn == root)
        // JLS 10.7: no class can extend an array type, and the root's member
        // is the array's own, so it is the call's only runtime target.
        .map(|owner| owner.with_dispatch_closed(true))
    };
    if let Some(type_node) =
        java_receiver_type_node(analyzer, token, session, file, source, root, object)
    {
        // A declarator can add dimensions after the name (`String items[]`) or
        // a varargs `...`. `None` means no single declarator in the active
        // tree is known to own this type node, so neither the scalar nor the
        // array reading is proven: fail closed rather than guess.
        let extra_dimensions = match object.kind() {
            "identifier" | "resource" => {
                java_declarator_adds_dimensions(object, type_node, source)?
            }
            _ => false,
        };
        if extra_dimensions || java_type_node_is_array(type_node) {
            return array_owner();
        }
        let normalized = normalize_java_type_text(java_node_text(type_node, source));
        if !normalized.is_empty()
            && brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(
                type_node, source, normalized,
            )
            .is_none()
            && let Some(name) = java_use_site_type_name(type_node, source, normalized)
            && let Some(owner) = java_resolved_type_owner_fqn(
                analyzer,
                token,
                java,
                session,
                file,
                &name,
                JavaTypeSite::Written(Some(&UseSite {
                    token,
                    source,
                    node: type_node,
                })),
                member_name,
                java_type_node_receiver_form(object, type_node),
                call_arity,
                true,
                kind,
            )
        {
            // A written creation type cannot prove that construction succeeded.
            // Apply the scoped proof at the origin, including recursive var
            // initializers, before exporting the owner to any caller.
            if object.kind() == "object_creation_expression"
                && let Some(input) = pinned_input
                && let Some((_, evidence)) = java_certified_external_constructor(
                    analyzer, token, java, session, file, source, object, &owner.fqn, input,
                )
                && evidence.exact_external_call.is_none()
            {
                return None;
            }
            return Some(owner);
        }
    }
    // A `var` local writes no type: its static type is its initializer's
    // (JLS 14.4.1), so the ladder continues from that expression, as workspace
    // receiver typing does. The variable binds the name, so the type-name
    // tier below never applies to it. Only a value initializer types a
    // variable, and an anonymous class body makes the static type the
    // anonymous class rather than the class it names.
    if object.kind() == "identifier"
        && let JavaSimpleName::Local(Some(local)) = java_select_simple_name(
            analyzer,
            token,
            session,
            file,
            source,
            root,
            java_node_text(object, source),
            object.start_byte(),
        )
    {
        let initializer = match local {
            JavaLocalType::Varargs => return array_owner(),
            JavaLocalType::Initializer(initializer) => initializer,
            JavaLocalType::Declared(_) => return None,
        };
        let initializer = session.smallest_named_node_covering(
            root,
            initializer.start_byte,
            initializer.end_byte,
        )?;
        if initializer.kind() == "object_creation_expression"
            && initializer
                .named_children(&mut initializer.walk())
                .any(|child| child.kind() == "class_body")
        {
            return None;
        }
        return java_external_receiver_owner_fqn(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            root,
            initializer,
            member_name,
            chain_budget.checked_sub(1)?,
            call_arity,
            pinned_input,
            kind,
        )
        .filter(|owner| matches!(owner.form, JavaExternalReceiverForm::BoundValue));
    }
    // #2454: a receiver that is itself a call writes its type nowhere in the
    // reading file, so the written-type tier above answers nothing for it. Its
    // static type is the callee's *declared return type*, which the same
    // external declaration surface writes down --
    // `javax.servlet.ServletResponse.getWriter` returns `java.io.PrintWriter`
    // in the servlet artifact -- so the ladder simply continues from there.
    // #3522: the step carries whether that inner declaration is the one the
    // written call applies to. The canonical owner text still comes from the
    // declaration either way; only a proved step may support the outer call's
    // structured call evidence.
    if object.kind() == "method_invocation" {
        let returned = java_external_call_return_type_fqn(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            root,
            object,
            chain_budget,
        )?;
        return java_resolved_type_owner_fqn(
            analyzer,
            token,
            java,
            session,
            file,
            &JavaTypeName::from_normalized_spelling(&returned.fqn)?,
            returned
                .witness
                .as_ref()
                .map_or(JavaTypeSite::Written(None), JavaTypeSite::Derived),
            member_name,
            JavaExternalReceiverForm::BoundValue,
            call_arity,
            returned.proven,
            kind,
        )
        .map(|mut owner| {
            owner.identity_receiver_proven = false;
            owner
        });
    }
    // #2364: a method qualifier with no variable or field in scope is a
    // TypeName (JLS 6.5.2). Resolve the written spelling through imports and
    // the activated overlay so `URLDecoder.decode` carries the same owner FQN
    // as `java.net.URLDecoder.decode`.
    if matches!(object.kind(), "identifier" | "field_access") {
        let mut head = object;
        while head.kind() == "field_access" {
            head = head.child_by_field_name("object")?;
        }
        if head.kind() == "identifier" {
            let name = java_node_text(head, source);
            match java_select_simple_name(
                analyzer,
                token,
                session,
                file,
                source,
                root,
                name,
                head.start_byte(),
            ) {
                JavaSimpleName::Unbound => {}
                JavaSimpleName::Blocked(_) => {
                    session.unavailable("Java field hierarchy is unavailable");
                    return None;
                }
                _ => return None,
            }
            if java_static_import_binds_workspace_field(analyzer, token, session, file, name) {
                return None;
            }
        }
    }
    let spelling = match object.kind() {
        "identifier" | "field_access" | "scoped_type_identifier" | "type_identifier" => {
            java_node_text(object, source)
        }
        _ => return None,
    };
    let normalized = normalize_java_type_text(spelling);
    if normalized.is_empty() {
        return None;
    }
    let name = java_use_site_type_name(object, source, normalized)?;
    java_resolved_type_owner_fqn(
        analyzer,
        token,
        java,
        session,
        file,
        &name,
        JavaTypeSite::Written(Some(&UseSite {
            token,
            source,
            node: object,
        })),
        member_name,
        JavaExternalReceiverForm::TypeQualifier,
        call_arity,
        true,
        kind,
    )
}

/// Where the type name `java_resolved_type_owner_fqn` resolves comes from.
enum JavaTypeSite<'a, 'q> {
    /// Written in the source. The use site is absent when the caller holds no
    /// node, which keeps every external lookup recording every gap.
    Written(Option<&'a UseSite<'q>>),
    /// The canonical class a member signature of a witness-backed owner names.
    Derived(&'a crate::analyzer::jvm::external::UnshadowedJdkOwner),
}

/// The type name a use-site node writes, read from its AST. A node shape the
/// AST reader does not cover (it is not a name) falls back to the normalized
/// spelling the caller already derived from it.
fn java_use_site_type_name(node: Node<'_>, source: &str, normalized: &str) -> Option<JavaTypeName> {
    brokk_bifrost_jvm::java::graph::return_type::java_type_name_components(node, source)
        .and_then(JavaTypeName::from_components)
        .or_else(|| JavaTypeName::from_normalized_spelling(normalized))
}

fn java_type_node_receiver_form(object: Node<'_>, type_node: Node<'_>) -> JavaExternalReceiverForm {
    if type_node.id() == object.id()
        && matches!(
            object.kind(),
            "type_identifier" | "scoped_type_identifier" | "generic_type" | "annotated_type"
        )
    {
        JavaExternalReceiverForm::TypeQualifier
    } else {
        JavaExternalReceiverForm::BoundValue
    }
}

/// The fully-qualified name of the class an external call's declaration says it
/// returns (#2454), which is the static type of that call used as a receiver.
///
/// The call's own receiver is typed by the same ladder this feeds, so a chain
/// walks inward one call at a time until a rung grounds it in a written type or
/// a type name. Every step fails closed, and a step that fails ends the chain:
/// a call whose receiver names no external owner, a member no activated pack or
/// classpath artifact declares, and a declaration that writes no usable return
/// type all answer `None`, and the outer call keeps the identity-free boundary
/// it had.
///
/// The returned type is *proved* only when the written call's arity and
/// receiver shape select exactly one recorded signature and that signature
/// writes the type (#3522). `Factory.create(1).size()` where the surface
/// declares only `create()` still continues the ladder from the name the
/// declaration half wrote -- the canonical boundary text is unchanged -- but
/// the step is marked unproved, so the outer call cannot publish structured
/// evidence for itself on the strength of an inner call that does not apply.
///
/// The one call this cannot type is an unqualified one (`getWriter().println()`
/// inside the servlet itself): it has no receiver to resolve, so there is no
/// external owner to read a declaration from.
#[allow(clippy::too_many_arguments)]
fn java_external_call_return_type_fqn(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    call: Node<'_>,
    chain_budget: usize,
) -> Option<JavaExternalCallReturn> {
    let (owner, member) = java_external_invocation_member(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        root,
        call,
        chain_budget,
    )?;
    let external = session.query_external_optional(|| {
        java.external_declarations(crate::analyzer::jvm::external::ConsumedJvmModels::read(
            analyzer,
        ))
        .map(Some)
    })?;
    // A type a member signature of a witness-backed owner names derives a
    // witness: its members and member types are JDK too.
    let derived = |fqn: &str| {
        owner.witness.as_ref().and_then(|witness| {
            witness.signature_type(
                &external,
                &member,
                &brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named {
                    name: fqn.to_owned(),
                    arguments: Vec::new(),
                    nullable: false,
                },
            )
        })
    };
    if let Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. }) =
        java_selected_external_invocation_return_type(
            analyzer, file, source, call, &owner, &member, session,
        )
        && !name.is_empty()
    {
        return Some(JavaExternalCallReturn {
            witness: derived(&name),
            fqn: name,
            proven: true,
        });
    }
    member
        .declared_return_type_fqn()
        .map(|fqn| JavaExternalCallReturn {
            witness: derived(fqn),
            fqn: fqn.to_owned(),
            proven: false,
        })
}

/// Resolve the receiver and declared member once for both receiver chaining
/// and argument typing. The caller decides whether an unproved declaration is
/// useful as a navigation hint; conversion requires proved applicability.
#[allow(clippy::too_many_arguments)]
fn java_external_invocation_member(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    call: Node<'_>,
    chain_budget: usize,
) -> Option<(
    JavaExternalOwner,
    crate::analyzer::jvm::external::JvmExternalMember,
)> {
    let remaining = chain_budget.checked_sub(1)?;
    let member_name = java_node_text(call.child_by_field_name("name")?, source);
    if member_name.is_empty() {
        return None;
    }
    let object = call.child_by_field_name("object")?;
    let owner = java_external_receiver_owner_fqn(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        root,
        object,
        member_name,
        remaining,
        Some(argument_list_arity(call)),
        None,
        JvmMemberKind::Method,
    )?;
    let member = if let Some(witness) = owner.witness.as_ref() {
        session.query_external_optional(|| {
            let external = java.external_declarations(
                crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
            )?;
            Ok(external.resolve_member_of_unshadowed_owner(
                &crate::analyzer::jvm::external::QueryGapRecorder::new(java),
                witness,
                member_name,
                &java.package_name_of(file).unwrap_or_default(),
                JvmMemberKind::Method,
            ))
        })
    } else {
        session.query_optional_row(|| {
            java_resolve_member_with_selected_jdk(
                analyzer,
                token,
                java,
                file,
                &format!("{}.{member_name}", owner.fqn),
                None,
                JvmMemberKind::Method,
                session,
            )
        })
    }?;
    Some((owner, member))
}

/// The declared type of the external field a field access reads, such as
/// `java.util.Locale` for `java.util.Locale.US` (#12136). The qualifier is
/// typed by the same receiver ladder as an invocation's, with its shadowing
/// and depth bounds. Only a field whose own declaration writes its type
/// answers; a same-named method, an artifact field with no recorded type and
/// an unresolved qualifier answer nothing.
pub(crate) fn java_external_field_type(
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    access: Node<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::TypeRef> {
    if access.kind() != "field_access" || access.has_error() || access.is_missing() {
        return None;
    }
    let mut root = access;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let field = java_node_text(access.child_by_field_name("field")?, source);
    if field.is_empty() {
        return None;
    }
    let object = access.child_by_field_name("object")?;
    let owner = java_external_receiver_owner_fqn(
        java,
        token,
        java,
        session,
        file,
        source,
        root,
        object,
        field,
        JAVA_CHAINED_RECEIVER_LIMIT - 1,
        None,
        None,
        JvmMemberKind::Field,
    )?;
    let member = if let Some(witness) = owner.witness.as_ref() {
        session.query_external_optional(|| {
            let external = java.external_declarations(
                crate::analyzer::jvm::external::ConsumedJvmModels::read(java),
            )?;
            Ok(external.resolve_member_of_unshadowed_owner(
                &crate::analyzer::jvm::external::QueryGapRecorder::new(java),
                witness,
                field,
                &java.package_name_of(file).unwrap_or_default(),
                JvmMemberKind::Field,
            ))
        })
    } else {
        session.query_optional_row(|| {
            java_resolve_member_with_selected_jdk(
                java,
                token,
                java,
                file,
                &format!("{}.{field}", owner.fqn),
                None,
                JvmMemberKind::Field,
                session,
            )
        })
    }?;
    member.declared_field_type().cloned()
}

/// The full declared return term of a uniquely selected external invocation.
/// This is static typing evidence only; it does not close runtime dispatch.
/// Reuse the receiver ladder, including its shadowing and depth bounds, and
/// reject a name-only or incomplete overload selection.
pub(crate) fn java_external_invocation_return_type(
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::TypeRef> {
    if call.has_error() || call.is_missing() {
        return None;
    }
    let mut root = call;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let (owner, member) = java_external_invocation_member(
        java,
        token,
        java,
        session,
        file,
        source,
        root,
        call,
        JAVA_CHAINED_RECEIVER_LIMIT,
    )?;
    java_selected_external_invocation_return_type(
        java, file, source, call, &owner, &member, session,
    )
}

/// Derive a formal or return type witness from the written invocation's owner.
#[allow(clippy::too_many_arguments)]
pub(crate) fn java_external_signature_type_witness(
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
    type_ref: &brokk_bifrost_analysis::analyzer::semantic_model::TypeRef,
) -> Option<crate::analyzer::jvm::external::UnshadowedJdkOwner> {
    if call.kind() != "method_invocation" || call.has_error() || call.is_missing() {
        return None;
    }
    let mut root = call;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let (owner, member) = java_external_invocation_member(
        java,
        token,
        java,
        session,
        file,
        source,
        root,
        call,
        JAVA_CHAINED_RECEIVER_LIMIT,
    )?;
    let external = session.query_external_optional(|| {
        java.external_declarations(crate::analyzer::jvm::external::ConsumedJvmModels::read(
            java,
        ))
        .map(Some)
    })?;
    owner
        .witness
        .as_ref()?
        .signature_type(&external, &member, type_ref)
}

/// Both return consumers preserve receiver proof and select the same declared
/// return. Incomplete families can select only the shared exact-type case.
fn java_selected_external_invocation_return_type(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
    owner: &JavaExternalOwner,
    member: &crate::analyzer::jvm::external::JvmExternalMember,
    session: &JavaResolutionSession<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::TypeRef> {
    if !owner.receiver_proven {
        return None;
    }
    // Actual typing can re-enter this helper only for a strict child call.
    // Count enclosing invocations as well as the receiver ladder's own bound,
    // so a fresh argument query cannot reset an arbitrarily deep call chain.
    let mut ancestor = Some(call);
    let mut nesting = 0;
    while let Some(node) = ancestor {
        if node.kind() == "method_invocation" {
            nesting += 1;
            if nesting > JAVA_CHAINED_RECEIVER_LIMIT {
                return None;
            }
        }
        ancestor = node.parent();
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let actuals = arguments
        .named_children(&mut cursor)
        .filter(|actual| !actual.is_extra())
        .map(|actual| {
            crate::analyzer::java::legacy_static_argument_type(
                analyzer,
                file,
                actual,
                source,
                &session.type_names,
            )
            .unwrap_or(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Unknown)
        })
        .collect::<Vec<_>>();
    let instance_receiver = matches!(owner.form, JavaExternalReceiverForm::BoundValue);
    let returned = member
        .exact_return_type_for_argument_types(instance_receiver, &actuals)
        .or_else(|| {
            owner.applicable_parameter_count?;
            member.applicable_return_type(instance_receiver, actuals.len())
        })?;
    Some(
        crate::analyzer::jvm::external::normalize_jvm_model_type_ref(
            crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer).as_deref(),
            returned,
        ),
    )
}

// The ordinary type ladder can bind an import past an unresolved enclosing
// supertype. That answer is useful for navigation but cannot certify identity.
#[allow(clippy::too_many_arguments)]
fn java_identity_written_type_closed(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> bool {
    let Some(name) = java_use_site_type_name(
        node,
        source,
        normalize_java_type_text(java_node_text(node, source)),
    ) else {
        return false;
    };
    let normalized = name.render();
    let local = java_local_type_in_scope(analyzer, session, file, name.first(), node.start_byte());
    let env = SessionMemberTypeEnv::new(analyzer, java, session, token).with_site(file, node);
    let outcome =
        resolve_contextual_java_type(&env, file, &normalized, Some((source, node)), None, local);
    matches!(
        outcome,
        JavaContextualTypeOutcome::Resolved { .. }
            | JavaContextualTypeOutcome::ResolvedExternal { .. }
            | JavaContextualTypeOutcome::Unbound
    ) && !session.is_stopped()
        && session.open_supertype_gap().is_none()
}

/// Resolve a simple written type argument without erasing nested syntax.
fn java_simple_external_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::TypeRef> {
    if node.has_error()
        || node.is_missing()
        || !matches!(node.kind(), "type_identifier" | "scoped_type_identifier")
    {
        return None;
    }
    let name = java_use_site_type_name(
        node,
        source,
        normalize_java_type_text(java_node_text(node, source)),
    )?;
    if java_local_type_in_scope(analyzer, session, file, name.first(), node.start_byte()).is_some()
        || session.is_stopped()
    {
        return None;
    }
    if !java_identity_written_type_closed(analyzer, token, java, session, file, source, node) {
        return None;
    }
    let site = UseSite {
        token,
        source,
        node,
    };
    let TypeNameOutcome::Resolved(JavaTypeResolution::External(ty)) =
        java_resolve_type_with_selected_jdk(
            analyzer,
            token,
            java,
            file,
            &name,
            Some(&site),
            session,
        )
    else {
        return None;
    };
    Some(brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::named(ty.fqn()))
}

/// Standalone argument types only. Poly expressions require the target context,
/// so using a candidate's inferred type here would make overload selection circular.
#[allow(clippy::too_many_arguments)]
fn java_external_call_actual_types(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    call: Node<'_>,
    pattern_names: &HashSet<String>,
) -> Option<Vec<crate::analyzer::java::invocation::JavaTypedActual>> {
    use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.has_error() || arguments.is_missing() {
        return None;
    }
    let mut cursor = arguments.walk();
    let mut actuals = Vec::new();
    for actual in arguments.named_children(&mut cursor) {
        if !session.observe_cancellation() {
            return None;
        }
        if actual.is_extra() {
            continue;
        }
        let mut expression = actual;
        while expression.kind() == "parenthesized_expression" {
            if !session.observe_cancellation() {
                return None;
            }
            expression = expression.named_child(0)?;
        }
        if expression.has_error()
            || expression.is_missing()
            || !matches!(
                expression.kind(),
                "identifier"
                    | "class_literal"
                    | "string_literal"
                    | "text_block"
                    | "null_literal"
                    | "true"
                    | "false"
                    | "character_literal"
                    | "decimal_integer_literal"
                    | "hex_integer_literal"
                    | "octal_integer_literal"
                    | "binary_integer_literal"
                    | "decimal_floating_point_literal"
                    | "hex_floating_point_literal"
            )
        {
            return None;
        }
        // An identifier is independently typed only by a written
        // declaration. Inferred `var` and field chains may depend on
        // an arity-only call result, so they cannot certify overloads.
        if expression.kind() == "identifier" {
            let ty = java_independent_identifier_type(
                analyzer,
                token,
                session,
                file,
                source,
                root,
                expression,
                pattern_names,
            )?;
            if ty.kind() == "generic_type" {
                return None;
            }
            if matches!(
                ty.kind(),
                "type_identifier" | "scoped_type_identifier" | "annotated_type"
            ) && !java_identity_written_type_closed(
                analyzer, token, java, session, file, source, ty,
            ) {
                return None;
            }
            if matches!(ty.kind(), "type_identifier" | "scoped_type_identifier") {
                let name = java_use_site_type_name(
                    ty,
                    source,
                    normalize_java_type_text(java_node_text(ty, source)),
                )?;
                if java_local_type_in_scope(analyzer, session, file, name.first(), ty.start_byte())
                    .is_some()
                    || session.is_stopped()
                {
                    return None;
                }
            }
        }
        let ty = crate::analyzer::java::legacy_static_argument_with_provenance(
            analyzer,
            file,
            expression,
            source,
            &session.type_names,
        )?;
        if matches!(ty.ty, TypeRef::Unknown) {
            return None;
        }
        actuals.push(ty);
    }
    Some(actuals)
}

/// The static type one chained call hands its outer receiver, and whether the
/// declaration that wrote it is the one the written call applies to (#3522).
struct JavaExternalCallReturn {
    /// The class name the receiver ladder continues from.
    fqn: String,
    /// True only when one recorded signature accepts the inner call's written
    /// arity and receiver shape and that signature declares this exact type.
    /// A name-only reading of the first overload is not this proof.
    proven: bool,
    /// The derived witness of the returned class, when the owner had one and the
    /// signature names a JDK class in an unshadowable package.
    witness: Option<crate::analyzer::jvm::external::UnshadowedJdkOwner>,
}

#[allow(clippy::too_many_arguments)]
fn java_resolved_type_owner_fqn(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &JavaTypeName,
    site: JavaTypeSite<'_, '_>,
    member_name: &str,
    form: JavaExternalReceiverForm,
    call_arity: Option<usize>,
    receiver_proven: bool,
    kind: JvmMemberKind,
) -> Option<JavaExternalOwner> {
    let normalized = name.render();
    let normalized = normalized.as_str();
    if let JavaTypeSite::Written(Some(site)) = &site
        && (java_local_type_in_scope(
            analyzer,
            session,
            file,
            name.first(),
            site.node.start_byte(),
        )
        .is_some()
            || session.is_stopped())
    {
        return None;
    }
    let outcome = match site {
        // The name is the canonical class of a witness-backed signature: it is
        // already resolved, so no ladder runs.
        JavaTypeSite::Derived(witness) => TypeNameOutcome::Resolved(JavaTypeResolution::External(
            crate::analyzer::jvm::external::ExplicitImportHit::Unshadowed(witness.clone()),
        )),
        JavaTypeSite::Written(site) => session
            .query_optional_row(|| {
                Some(java_resolve_type_with_selected_jdk(
                    analyzer, token, java, file, name, site, session,
                ))
            })
            .unwrap_or(TypeNameOutcome::Unbound),
    };
    if session.is_stopped() {
        return None;
    }
    match Some(outcome) {
        // The ladder stopped on a bound miss, an ambiguity or an unresolved
        // inherited member type. The name is bound, so no fallback below may
        // name it.
        Some(TypeNameOutcome::Stopped) => return None,
        Some(TypeNameOutcome::Resolved(resolution)) => {
            let JavaTypeResolution::External(external_type) = resolution else {
                return None;
            };
            return java_owner_of_external_type(
                analyzer,
                java,
                session,
                file,
                &external_type,
                member_name,
                form,
                call_arity,
                receiver_proven,
                kind,
            );
        }
        // A bound miss still lets the import name its own target below: the
        // import is structured evidence of the owner whether or not any index
        // holds it.
        Some(TypeNameOutcome::BoundMiss | TypeNameOutcome::Unbound) | None => {}
    }
    // The overlay and jar index can both be empty in an inline fixture. An
    // explicit single-type import is still file-local structured evidence of
    // the owner FQN (#2364).
    if let Some(imported) =
        session.query_optional_row(|| java.explicit_imported_type_fqn(token, file, normalized))
    {
        return Some(
            JavaExternalOwner::type_only(imported, form).with_receiver_proof(receiver_proven),
        );
    }
    // java.lang is implicitly imported into every compilation unit. A golden
    // summary pack can be the only active external surface in a small fixture,
    // so no declaration fact exists for the ordinary type ladder to return.
    // The caller has already rejected value shadowing, and the runtime lookup
    // below asks the canonical summary index for an exact receiverless member;
    // it does not infer an owner from source text or a member-name match.
    if normalized.contains('.') {
        return None;
    }
    let owner = format!("java.lang.{normalized}");
    let models = analyzer.active_semantic_models()?;
    match models.has_receiverless_procedure_summary_member("java", &owner, member_name) {
        FamilyPresence::Present => Some(
            JavaExternalOwner::with_declared_member(owner, form, None, None)
                .with_receiver_proof(receiver_proven),
        ),
        FamilyPresence::Absent => None,
        // A partial summary set cannot rule the implicit owner out, so the
        // lookup ends unavailable instead of as an ordinary miss.
        FamilyPresence::Open(_) => {
            session.unavailable("jvm catalog rows unavailable");
            None
        }
    }
}

/// The owner of a call whose receiver type the ladder resolved to an external
/// type, with the member when the same declaration surface declares it.
#[allow(clippy::too_many_arguments)]
fn java_owner_of_external_type(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    external_type: &crate::analyzer::jvm::external::ExplicitImportHit,
    member_name: &str,
    form: JavaExternalReceiverForm,
    call_arity: Option<usize>,
    receiver_proven: bool,
    kind: JvmMemberKind,
) -> Option<JavaExternalOwner> {
    // #2371: an inherited member's canonical identity must name the type
    // that *declares* it, not the (sub)type the receiver was written as.
    // `HttpServletRequest.getParameter` is declared on `ServletRequest`.
    if let Some(member) = session.query_optional_row(|| {
        java_resolve_member_of_resolved_owner(
            analyzer,
            java,
            file,
            external_type,
            member_name,
            kind,
            session,
        )
    }) {
        // A written type or type name is proved by construction. A chained
        // receiver is proved only when every link inward selected one
        // applicable signature and took its declared return type (#3522),
        // so an inapplicable inner call cannot hand the outer call a
        // structured identity.
        let applicable = call_arity
            .filter(|_| !member.may_be_signature_polymorphic())
            .and_then(|arity| {
                member.applicable_parameter_count(
                    matches!(form, JavaExternalReceiverForm::BoundValue),
                    arity,
                )
            })
            .filter(|_| receiver_proven);
        let mut owner = JavaExternalOwner::with_declared_member(
            member
                .fqn()
                .rsplit_once('.')
                .map_or_else(|| member.fqn().to_owned(), |(owner, _)| owner.to_owned()),
            form,
            applicable,
            member.jdk_artifact_sha256().map(str::to_owned),
        )
        .with_receiver_proof(receiver_proven)
        .with_witness(external_type.witness())
        .with_dispatch_closed(applicable.and(call_arity).is_some_and(|arity| {
            member
                .non_overridable_at(matches!(form, JavaExternalReceiverForm::BoundValue), arity)
                .is_some()
        }));
        owner.resolved_hit = Some(external_type.clone());
        owner.declaration_is_abstract = applicable.and(call_arity).and_then(|arity| {
            member.abstract_at(matches!(form, JavaExternalReceiverForm::BoundValue), arity)
        });
        return Some(owner);
    }
    if session.is_stopped() {
        return None;
    }
    // A redacted hidden ancestor can make ordinary member lookup miss even
    // though the receiver type was resolved exactly. Preserve that type hit
    // for the independently certified inherited-family proof; the ordinary
    // member lookup remains a miss.
    let mut owner = JavaExternalOwner::type_only(external_type.fqn().to_owned(), form)
        .with_receiver_proof(receiver_proven)
        .with_witness(external_type.witness());
    owner.resolved_hit = Some(external_type.clone());
    Some(owner)
}

/// The written bound of a type-parameter receiver whose bound this file imports
/// from a package the workspace does not index.
///
/// Called only when receiver typing already produced nothing, so a bound named
/// here is by construction one that resolved to no indexed class. The import
/// tier is what separates a boundary from a misspelling: a bound with no import
/// behind it stays a plain miss.
#[expect(
    clippy::too_many_arguments,
    reason = "workspace and source lookup contexts are independent"
)]
fn java_imported_receiver_bound(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    object: Node<'_>,
) -> Option<String> {
    let type_node = java_receiver_type_node(analyzer, token, session, file, source, root, object)?;
    // An array of `T` has the array's members, not those of `T`'s bound.
    if java_type_node_is_array(type_node)
        || (matches!(object.kind(), "identifier" | "resource")
            && java_declarator_adds_dimensions(object, type_node, source) != Some(false))
    {
        return None;
    }
    let normalized = normalize_java_type_text(java_node_text(type_node, source));
    let parameter = brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(
        type_node, source, normalized,
    )?;
    brokk_bifrost_jvm::java::graph_support::java_type_parameter_bounds(parameter)
        .into_iter()
        .map(|bound| normalize_java_type_text(java_node_text(bound, source)))
        .find(|bound| java_import_boundary_for_type(analyzer, java, token, session, file, bound))
        .map(str::to_owned)
}

fn java_field_access_is_selector_receiver(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|parent| parent.kind() == "method_reference")
        || brokk_bifrost_jvm::java::declarations::java_field_access_is_selector_object(node)
}

/// The bare lookup can retain a candidate even when an inherited field
/// could obscure it. Apply the same head check as the member lookup.
#[allow(clippy::too_many_arguments)]
fn resolve_java_qualifier_head(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let outcome =
        resolve_java_bare_identifier(analyzer, token, java, session, file, source, root, node);
    if !matches!(
        outcome.status,
        DefinitionLookupStatus::Resolved
            | DefinitionLookupStatus::Incomplete
            | DefinitionLookupStatus::Ambiguous
            | DefinitionLookupStatus::UnresolvableImportBoundary
            | DefinitionLookupStatus::NoDefinition
    ) {
        return outcome;
    }
    let name = java_node_text(node, source);
    if let Err(blame) = java_qualifier_head_obscured_by_variable(
        analyzer, token, java, session, file, source, root, node, name,
    ) {
        if outcome.status == DefinitionLookupStatus::NoDefinition {
            return java_hierarchy_unavailable(&blame);
        }
        session.note_open_field_hierarchy(analyzer, &blame, name);
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
fn resolve_java_bare_identifier(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let name = java_node_text(node, source);
    if java_identifier_is_annotation_name(node) {
        match java_contextual_type_at_site(analyzer, token, java, session, file, source, name, node)
        {
            JavaContextualTypeOutcome::Resolved { unit, tier } => {
                crate::analyzer::java::imports::trace_tier(name, std::slice::from_ref(&unit), tier);
                return candidates_outcome(vec![unit]);
            }
            JavaContextualTypeOutcome::Ambiguous(units) => {
                crate::analyzer::java::imports::trace_tier(
                    name,
                    &units,
                    PrecedenceTier::InheritedMember,
                );
                return candidates_outcome(units);
            }
            JavaContextualTypeOutcome::Incomplete(blame) => {
                return java_hierarchy_unavailable(&blame);
            }
            JavaContextualTypeOutcome::AmbiguousExternal(resolutions) => {
                return ambiguous_external_type_outcome(name, resolutions);
            }
            JavaContextualTypeOutcome::ResolvedExternal { external, .. } => {
                return external_type_boundary_outcome(external.fqn());
            }
            JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
            | JavaContextualTypeOutcome::ShadowedByTypeParameter => {
                return no_definition(
                    "no_indexed_definition",
                    format!("`{name}` did not resolve to an indexed Java type"),
                );
            }
            JavaContextualTypeOutcome::Unbound | JavaContextualTypeOutcome::OpenSupertype(_) => {}
        }
        let candidates =
            session.resolve_type_name_candidates_in_file(analyzer, token, java, file, name);
        if !candidates.is_empty() {
            return candidates_outcome(candidates);
        }
        return java_bare_name_static_import_or_boundary(
            analyzer, token, java, session, file, name,
        );
    }
    // JLS 6.4.2 (obscuring) and 6.5.2 (ambiguous names): outside a type context
    // a simple name denotes a variable whenever one is in scope -- a local, a
    // parameter, or a field of the enclosing class, inherited ones included --
    // and the same-named type only when none is. A qualifier head
    // (`Widget.CONST`, `Widget.of()`, `Widget::run`) is an ambiguous name and
    // takes the same order. The inverse usage scan already refuses such a site
    // as a type reference, so resolving the type first made the two surfaces
    // disagree (#1754).
    let locally_bound =
        java_local_binding_before(session, file, source, root, name, node.start_byte())
            || java_matching_lambda_parameter(session, root, source, name, node.start_byte())
                .is_some();
    if !locally_bound {
        let (initial_static_context, outer_static_context) =
            session.enclosing_static_context(analyzer, file, node);
        let outcome = java_member_candidates_in_enclosing_chain(
            analyzer,
            token,
            session,
            session.enclosing_units(analyzer, file, node.start_byte()),
            initial_static_context,
            outer_static_context,
            name,
            JavaMemberLookupKind::Field,
            None,
            None,
            Some(node),
        )
        .outcome;
        if outcome.status != DefinitionLookupStatus::NoDefinition {
            return outcome;
        }
    }
    if locally_bound {
        return no_definition(
            "local_binding",
            format!("`{name}` resolves to a local Java binding"),
        );
    }
    if java_static_import_has_workspace_field(java, token, session, file, name) {
        return java_bare_name_static_import_or_boundary(
            analyzer, token, java, session, file, name,
        );
    }
    if java_bare_identifier_can_denote_type(node) {
        match java_contextual_type_at_site(analyzer, token, java, session, file, source, name, node)
        {
            JavaContextualTypeOutcome::Resolved { unit, tier } => {
                crate::analyzer::java::imports::trace_tier(name, std::slice::from_ref(&unit), tier);
                return candidates_outcome(vec![unit]);
            }
            JavaContextualTypeOutcome::Ambiguous(units) => {
                crate::analyzer::java::imports::trace_tier(
                    name,
                    &units,
                    PrecedenceTier::InheritedMember,
                );
                return candidates_outcome(units);
            }
            JavaContextualTypeOutcome::Incomplete(blame) => {
                return java_hierarchy_unavailable(&blame);
            }
            JavaContextualTypeOutcome::AmbiguousExternal(resolutions) => {
                return ambiguous_external_type_outcome(name, resolutions);
            }
            JavaContextualTypeOutcome::ResolvedExternal { external, .. } => {
                return external_type_boundary_outcome(external.fqn());
            }
            JavaContextualTypeOutcome::MissingMemberOfBoundPrefix => {
                return no_definition(
                    "no_indexed_definition",
                    format!("`{name}` did not resolve to an indexed Java type"),
                );
            }
            JavaContextualTypeOutcome::ShadowedByTypeParameter => {
                let is_selector_qualifier = java_field_access_is_selector_receiver(node)
                    || node.parent().is_some_and(|parent| {
                        parent.kind() == "method_invocation"
                            && parent.child_by_field_name("object") == Some(node)
                    });
                if is_selector_qualifier {
                    return no_definition(
                        "no_indexed_definition",
                        format!("`{name}` did not resolve to an indexed Java type"),
                    );
                }
                return java_bare_name_static_import_or_boundary(
                    analyzer, token, java, session, file, name,
                );
            }
            // An open supertype may declare an obscuring field or member type.
            // A file-tier candidate is incomplete; a miss stays unavailable.
            JavaContextualTypeOutcome::OpenSupertype(open) => {
                if node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "method_reference")
                {
                    return java_hierarchy_unavailable(&open.declaration);
                }

                return java_file_level_unique_type(
                    analyzer,
                    token,
                    java,
                    session,
                    file,
                    name,
                    Some((source, node)),
                )
                .map_or_else(
                    || java_hierarchy_unavailable(&open.declaration),
                    |unit| candidates_outcome(vec![unit]),
                );
            }
            JavaContextualTypeOutcome::Unbound => {}
        }
        if let Some(unit) = java_file_level_unique_type(
            analyzer,
            token,
            java,
            session,
            file,
            name,
            Some((source, node)),
        ) {
            return candidates_outcome(vec![unit]);
        }
    }
    java_bare_name_static_import_or_boundary(analyzer, token, java, session, file, name)
}

/// tree-sitter-java spells every Java type reference as `type_identifier`,
/// `scoped_type_identifier` or `generic_type` -- except an annotation name,
/// which is a plain `identifier`. So this is the complete set of type contexts
/// a bare-identifier reference site can sit in; everything else that reaches
/// [`resolve_java_bare_identifier`] is an expression name or an ambiguous-name
/// qualifier, where a variable in scope wins over a same-named type.
fn java_identifier_is_annotation_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        matches!(parent.kind(), "annotation" | "marker_annotation")
            && parent.child_by_field_name("name") == Some(node)
    })
}

/// Under JLS 6.5.1, an `identifier` outside an annotation name can denote a
/// type only when it sits in an `AmbiguousName` qualifier position (`Files.x`,
/// `Files.read()`, `Files::read`, `@Outer.Marker`) or in one of the grammar's
/// non-`type_identifier` type positions (`record_pattern` and module `uses` /
/// `provides` directives). A standalone `ExpressionName` (`return shared;`)
/// denotes a value, never a type, so it must not enter type lookup or report
/// incomplete hierarchy facts from the type tier.
fn java_bare_identifier_can_denote_type(node: Node<'_>) -> bool {
    if brokk_bifrost_jvm::java::graph::resolver::is_record_pattern_type_reference(node)
        || brokk_bifrost_jvm::java::graph::resolver::is_module_type_reference(node)
    {
        return true;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "method_invocation" => parent.child_by_field_name("object") == Some(node),
        "field_access" => parent.child_by_field_name("object") == Some(node),
        "method_reference" => java_method_reference_receiver_contains_focus(parent, node),
        "scoped_identifier" | "class_literal" => true,
        _ => false,
    }
}

/// The last two tiers a bare Java name falls through to once neither a
/// variable, a member of the enclosing class, nor a type name claimed it:
/// static imports, then the import-boundary gate.
fn java_bare_name_static_import_or_boundary(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &str,
) -> DefinitionLookupOutcome {
    let static_import = java_static_import_candidates(
        analyzer,
        token,
        session,
        file,
        name,
        JavaMemberLookupKind::Field,
        None,
        None,
    );
    if static_import.outcome.status != DefinitionLookupStatus::NoDefinition {
        return static_import.outcome;
    }
    // Workspace gate is the negation of the fused import-boundary predicate.
    gated_boundary(
        || !java_import_boundary_for_type(analyzer, java, token, session, file, name),
        format!("`{name}` appears to cross a Java import boundary not indexed in this workspace"),
        // A bare name falls through the variable, member and type tiers before
        // reaching this gate, so its unit kind is not pinned down.
        UnindexedClaim::external_boundary(name, ClaimSubjectRole::Any),
        "no_indexed_definition",
        format!("`{name}` did not resolve to an indexed Java definition"),
    )
}

/// Resolve a case label written as a simple name.
///
/// JLS 14.11: when the switch selector has enum type, a case label spelled as a
/// simple name denotes a constant of *that* enum type, and the name is resolved
/// in the enum's member scope. The ordinary lexical scope is never consulted, so
/// an import, a field or a local of the same spelling cannot claim the label.
///
/// Resolving a label as an ordinary expression name is exactly what the rank-31+
/// census caught at 63a1912a: 18 Java label defects, 16 of them returning no
/// definition for a constant the selector's enum plainly declares, and 2 binding
/// to an imported class the label merely shares a spelling with (#2043). The
/// ordinary path is therefore not a fallback once the selector's type is known:
/// a constant the enum does not declare is a miss, not an invitation to look
/// somewhere else.
#[allow(clippy::too_many_arguments)]
fn resolve_java_switch_label(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let name = java_node_text(node, source);
    match java_switch_selector_type(analyzer, token, java, session, file, source, root, node) {
        Err(refusal) => *refusal,
        Ok(JavaSwitchSelectorType::Indexed(owner)) => java_member_candidates(
            analyzer,
            token,
            session,
            &owner,
            name,
            JavaMemberLookupKind::Field,
            None,
            None,
        ),
        Ok(JavaSwitchSelectorType::ConstantVariable) => {
            resolve_java_bare_identifier(analyzer, token, java, session, file, source, root, node)
        }
        Ok(JavaSwitchSelectorType::Unknown) => no_definition(
            "unresolved_switch_selector_type",
            format!(
                "`{name}` is a Java case label whose switch selector type did not resolve, so the enum scope that binds it is unknown"
            ),
        ),
    }
}

/// What the static type of a switch selector says about how a case label
/// written as a simple name binds.
enum JavaSwitchSelectorType {
    /// The selector's type is a type this workspace indexes. JLS 14.11 admits
    /// four selector families: an enum, `String`, an integral primitive or its
    /// box, and, in a pattern switch, any reference type. Only the enum both
    /// names a workspace declaration and admits a simple-name label -- a
    /// pattern switch spells its labels as `pattern` nodes, which never reach
    /// here -- so the label binds in this type's member scope.
    Indexed(CodeUnit),
    /// The selector's type is one of the JLS 14.11 non-enum selector types. A
    /// simple-name label on such a switch is a constant variable, which the
    /// ordinary lexical scope resolves.
    ConstantVariable,
    /// The selector's static type was not determined, so no scope is known to
    /// bind the label.
    Unknown,
}

/// The JLS 14.11 selector types on which a simple-name case label denotes a
/// constant variable rather than an enum constant. `long`, `float`, `double`
/// and `boolean` are absent because a switch may not select on them at all.
const JAVA_CONSTANT_VARIABLE_SELECTOR_TYPES: &[&str] = &[
    "char",
    "byte",
    "short",
    "int",
    "Character",
    "Byte",
    "Short",
    "Integer",
    "String",
];

#[allow(clippy::too_many_arguments)]
fn java_switch_selector_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    label: Node<'_>,
) -> Result<JavaSwitchSelectorType, Box<DefinitionLookupOutcome>> {
    if !session.charge_scope_step() {
        return Ok(JavaSwitchSelectorType::Unknown);
    }
    let Some(selector) =
        brokk_bifrost_jvm::java::graph_support::java_switch_selector_expression(label)
    else {
        return Ok(JavaSwitchSelectorType::Unknown);
    };
    if let Some(owner) =
        java_sole_receiver_type(analyzer, token, session, file, source, root, selector)?
    {
        return Ok(JavaSwitchSelectorType::Indexed(owner.unit));
    }
    if let Some(type_text) = java_expression_type_text(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        root,
        selector,
        selector.start_byte(),
    )? {
        return Ok(match java_raw_type_name(&type_text) {
            Some(raw) if JAVA_CONSTANT_VARIABLE_SELECTOR_TYPES.contains(&raw.as_str()) => {
                JavaSwitchSelectorType::ConstantVariable
            }
            // A named reference type this workspace does not index. It could be
            // an enum whose constants live outside the workspace, so nothing
            // here proves the label is a constant variable.
            _ => JavaSwitchSelectorType::Unknown,
        });
    }
    // No declaration names this selector's type, so the only remaining evidence
    // is the operator the selector applies. Java has no operator overloading:
    // an arithmetic, bitwise or shift result and a primitive cast are numeric
    // or `String`, never an enum. Every other shape -- an array access, a
    // conditional, an unresolved call -- can be enum-typed and stays unknown.
    Ok(match selector.kind() {
        "binary_expression" | "unary_expression" => JavaSwitchSelectorType::ConstantVariable,
        "cast_expression" => match selector.child_by_field_name("type") {
            Some(type_node)
                if matches!(type_node.kind(), "integral_type" | "floating_point_type") =>
            {
                JavaSwitchSelectorType::ConstantVariable
            }
            _ => JavaSwitchSelectorType::Unknown,
        },
        _ => JavaSwitchSelectorType::Unknown,
    })
}

/// Where a Java type spelling is written.
///
/// The scope that resolves a spelling travels with it: a simple name means
/// whatever its own compilation unit's nesting, imports and package say, and a
/// type parameter is in scope only inside the declaration that writes it. The
/// byte range addresses the spelling's node in that file's tree, so a spelling
/// that outlives the tree it came from can be resolved again later (#2048).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct JavaTypeSpelling {
    file: ProjectFile,
    start_byte: usize,
    end_byte: usize,
}

/// A receiver's generic argument is either a live AST spelling from the active
/// query file or a source-arena node from a mounted foreign file. The latter is
/// an explicit producer link, so foreign substitution never reparses or
/// reconciles a name/range against a new tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum JavaTypeArgument {
    /// An unavailable slot, including an inferred diamond. Only a written
    /// type without an argument list has an empty argument vector.
    Unknown,
    /// Temporary slot in a method return, consumed by projection.
    Owner(usize),
    Active(JavaTypeSpelling),
    Captured {
        file: ProjectFile,
        type_id: JavaSourceTypeId,
    },
}

impl JavaTypeSpelling {
    fn new(file: &ProjectFile, node: Node<'_>) -> Self {
        Self {
            file: file.clone(),
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
        }
    }
}

/// A local's declared type or the exact initializer that supplies `var`'s type.
/// Keeping the alternatives distinct prevents expression bytes from being
/// interpreted as a written type by annotation-only consumers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum JavaLocalType {
    Varargs,
    Declared(JavaTypeSpelling),
    Initializer(JavaTypeSpelling),
}

/// A class a Java receiver's static type gives member lookup, with the type
/// arguments the receiver's spelling supplied.
///
/// Member lookup runs against `unit`. `arguments` keeps the spelling's type
/// arguments in declaration order so a member whose declared return type names
/// one of `unit`'s own type parameters can be substituted (JLS 4.5.2) instead
/// of stopping at a spelling no class carries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct JavaReceiverType {
    unit: CodeUnit,
    arguments: JavaReceiverTypeArguments,
}

/// What a receiver's spelling says about its type arguments. Only `Absent`
/// proves a raw use (JLS 4.8), and only for a generic class.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum JavaReceiverTypeArguments {
    /// The type was written without an argument list.
    Absent,
    /// The type was written with an argument list. A diamond lists one
    /// `Unknown`, so it is never raw.
    Listed(Vec<JavaTypeArgument>),
    /// The walk did not read the receiver's arguments, so the receiver may be
    /// raw or parameterized.
    Unread,
}

impl JavaReceiverType {
    /// A receiver whose type supplies no type arguments this walk can read.
    fn plain(unit: CodeUnit) -> Self {
        Self {
            unit,
            arguments: JavaReceiverTypeArguments::Unread,
        }
    }

    fn forget_listed_arguments(&mut self) {
        if matches!(self.arguments, JavaReceiverTypeArguments::Listed(_)) {
            self.arguments = JavaReceiverTypeArguments::Unread;
        }
    }

    fn listed_arguments_mut(&mut self) -> &mut [JavaTypeArgument] {
        match &mut self.arguments {
            JavaReceiverTypeArguments::Listed(arguments) => arguments,
            JavaReceiverTypeArguments::Absent | JavaReceiverTypeArguments::Unread => &mut [],
        }
    }
}

fn java_push_receiver_type(types: &mut Vec<JavaReceiverType>, candidate: JavaReceiverType) {
    if !types.contains(&candidate) {
        types.push(candidate);
    }
}

enum JavaTypeQualifier {
    Resolved(CodeUnit),
    Incomplete(CodeUnit),
    Blocked,
    Unbound,
}

/// A qualifier is a type only after the normal value-shadowing and hierarchy
/// checks complete. An incomplete lookup must never be used as proof.
pub(crate) fn java_receiver_is_type_qualifier(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    object: Node<'_>,
) -> bool {
    matches!(
        java_type_qualifier(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            brokk_bifrost_core::analyzer::tree_walk::root_node(object),
            object
        ),
        JavaTypeQualifier::Resolved(_)
    ) && !session.is_stopped()
}

/// Resolve a method or field's syntactic type qualifier through its AST
/// components. A lexical value, enclosing/inherited field, or static-imported
/// field with the first component's spelling takes precedence over a
/// package/type path (JLS 6.4.2, 6.5.2), including a value whose own type is
/// unresolved.
#[allow(clippy::too_many_arguments)]
fn java_type_qualifier(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    object: Node<'_>,
) -> JavaTypeQualifier {
    let mut components = Vec::new();
    let mut stack = vec![object];
    while let Some(node) = stack.pop() {
        if !session.charge_scope_step() {
            return JavaTypeQualifier::Unbound;
        }
        match node.kind() {
            "identifier" | "type_identifier" => components.push(java_node_text(node, source)),
            "field_access" => {
                let (Some(field), Some(inner_object)) = (
                    node.child_by_field_name("field"),
                    node.child_by_field_name("object"),
                ) else {
                    return JavaTypeQualifier::Unbound;
                };
                stack.push(field);
                stack.push(inner_object);
            }
            _ => return JavaTypeQualifier::Unbound,
        }
    }
    let Some(first) = components.first().copied() else {
        return JavaTypeQualifier::Unbound;
    };
    let obscured = java_qualifier_head_obscured_by_variable(
        analyzer, token, java, session, file, source, root, object, first,
    );
    if matches!(obscured, Ok(true)) {
        return JavaTypeQualifier::Unbound;
    }
    let joined = components.join(".");
    // Preserve contextual type diagnostics even when the field hierarchy
    // independently prevents using that type as an expression qualifier.
    let contextual = java_contextual_type_at_site(
        analyzer, token, java, session, file, source, &joined, object,
    );
    if let Err(blame) = obscured {
        return JavaTypeQualifier::Incomplete(blame);
    }
    match contextual {
        JavaContextualTypeOutcome::Resolved { unit, .. } => JavaTypeQualifier::Resolved(unit),
        JavaContextualTypeOutcome::Incomplete(blame) => JavaTypeQualifier::Incomplete(blame),
        // In an expression a field obscures a type or package of the same
        // name (JLS 6.4.2), and a supertype nothing resolves may declare
        // that field as well as a member type. The field lookup cannot see
        // through it, so the open supertype stays a refusal here.
        JavaContextualTypeOutcome::OpenSupertype(open) => {
            JavaTypeQualifier::Incomplete(open.declaration)
        }
        JavaContextualTypeOutcome::Ambiguous(_)
        | JavaContextualTypeOutcome::AmbiguousExternal(_)
        | JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
        | JavaContextualTypeOutcome::ShadowedByTypeParameter => JavaTypeQualifier::Blocked,
        // An inherited external member type is a valid type qualifier whose
        // member lookup proceeds through `java_unresolved_receiver_outcome`.
        JavaContextualTypeOutcome::ResolvedExternal { .. } => JavaTypeQualifier::Unbound,
        JavaContextualTypeOutcome::Unbound => java_file_level_unique_type(
            analyzer,
            token,
            java,
            session,
            file,
            &joined,
            Some((source, object)),
        )
        .map_or(JavaTypeQualifier::Unbound, JavaTypeQualifier::Resolved),
    }
}

#[allow(clippy::too_many_arguments)]
fn java_qualifier_head_obscured_by_variable(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    object: Node<'_>,
    first: &str,
) -> Result<bool, CodeUnit> {
    if java_bindings_before_scoped(session, file, source, root, object.start_byte())
        .is_shadowed(first)
        || java_matching_lambda_parameter(session, root, source, first, object.start_byte())
            .is_some()
    {
        return Ok(true);
    }
    match java_enclosing_or_inherited_field(
        analyzer,
        token,
        session,
        file,
        first,
        object.start_byte(),
    )? {
        // An ambiguous inherited field reference still denotes a variable,
        // not the type; the member chain reports the ambiguity when the head
        // itself is resolved.
        JavaEnclosingField::Unique(..) | JavaEnclosingField::Ambiguous => return Ok(true),
        JavaEnclosingField::None => {}
    }
    Ok(java_static_import_has_workspace_field(
        java, token, session, file, first,
    ))
}

/// The surviving field candidates named `field_name` visible at a site:
/// none, exactly one declaration, or several that no hiding rule separates
/// (JLS 8.3, 6.4.2).
enum JavaEnclosingField {
    None,
    Unique(CodeUnit, CodeUnit),
    Ambiguous,
}

/// Resolve an unqualified or `this` field through the request-scoped field
/// lookup, and require its owner to be the caller's innermost class.
pub(crate) fn java_field_is_own(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    operand: Node<'_>,
    declarator: Node<'_>,
) -> bool {
    let (name, unqualified) = if operand.kind() == "identifier" {
        (operand, true)
    } else if operand.kind() == "field_access"
        && operand
            .child_by_field_name("object")
            .is_some_and(|n| n.kind() == "this")
    {
        let Some(name) = operand.child_by_field_name("field") else {
            return false;
        };
        (name, false)
    } else {
        return false;
    };
    let root = brokk_bifrost_core::analyzer::tree_walk::root_node(operand);
    let spelling = java_node_text(name, source);
    if unqualified
        && !matches!(
            brokk_bifrost_analysis::analyzer::lexical_definitions::resolve_lexical_binding_with_visibility(
                Language::Java, root, source, name.start_byte(), name.end_byte(), spelling,
            ),
            Ok(None)
        )
    {
        return false;
    }
    if unqualified
        && (java_local_binding_before(session, file, source, root, spelling, operand.start_byte())
            || java_matching_lambda_parameter(
                session,
                root,
                source,
                spelling,
                operand.start_byte(),
            )
            .is_some())
    {
        return false;
    }
    let owners = session.enclosing_units(analyzer, file, operand.start_byte());
    let Some(own) = owners.first() else {
        return false;
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let Ok(JavaEnclosingField::Unique(owner, field)) = java_enclosing_or_inherited_field(
        analyzer,
        scope.token(),
        session,
        file,
        spelling,
        operand.start_byte(),
    ) else {
        return false;
    };
    if &owner != own || field.source() != file || session.is_stopped() {
        return false;
    }
    let ranges = session.ranges(analyzer, &field);
    !session.is_stopped()
        && ranges.len() == 1
        && ranges[0].start_byte <= declarator.start_byte()
        && ranges[0].end_byte >= declarator.end_byte()
}

/// A declaration hides more distant fields on that path (JLS 8.3).
fn java_open_field_hierarchy(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    member: &str,
    external: impl Fn(&JavaAnalyzer, &ProjectFile, &str) -> bool,
) -> Option<JavaHierarchyCoverage> {
    let coverage = java_hierarchy_supertype_coverage(
        analyzer,
        token,
        session,
        owner,
        |unit| {
            !java_owned_member_candidates(
                session.fqn(&format!("{}.{member}", unit.fq_name())),
                JavaMemberLookupKind::Field,
                unit,
            )
            .is_empty()
        },
        external,
    );
    matches!(
        coverage.kind,
        JavaHierarchySupertypeCoverage::Unindexed | JavaHierarchySupertypeCoverage::Unknown
    )
    .then_some(coverage)
}

/// Err identifies an open hierarchy. Only a proven miss permits fallback
/// to an enclosing field, static import or type of the same name.
fn java_enclosing_or_inherited_field(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    field_name: &str,
    byte: usize,
) -> Result<JavaEnclosingField, CodeUnit> {
    java_enclosing_or_inherited_field_until(
        analyzer,
        token,
        session,
        file,
        field_name,
        byte,
        &mut |_| false,
    )
}

/// [`java_enclosing_or_inherited_field`], stopping with no field before the
/// first enclosing class for which `stop_before` holds: a local declared in
/// that class's body hides its fields and every outer one.
fn java_enclosing_or_inherited_field_until(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    field_name: &str,
    byte: usize,
    stop_before: &mut dyn FnMut(&CodeUnit) -> bool,
) -> Result<JavaEnclosingField, CodeUnit> {
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    let support: &dyn BoundedDefinitionLookup = session;
    for enclosing in session.enclosing_units(analyzer, file, byte) {
        if !session.charge_scope_step() {
            return Err(enclosing);
        }
        if stop_before(&enclosing) {
            return Ok(JavaEnclosingField::None);
        }
        let own = java_owned_member_candidates(
            support.fqn(&format!("{}.{field_name}", enclosing.fq_name())),
            JavaMemberLookupKind::Field,
            &enclosing,
        );
        if let Some(found) = own.into_iter().next() {
            return Ok(JavaEnclosingField::Unique(enclosing, found));
        }
        let Some(provider) = analyzer.type_hierarchy_provider() else {
            return Err(enclosing);
        };
        let mut seen = HashSet::default();
        seen.insert(enclosing.clone());
        let mut queue = VecDeque::from(
            session
                .direct_ancestors(analyzer, provider, &enclosing)
                .map_err(|_| enclosing.clone())?,
        );
        let mut survivors: Vec<(CodeUnit, CodeUnit)> = Vec::new();
        while let Some(ancestor) = queue.pop_front() {
            if !session.observe_cancellation() {
                return Err(enclosing);
            }
            if !seen.insert(ancestor.clone()) {
                continue;
            }
            let candidates = java_owned_member_candidates(
                support.fqn(&format!("{}.{field_name}", ancestor.fq_name())),
                JavaMemberLookupKind::Field,
                &ancestor,
            );
            if !candidates.is_empty() {
                for candidate in candidates {
                    let vis = java_signature_metadata(analyzer, Some(session), &candidate)
                        .first()
                        .and_then(|meta| meta.callable_declared_visibility());
                    let inheritable = match vis {
                        Some(
                            DeclaredVisibility::Private | DeclaredVisibility::PrivateProtected,
                        ) => false,
                        Some(
                            DeclaredVisibility::PackagePrivate | DeclaredVisibility::CrateOrModule,
                        ) => candidate.package_name() == enclosing.package_name(),
                        _ => true,
                    };
                    if inheritable {
                        survivors.push((ancestor.clone(), candidate));
                    }
                }
                // A supertype's own field declaration (even private) hides farther fields (JLS 8.3).
                continue;
            }
            let next = session
                .direct_ancestors(analyzer, provider, &ancestor)
                .map_err(|_| ancestor.clone())?;
            queue.extend(next);
        }
        if let Some(open) = java_open_field_hierarchy(
            analyzer,
            token,
            session,
            &enclosing,
            field_name,
            |java, file, raw| {
                // The contextual ladder can leave imports and qualified names unbound.
                // Only this walk accepts external proof. Bare fields must stay open
                // because we do not read fields of external supertypes yet (#22262).
                JavaTypeName::from_normalized_spelling(raw).is_some_and(|name| {
                    matches!(
                        java_resolve_type_with_selected_jdk(
                            analyzer, token, java, file, &name, None, session
                        ),
                        TypeNameOutcome::Resolved(JavaTypeResolution::External(_))
                    )
                })
            },
        ) {
            return Err(open.cause.map_or(enclosing, |cause| cause.owner));
        }
        // JLS 8.3 and 6.4.2: hiding applies along a path only. The walk stops
        // each branch at the first supertype declaring the name, so every
        // survivor is inherited along some path, and distinct survivors are
        // an ambiguous reference even when one owner is a supertype of
        // another (`class C implements I, J` with `J extends I`, both
        // declaring the field). `seen` inherits a declaration reached by
        // several paths once.
        if session.is_stopped() {
            return Err(enclosing);
        }
        match survivors.len() {
            0 => {}
            1 => {
                let (declaring_owner, field) = survivors.remove(0);
                return Ok(JavaEnclosingField::Unique(declaring_owner, field));
            }
            _ => return Ok(JavaEnclosingField::Ambiguous),
        }
    }
    Ok(JavaEnclosingField::None)
}

/// Whether a static import could actually bring this field into scope: only
/// accessible static members are imported (JLS 7.5.3), so a private or
/// instance field of the owner must not obscure a type of the same name.
/// A field without recorded modifiers keeps the answer: the workspace parser
/// publishes them, and dropping the obscuring signal on absent metadata would
/// silently revert to treating the name as a type.
fn java_static_import_field_is_imported(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file_package: &str,
    candidate: &CodeUnit,
) -> bool {
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    let metadata = java_signature_metadata(analyzer, Some(session), candidate);
    let Some(meta) = metadata.first() else {
        return true;
    };
    if !meta.field_is_static() {
        return false;
    }
    match meta.callable_declared_visibility() {
        Some(DeclaredVisibility::Private | DeclaredVisibility::PrivateProtected) => false,
        Some(DeclaredVisibility::PackagePrivate | DeclaredVisibility::CrateOrModule) => {
            candidate.package_name() == file_package
        }
        _ => true,
    }
}

fn java_static_imported_workspace_fields(
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &str,
) -> Vec<CodeUnit> {
    session.record_static_member(token, java, file, name);
    let support: &dyn BoundedDefinitionLookup = session;
    let file_package = java.package_name_of(file).unwrap_or_default();
    let mut fields = Vec::new();
    for import in session.import_infos(token, java, file) {
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        if path.kind
            != Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::StaticMember)
        {
            continue;
        }
        if import.is_wildcard {
            let owner = path.render_segments(".");
            let mut owner_fields = java_filter_member_candidates(
                support.fqn(&format!("{owner}.{name}")),
                JavaMemberLookupKind::Field,
            );
            if owner_fields.is_empty()
                && let Some((leaf, outer_segments)) = path.segments.split_last()
                && !outer_segments.is_empty()
            {
                owner_fields = java_filter_member_candidates(
                    support.fqn(&format!("{}${leaf}.{name}", outer_segments.join("."))),
                    JavaMemberLookupKind::Field,
                );
            }
            fields.extend(owner_fields.into_iter().filter(|candidate| {
                java_static_import_field_is_imported(java, session, &file_package, candidate)
            }));
            continue;
        }
        let Some((imported_member, owner_segments)) = path.segments.split_last() else {
            continue;
        };
        if owner_segments.is_empty() || imported_member != name {
            continue;
        }
        let owner = owner_segments.join(".");
        let path_fqn = path.render_segments(".");
        let mut imported =
            java_filter_member_candidates(support.fqn(&path_fqn), JavaMemberLookupKind::Field);
        if imported.is_empty() {
            imported = java_filter_member_candidates(
                support.fqn(&format!("{owner}${imported_member}")),
                JavaMemberLookupKind::Field,
            );
        }
        fields.extend(imported.into_iter().filter(|candidate| {
            java_static_import_field_is_imported(java, session, &file_package, candidate)
        }));
    }
    sort_units(&mut fields);
    fields.dedup();
    fields
}

fn java_static_import_has_workspace_field(
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &str,
) -> bool {
    !java_static_imported_workspace_fields(java, token, session, file, name).is_empty()
}

/// Every class a Java receiver expression's static type gives member lookup.
///
/// Empty is "nothing structural typed this receiver". Exactly one entry is the
/// ordinary case. More than one is a type parameter with an intersection bound
/// (`T extends A & B`), whose member surface is every bound's at once.
///
/// An explicit `this` and an explicit `super` are not the same receiver: `this`
/// is the enclosing class, `super` is its direct superclass
/// ([`java_super_receiver_type`]).
fn java_receiver_types(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    object: Node<'_>,
) -> Result<Vec<JavaReceiverType>, Box<DefinitionLookupOutcome>> {
    let object = java_resource_receiver(object, source);
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return Ok(Vec::new());
    };
    // Calls can depend on receiver calls and inferred locals can depend on
    // earlier inferred locals. Bound the combined walk, including malformed
    // cyclic initializers, before entering another Rust stack frame.
    let depth = session.receiver_depth.get();
    if depth >= JAVA_CHAINED_RECEIVER_LIMIT || !session.charge_scope_step() {
        return Ok(Vec::new());
    }
    session.receiver_depth.set(depth + 1);
    let types =
        java_receiver_types_for_java(analyzer, token, java, session, file, source, root, object);
    session.receiver_depth.set(depth);
    let types = types?;
    if !types.is_empty() {
        return Ok(types);
    }
    if object.kind() == "this" {
        return Ok(java_enclosing_receiver_type(
            analyzer,
            session,
            file,
            root,
            object.start_byte(),
        )
        .into_iter()
        .collect());
    }
    if object.kind() == "super" {
        return Ok(java_super_receiver_type(analyzer, session, file, object)
            .into_iter()
            .collect());
    }
    Ok(Vec::new())
}

/// The receiver type an unqualified member reference reads: the class that
/// lexically encloses it.
///
/// Inside its own body a generic class's type arguments are its own type
/// parameters (JLS 8.1.2), so a member that returns one of them substitutes
/// back to that parameter, whose bound then carries the member surface. Census
/// sibling `AbstractFieldMatrix.walkInRowOrder` is exactly this shape:
/// `getEntry(i, col).multiply(...)` calls an abstract `T getEntry(...)` on the
/// implicit `this`.
fn java_enclosing_receiver_type(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    root: Node<'_>,
    byte: usize,
) -> Option<JavaReceiverType> {
    let unit = session.enclosing_unit(analyzer, file, byte)?;
    let arguments = session
        .smallest_named_node_covering(root, byte, byte.saturating_add(1))
        .and_then(|node| java_enclosing_type_declaration(session, node))
        .map(|declaration| {
            brokk_bifrost_jvm::java::graph_support::java_declared_type_parameters(declaration)
                .into_iter()
                .filter_map(brokk_bifrost_jvm::java::graph_support::java_type_parameter_name_node)
                .map(|name| JavaTypeArgument::Active(JavaTypeSpelling::new(file, name)))
                .collect::<Vec<_>>()
        })
        .map_or(JavaReceiverTypeArguments::Unread, |arguments| {
            if arguments.is_empty() {
                JavaReceiverTypeArguments::Absent
            } else {
                JavaReceiverTypeArguments::Listed(arguments)
            }
        });
    Some(JavaReceiverType { unit, arguments })
}

/// What an explicit `super` receiver reads: the class whose body lexically
/// contains it, the superclass form that body writes, and the class that form
/// resolves to.
struct JavaSuperReceiver<'tree> {
    class: CodeUnit,
    form: JavaSuperclassForm<'tree>,
    superclass: Result<JavaSuperclass, JavaHierarchyFactError>,
}

/// The superclass an explicit `super` receiver, field access or method
/// reference reads, classified once for both the receiver-typing path
/// ([`java_super_receiver_type`]) and the open outcome a stopped or unindexed
/// superclass reports ([`java_unresolved_receiver_outcome`]).
///
/// `super.m()`, `super.f` and `super::m` name members of the direct superclass
/// of the class whose body lexically contains them (JLS 15.11.2, 15.12.1,
/// 15.13.1). The body that contains the receiver supplies the form and the
/// hierarchy supplies the class, so an override that calls `super.m()` reads
/// its parent rather than itself (#9703). `None` means no class body encloses
/// the receiver or this request cannot reach the class or the hierarchy.
fn java_super_receiver<'tree>(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    object: Node<'tree>,
) -> Option<JavaSuperReceiver<'tree>> {
    let form = java_superclass_form(object)?;
    let class = session.enclosing_unit(analyzer, file, object.start_byte())?;
    let provider = analyzer.type_hierarchy_provider()?;
    let superclass = java_super_receiver_class(analyzer, form, || {
        session.direct_ancestors(analyzer, provider, &class)
    });
    Some(JavaSuperReceiver {
        class,
        form,
        superclass,
    })
}

/// The receiver type an explicit `super` member reference reads: the direct
/// superclass of the class whose body lexically contains it (JLS 15.11.2,
/// 15.12.1, 15.13.1).
///
/// Member lookup starts at that class and walks its own hierarchy, exactly as
/// for a receiver written with that static type, so `super.m()` in an override
/// binds the overridden declaration instead of the override (#9703). `None`
/// keeps the receiver open: `java.lang.Object`, `java.lang.Enum`, a superclass
/// outside the workspace, and unavailable hierarchy metadata all answer
/// nothing, and none of them may fall back to the enclosing class.
fn java_super_receiver_type(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    object: Node<'_>,
) -> Option<JavaReceiverType> {
    let JavaSuperReceiver {
        form, superclass, ..
    } = java_super_receiver(analyzer, session, file, object)?;
    let Ok(JavaSuperclass::Indexed(unit)) = superclass else {
        return None;
    };
    let arguments = match form {
        JavaSuperclassForm::Extends(type_node) | JavaSuperclassForm::Instantiated(type_node) => {
            java_written_arguments(file, type_node)
        }
        JavaSuperclassForm::EnumConstant | JavaSuperclassForm::Implicit => {
            JavaReceiverTypeArguments::Unread
        }
    };
    Some(JavaReceiverType { unit, arguments })
}

/// Hold a member that member lookup selected through an explicit `super`
/// receiver to Java's accessibility rule (JLS 6.6.1).
///
/// `super.m()` and `super.f` select the nearest *accessible* declaration of the
/// superclass hierarchy, so a nearest declaration the site cannot access is
/// never the target. The declaration stays in the outcome as the place lookup
/// reached, and the outcome stops being resolved: the forward edge to it is
/// unproven, which is what the inverse side reports for the same site.
/// Only a resolved outcome of a `super` receiver is reconsidered -- an ordinary
/// receiver's missing accessibility tier is a separate question.
fn java_super_member_access_outcome(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    super_node: Node<'_>,
    mut outcome: DefinitionLookupOutcome,
) -> DefinitionLookupOutcome {
    if super_node.kind() != "super" || outcome.status != DefinitionLookupStatus::Resolved {
        return outcome;
    }
    let Some(site_class) = session.enclosing_unit(analyzer, file, super_node.start_byte()) else {
        return outcome;
    };
    let mut diagnostics = Vec::new();
    for member in &outcome.definitions {
        match java_super_member_is_accessible(analyzer, member, &site_class) {
            Ok(true) => {}
            Ok(false) => diagnostics.push(DefinitionLookupDiagnostic {
                kind: "inaccessible_java_super_member".into(),
                message: format!(
                    "`{}` is not accessible from `{}`, so the `super` receiver written there does not select it",
                    member.fq_name(),
                    site_class.fq_name()
                ),
                claim: None,
            }),
            Err(JavaHierarchyFactError::MetadataUnavailable) => {
                diagnostics.push(DefinitionLookupDiagnostic {
                    kind: "unknown_java_super_member_access".into(),
                    message: format!(
                        "the declared visibility of `{}` is unavailable, so `{}` does not prove its `super` receiver selects it",
                        member.fq_name(),
                        site_class.fq_name()
                    ),
                    claim: None,
                });
            }
        }
    }
    if !diagnostics.is_empty() {
        outcome.status = DefinitionLookupStatus::Incomplete;
        outcome.diagnostics.extend(diagnostics);
    }
    outcome
}

/// The one class a Java receiver's static type names.
///
/// A surface that must report a single type -- `get_type`, a switch selector --
/// cannot choose between the bounds of an intersection bound, so several types
/// answer nothing rather than the first one written.
fn java_sole_receiver_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    object: Node<'_>,
) -> Result<Option<JavaReceiverType>, Box<DefinitionLookupOutcome>> {
    let mut types = java_receiver_types(analyzer, token, session, file, source, root, object)?;
    Ok((types.len() == 1).then(|| types.remove(0)))
}

#[allow(clippy::too_many_arguments)]
fn java_receiver_types_for_java(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    object: Node<'_>,
) -> Result<Vec<JavaReceiverType>, Box<DefinitionLookupOutcome>> {
    Ok(match object.kind() {
        "resource"
        | "object_creation_expression"
        | "type_identifier"
        | "scoped_type_identifier"
        | "generic_type"
        | "annotated_type" => {
            java_receiver_type_node(analyzer, token, session, file, source, root, object)
                .map(|type_node| {
                    java_receiver_types_in_tree(
                        analyzer, token, java, session, file, source, type_node,
                    )
                })
                .unwrap_or_default()
        }
        "identifier" => {
            let name = java_node_text(object, source);
            match java_select_simple_name(
                analyzer,
                token,
                session,
                file,
                source,
                root,
                name,
                object.start_byte(),
            ) {
                JavaSimpleName::Local(Some(JavaLocalType::Declared(declared))) => {
                    debug_assert_eq!(&declared.file, file);
                    // Dimensions written after the name (`Item xs[]`) sit
                    // outside the type node; the declarator decides.
                    return Ok(session
                        .smallest_named_node_covering(root, declared.start_byte, declared.end_byte)
                        .filter(|ty| java_receiver_has_scalar_declarator(object, *ty, source))
                        .map(|ty| {
                            java_receiver_types_in_tree(
                                analyzer, token, java, session, file, source, ty,
                            )
                        })
                        .unwrap_or_default());
                }
                JavaSimpleName::Local(Some(JavaLocalType::Initializer(initializer))) => {
                    debug_assert_eq!(&initializer.file, file);
                    return Ok(session
                        .smallest_named_node_covering(
                            root,
                            initializer.start_byte,
                            initializer.end_byte,
                        )
                        .map(|node| {
                            java_receiver_types(analyzer, token, session, file, source, root, node)
                        })
                        .transpose()?
                        .unwrap_or_default());
                }
                // A field written in the active tree is typed from its
                // declaration, as a local is; another file's field from the
                // type its declaration stored.
                JavaSimpleName::Field { field, .. } if field.source() == file => {
                    return Ok(java_field_type_node(analyzer, session, file, root, &field)
                        .filter(|ty| java_receiver_has_scalar_declarator(object, *ty, source))
                        .map(|ty| {
                            java_receiver_types_in_tree(
                                analyzer, token, java, session, file, source, ty,
                            )
                        })
                        .unwrap_or_default());
                }
                JavaSimpleName::Field { owner, field } => {
                    return Ok(java_field_declared_type(
                        analyzer,
                        token,
                        java,
                        session,
                        Some(&owner),
                        &field,
                    )
                    .map(JavaReceiverType::plain)
                    .into_iter()
                    .collect());
                }
                // A variable without a usable type: no declared type may type
                // this receiver.
                JavaSimpleName::Local(None | Some(JavaLocalType::Varargs)) => return Ok(Vec::new()),
                JavaSimpleName::Ambiguous => {
                    return Err(Box::new(java_ambiguous_inherited_field(name)));
                }
                // A field the open hierarchy may declare must not fall back to
                // a static import or a type of the same name.
                JavaSimpleName::Blocked(owner) => {
                    return Err(Box::new(java_hierarchy_unavailable(&owner)));
                }
                JavaSimpleName::Unbound => {}
            }
            // A variable beats a type of the same name as a qualifier (JLS
            // 6.5.2), and a static import brings a field into scope. Read the
            // field's declared type before the name is tried as a type.
            if let Some(field) =
                java_static_imported_workspace_field(analyzer, token, session, file, name)
            {
                let Some(owner) = session.parent_of(analyzer, &field) else {
                    return Ok(Vec::new());
                };
                return Ok(java_field_declared_type(
                    analyzer,
                    token,
                    java,
                    session,
                    Some(&owner),
                    &field,
                )
                .map(JavaReceiverType::plain)
                .into_iter()
                .collect());
            }
            java_type_text_with_context(analyzer, token, java, session, file, source, name, object)
                .map(JavaReceiverType::plain)
                .into_iter()
                .collect()
        }
        // A method-call receiver (`getABC().i`) is typed by the called method's
        // declared return type, which the call's own receiver may have to
        // supply a type argument for.
        "method_invocation" => {
            let binding = java_method_invocation_binding(
                analyzer, token, session, file, source, root, object,
            );
            if session.is_stopped() {
                return Ok(Vec::new());
            }
            // A refused receiver must not be retried as an external call chain.
            if binding.outcome.status == DefinitionLookupStatus::Unavailable {
                debug_assert!(
                    binding.outcome.definitions.is_empty()
                        && binding.outcome.modeled_definitions.is_empty()
                );
                return Err(Box::new(binding.outcome));
            }
            // Declaration selection supplies a return type, not runtime
            // dispatch proof. An ambiguous origin cannot donate its first
            // candidate's return type to a later exact member binding.
            if binding.outcome.status != DefinitionLookupStatus::Resolved
                || binding.outcome.definitions.len() != 1
            {
                return Ok(Vec::new());
            }
            let method_unit = &binding.outcome.definitions[0];
            let mut receiver = binding.receiver;
            if object.child_by_field_name("object").is_none() {
                // An unqualified call reads the enclosing class. Its receiver is
                // only computed here, where a chained type actually needs it.
                receiver.extend(java_enclosing_receiver_type(
                    analyzer,
                    session,
                    file,
                    root,
                    object.start_byte(),
                ));
            }
            java_method_return_types(
                analyzer,
                token,
                java,
                session,
                file,
                source,
                root,
                &receiver,
                method_unit,
                JavaCallInference::of_standalone_call(object),
            )
        }
        "parenthesized_expression" => {
            let mut cursor = object.walk();
            object
                .named_children(&mut cursor)
                .find(|child| !child.is_extra())
                .map(|node| java_receiver_types(analyzer, token, session, file, source, root, node))
                .transpose()?
                .unwrap_or_default()
        }
        "field_access" => {
            let Some(field_node) = object.child_by_field_name("field") else {
                return Ok(Vec::new());
            };
            let field = java_node_text(field_node, source);
            let Some(receiver) = object.child_by_field_name("object") else {
                return Ok(Vec::new());
            };
            let mut types = Vec::new();
            for owner in
                java_receiver_types(analyzer, token, session, file, source, root, receiver)?
            {
                if let Some(unit) = java_field_access_type(
                    analyzer,
                    token,
                    java,
                    session,
                    file,
                    object.start_byte(),
                    &owner.unit,
                    field,
                ) {
                    java_push_receiver_type(&mut types, JavaReceiverType::plain(unit));
                }
            }
            types
        }
        _ => Vec::new(),
    })
}

/// The class a field access denotes: the declared type of the field its owner
/// declares, or a nested type of the owner when the spelling names one.
#[allow(clippy::too_many_arguments)]
fn java_field_access_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    byte: usize,
    owner: &CodeUnit,
    field: &str,
) -> Option<CodeUnit> {
    let qualified_name = format!("{}.{}", owner.fq_name(), field);
    let candidates = session.fqn(&qualified_name);
    if let Some(field_unit) = candidates.iter().find(|unit| unit.is_field()) {
        return java_field_declared_type(analyzer, token, java, session, Some(owner), field_unit);
    }
    if let Some(direct_class) = candidates.into_iter().find(CodeUnit::is_class) {
        return Some(direct_class);
    }
    let site_enclosing = session.enclosing_units(analyzer, file, byte);
    let env = SessionMemberTypeEnv::new(analyzer, java, session, token);
    match resolve_accessible_member_types_of_owner(&env, owner, field, file, &site_enclosing) {
        MemberTypeStep::Resolved(unit) => Some(unit),
        MemberTypeStep::ResolvedExternal(_)
        | MemberTypeStep::Ambiguous(_)
        | MemberTypeStep::AmbiguousResolutions(_)
        | MemberTypeStep::Incomplete(_)
        | MemberTypeStep::Missing => None,
    }
}

/// The class a field's declared type names.
///
/// A field's declared type is written in the field's own compilation unit, so
/// its simple name resolves through that file's nesting, imports and package --
/// never through the imports of whatever file happens to read the field. Census
/// witness 3e6b7efe is exactly this: `configuration.command` is declared
/// `CCommand`, a type in the owner's package that the reading file never
/// imports, so typing the receiver against the reading file left the switch
/// selector unknown (#2043). `owner` seeds lookup in the field declaration's enclosing class.
fn java_field_declared_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: Option<&CodeUnit>,
    field_unit: &CodeUnit,
) -> Option<CodeUnit> {
    let metadata = java_signature_metadata(analyzer, Some(session), field_unit);
    let name = brokk_bifrost_jvm::java::graph::resolver::java_field_type_name_from_metadata(
        field_unit, &metadata,
    )?;
    let type_name = name.path().join(".");
    let normalized = type_name.as_str();
    match java_contextual_type_from_seed(
        analyzer,
        token,
        java,
        session,
        field_unit.source(),
        normalized,
        owner.cloned(),
    ) {
        JavaContextualTypeOutcome::Resolved { unit, .. } => Some(unit),
        JavaContextualTypeOutcome::ResolvedExternal { .. }
        | JavaContextualTypeOutcome::Ambiguous(_)
        | JavaContextualTypeOutcome::AmbiguousExternal(_)
        | JavaContextualTypeOutcome::Incomplete(_)
        | JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
        | JavaContextualTypeOutcome::ShadowedByTypeParameter => None,
        JavaContextualTypeOutcome::OpenSupertype(open) => {
            session.note_open_supertype(analyzer, &open, normalized);
            session.resolve_type_name_in_file(
                analyzer,
                token,
                java,
                field_unit.source(),
                normalized,
            )
        }
        JavaContextualTypeOutcome::Unbound => session.resolve_type_name_in_file(
            analyzer,
            token,
            java,
            field_unit.source(),
            normalized,
        ),
    }
}

/// The one workspace field a static import brings into scope under `name`.
fn java_static_imported_workspace_field(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &str,
) -> Option<CodeUnit> {
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
    let mut fields = java_static_imported_workspace_fields(java, token, session, file, name);
    (fields.len() == 1).then(|| fields.remove(0))
}

fn java_resource_receiver<'tree>(object: Node<'tree>, source: &str) -> Node<'tree> {
    if object.kind() == "resource"
        && object
            .child_by_field_name("type")
            .is_some_and(|ty| java_node_text(ty, source) == "var")
    {
        return object
            .child_by_field_name("value")
            .expect("a var resource has an initializer");
    }
    object
}

/// The type node a Java receiver expression's static type is written at, when
/// the receiver names one. A call or a field read has no written type, so this
/// answers nothing for those shapes.
fn java_receiver_type_node<'tree>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'tree>,
    object: Node<'tree>,
) -> Option<Node<'tree>> {
    match object.kind() {
        "resource" => object.child_by_field_name("type"),
        "object_creation_expression" => object.child_by_field_name("type"),
        "type_identifier" | "scoped_type_identifier" | "generic_type" | "annotated_type" => {
            Some(object)
        }
        // Callers must also inspect dimensions on the declarator.
        "identifier" => java_identifier_declared_type_node(
            analyzer,
            token,
            session,
            file,
            source,
            root,
            java_node_text(object, source),
            object.start_byte(),
        )
        .ok()
        .flatten(),
        _ => None,
    }
}

/// Every class the type spelled at `type_node` gives member lookup.
///
/// A spelling that names a class denotes that class. A spelling that names a
/// type parameter denotes the parameter's written upper bounds (JLS 4.4), which
/// is where that parameter's member surface actually is; an intersection bound
/// denotes every bound at once. A parameter with no `extends` clause is bounded
/// only by `java.lang.Object`, which no workspace indexes, so it denotes
/// nothing and the receiver stays fail-closed.
///
/// The type-parameter question is asked first because a type parameter shadows
/// any class of the same spelling (JLS 6.4), and asking it costs one walk up
/// the spelling's own ancestors.
fn java_receiver_types_in_tree(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    type_node: Node<'_>,
) -> Vec<JavaReceiverType> {
    if !session.charge_scope_step() {
        return Vec::new();
    }
    if type_node.has_error() || java_type_node_is_array(type_node) {
        return Vec::new();
    }
    let Some(normalized) =
        brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(type_node, source)
    else {
        return Vec::new();
    };
    let normalized = normalized.as_str();
    if let Some(parameter) = brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(
        type_node, source, normalized,
    ) {
        return java_type_parameter_types(analyzer, token, java, session, file, source, parameter);
    }
    java_type_text_with_context(
        analyzer, token, java, session, file, source, normalized, type_node,
    )
    .map(|unit| JavaReceiverType {
        unit,
        arguments: java_written_arguments(file, type_node),
    })
    .into_iter()
    .collect()
}

fn java_written_arguments(file: &ProjectFile, node: Node<'_>) -> JavaReceiverTypeArguments {
    let args: Vec<_> = brokk_bifrost_jvm::java::graph_support::java_type_argument_nodes(node)
        .into_iter()
        .filter(|arg| !arg.is_extra())
        .map(|argument| JavaTypeArgument::Active(JavaTypeSpelling::new(file, argument)))
        .collect();
    if !args.is_empty() {
        JavaReceiverTypeArguments::Listed(args)
    } else if node.kind() == "generic_type" {
        // A diamond: the arguments are inferred, never raw.
        JavaReceiverTypeArguments::Listed(vec![JavaTypeArgument::Unknown])
    } else {
        JavaReceiverTypeArguments::Absent
    }
}

/// What a type parameter denotes for member lookup: the classes its written
/// bounds name.
///
/// A bound may name the parameter it bounds -- `T extends FieldElement<T>` is
/// the shape the census witness is written in -- so the request records an
/// expansion before it starts one and reuses a finished expansion instead of
/// repeating it. The recorded-but-unfinished state is the only genuine cycle: a
/// bound that resolves to a class stores its arguments unresolved, so ordinary
/// self-reference never re-enters this function at all.
fn java_type_parameter_types(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    parameter: Node<'_>,
) -> Vec<JavaReceiverType> {
    session.type_parameter_bounds.read(
        &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer),
        |cache| {
            let key = JavaTypeSpelling::new(file, parameter);
            let recorded = cache
                .borrow()
                .get(&key)
                .cloned()
                .map(|expanded| expanded.unwrap_or_default());
            if let Some(expanded) = recorded {
                return expanded;
            }
            let (expanded, stopped) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
                    analyzer,
                    || {
                        cache.borrow_mut().insert(key.clone(), None);
                        let mut expanded = Vec::new();
                        for bound in
                            brokk_bifrost_jvm::java::graph_support::java_type_parameter_bounds(
                                parameter,
                            )
                        {
                            for candidate in java_receiver_types_in_tree(
                                analyzer, token, java, session, file, source, bound,
                            ) {
                                java_push_receiver_type(&mut expanded, candidate);
                            }
                        }
                        expanded
                    },
                );
            if stopped {
                cache.borrow_mut().remove(&key);
            } else {
                cache.borrow_mut().insert(key, Some(expanded.clone()));
            }
            expanded
        },
    )
}

/// The class a type parameter declared in this file erases to: the erasure of
/// its leftmost written bound (JLS 4.6), following a bound that is itself a
/// type variable. No `extends` clause (`java.lang.Object`), a leftmost bound
/// that names no indexed class, or a cycle of type variables answers nothing;
/// a later bound of an intersection is never the erasure.
fn java_type_parameter_erasure(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    mut parameter: Node<'_>,
) -> Vec<JavaReceiverType> {
    let mut visited = HashSet::default();
    loop {
        if !session.charge_scope_step() || !visited.insert(parameter.id()) {
            return Vec::new();
        }
        let Some(bound) =
            brokk_bifrost_jvm::java::graph_support::java_type_parameter_bounds(parameter)
                .into_iter()
                .next()
        else {
            return Vec::new();
        };
        let next =
            brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(bound, source)
                .and_then(|name| {
                    brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(
                        bound,
                        source,
                        name.as_str(),
                    )
                });
        let Some(next) = next else {
            return java_receiver_types_in_tree(
                analyzer, token, java, session, file, source, bound,
            );
        };
        parameter = next;
    }
}

enum CapturedTypeFrame {
    Visit(JavaSourceTypeId),
    FinishGeneric {
        arguments: Vec<JavaSourceTypeId>,
    },
    FinishArray,
    FinishAnnotated,
    FinishParameter {
        parameter: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
        bound_count: usize,
    },
}

/// Resolve a type shape published by a foreign Java file. Generic arguments
/// remain captured IDs on the returned receiver even when an argument is a
/// wildcard, primitive, or otherwise unsupported; member lookup only needs the
/// known generic base, while later return substitution can fail closed on that
/// individual argument.
#[allow(clippy::too_many_arguments)]
fn java_receiver_types_from_source_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    root: JavaSourceTypeId,
) -> Vec<JavaReceiverType> {
    let Some(mounted) = session.query_optional_row(|| java.declaration_source_facts(token, file))
    else {
        return Vec::new();
    };
    if !mounted.facts.valid_links(&mounted.source) {
        return Vec::new();
    }
    java_receiver_types_from_source_type_facts(analyzer, token, java, session, file, &mounted, root)
}

#[allow(clippy::too_many_arguments)]
fn java_receiver_types_from_source_type_facts(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    mounted: &JavaFileSourceFacts,
    root: JavaSourceTypeId,
) -> Vec<JavaReceiverType> {
    if root.index() >= mounted.facts.types.len() {
        return Vec::new();
    }
    let mut frames = vec![CapturedTypeFrame::Visit(root)];
    let mut values: Vec<Vec<JavaReceiverType>> = Vec::new();
    let mut active_parameters = HashSet::default();
    while let Some(frame) = frames.pop() {
        if !session.charge_scope_step() {
            return Vec::new();
        }
        match frame {
            CapturedTypeFrame::Visit(id) => {
                let Some(fact) = mounted.facts.types.get(id.index()) else {
                    return Vec::new();
                };
                match &fact.shape {
                    JavaTypeSyntaxShape::Named {
                        name, parameter, ..
                    } => {
                        if let Some(parameter) = parameter {
                            let Some(parameter_fact) = mounted
                                .facts
                                .type_parameters
                                .iter()
                                .find(|fact| fact.declaration == *parameter)
                            else {
                                values.push(Vec::new());
                                continue;
                            };
                            if !active_parameters.insert(*parameter) {
                                values.push(Vec::new());
                                continue;
                            }
                            let bounds = parameter_fact.bounds.clone();
                            frames.push(CapturedTypeFrame::FinishParameter {
                                parameter: *parameter,
                                bound_count: bounds.len(),
                            });
                            for bound in bounds.into_iter().rev() {
                                frames.push(CapturedTypeFrame::Visit(bound));
                            }
                        } else {
                            values.push(
                                java_resolve_captured_name(
                                    analyzer,
                                    token,
                                    java,
                                    session,
                                    file,
                                    mounted,
                                    fact.occurrence,
                                    name,
                                )
                                .map(|unit| JavaReceiverType {
                                    unit,
                                    arguments: JavaReceiverTypeArguments::Absent,
                                })
                                .into_iter()
                                .collect(),
                            );
                        }
                    }
                    JavaTypeSyntaxShape::Generic { base, arguments } => {
                        frames.push(CapturedTypeFrame::FinishGeneric {
                            arguments: arguments.clone(),
                        });
                        frames.push(CapturedTypeFrame::Visit(*base));
                    }
                    JavaTypeSyntaxShape::Array { element, .. } => {
                        frames.push(CapturedTypeFrame::FinishArray);
                        frames.push(CapturedTypeFrame::Visit(*element));
                    }
                    JavaTypeSyntaxShape::Annotated(inner) => {
                        frames.push(CapturedTypeFrame::FinishAnnotated);
                        frames.push(CapturedTypeFrame::Visit(*inner));
                    }
                    JavaTypeSyntaxShape::NonNominal | JavaTypeSyntaxShape::Unknown => {
                        values.push(Vec::new());
                    }
                }
            }
            CapturedTypeFrame::FinishGeneric { arguments } => {
                let Some(mut base_types) = values.pop() else {
                    return Vec::new();
                };
                for candidate in &mut base_types {
                    let mut listed = arguments
                        .iter()
                        .copied()
                        .map(|type_id| JavaTypeArgument::Captured {
                            file: file.clone(),
                            type_id,
                        })
                        .collect::<Vec<_>>();
                    if listed.is_empty() {
                        listed.push(JavaTypeArgument::Unknown);
                    }
                    candidate.arguments = JavaReceiverTypeArguments::Listed(listed);
                }
                values.push(base_types);
            }
            CapturedTypeFrame::FinishArray => {
                if values.pop().is_none() {
                    return Vec::new();
                }
                values.push(Vec::new());
            }
            CapturedTypeFrame::FinishAnnotated => {
                let Some(inner) = values.pop() else {
                    return Vec::new();
                };
                values.push(inner);
            }
            CapturedTypeFrame::FinishParameter {
                parameter,
                bound_count,
            } => {
                if values.len() < bound_count {
                    return Vec::new();
                }
                let start = values.len() - bound_count;
                let mut expanded = Vec::new();
                for branch in values.drain(start..) {
                    for candidate in branch {
                        java_push_receiver_type(&mut expanded, candidate);
                    }
                }
                active_parameters.remove(&parameter);
                values.push(expanded);
            }
        }
    }
    values.pop().unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn java_resolve_captured_name(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    mounted: &JavaFileSourceFacts,
    occurrence: SourceOccurrenceId,
    name: &brokk_bifrost_core::analyzer::model::StructuredTypeName,
) -> Option<CodeUnit> {
    let (local_candidate, local_type) =
        java_resolve_captured_local_type(analyzer, session, file, mounted, occurrence, name);
    if local_candidate {
        return local_type;
    }
    let package = java.cached_package_name(file).unwrap_or_default();
    let written = name.path().join(".");
    let mut scope_depth = name.lexical_scope().len();
    loop {
        // Lexical depths above zero name member classes of enclosing
        // declarations, which shadow every file-level tier (JLS 6.4.1, 8.5).
        // Only the depth-zero same-package/default-package lookup logs the
        // written name here; the file-level import fallback below logs itself.
        if scope_depth == 0 {
            session.observe_peer_type(analyzer, token, java, file, &written);
        }
        let mut components = Vec::new();
        if !package.is_empty() {
            components.push(package.as_ref());
        }
        components.extend(
            name.lexical_scope()
                .iter()
                .take(scope_depth)
                .map(String::as_str),
        );
        components.extend(name.path().iter().map(String::as_str));
        let fqn = components.join(".");
        let mut candidates = session.fqn(&fqn).into_iter().filter(CodeUnit::is_class);
        let first = candidates.next();
        if first.is_some() && candidates.next().is_none() {
            return first;
        }
        if scope_depth == 0 {
            break;
        }
        scope_depth -= 1;
    }
    if let Some(unit) = session.resolve_type_name_in_file(analyzer, token, java, file, &written) {
        return Some(unit);
    }
    for split in 1..name.path().len() {
        let prefix = name.path()[..split].join(".");
        let Some(mut owner) =
            session.resolve_type_name_in_file(analyzer, token, java, file, &prefix)
        else {
            continue;
        };
        let mut resolved = true;
        for component in &name.path()[split..] {
            let mut candidates = session
                .fqn(&format!("{}.{}", owner.fq_name(), component))
                .into_iter()
                .filter(CodeUnit::is_class);
            let Some(next) = candidates.next() else {
                resolved = false;
                break;
            };
            if candidates.next().is_some() {
                resolved = false;
                break;
            }
            owner = next;
        }
        if resolved {
            return Some(owner);
        }
    }
    None
}

/// Resolve an unqualified captured type through the source-owned local-class
/// fact. The bool distinguishes "a local declaration shadows this name but
/// its nested path is unavailable" from "no local declaration was in scope",
/// so a failed local lookup cannot silently fall through to imports/package
/// lookup. The nearest containing lexical scope wins by its source extent.
fn java_resolve_captured_local_type(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    mounted: &JavaFileSourceFacts,
    occurrence: SourceOccurrenceId,
    name: &brokk_bifrost_core::analyzer::model::StructuredTypeName,
) -> (bool, Option<CodeUnit>) {
    if name.is_absolute() || name.path().is_empty() {
        return (false, None);
    }
    let first = name.path()[0].as_str();
    let use_byte = mounted.source.occurrence(occurrence).range.start_byte;
    let mut candidates = Vec::new();
    for local in &mounted.facts.local_types {
        let declaration_occurrence = mounted.source.declaration(local.declaration).occurrence;
        let declaration_range = mounted.source.occurrence(declaration_occurrence).range;
        let scope_range = mounted.source.occurrence(local.lexical_scope).range;
        if declaration_range.start_byte >= use_byte
            || scope_range.start_byte > use_byte
            || use_byte >= scope_range.end_byte
        {
            continue;
        }
        let Some(units) = mounted.declaration_units.get(&local.declaration) else {
            // The source rows retain no declaration-name text. A relevant
            // visible local with no declaration bridge cannot be shown
            // unrelated to this spelling, so prevent import/package fallback.
            return (true, None);
        };
        let scope_width = scope_range.end_byte.saturating_sub(scope_range.start_byte);
        for unit in units {
            if unit.is_class()
                && unit.source() == file
                && unit.identifier() == first
                && !candidates.iter().any(
                    |(existing, width, declaration, scope): &(
                        CodeUnit,
                        usize,
                        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
                        SourceOccurrenceId,
                    )| {
                        existing == unit
                            && *width == scope_width
                            && *declaration == local.declaration
                            && *scope == local.lexical_scope
                    },
                )
            {
                candidates.push((
                    unit.clone(),
                    scope_width,
                    local.declaration,
                    local.lexical_scope,
                ));
            }
        }
    }
    let Some(nearest_width) = candidates.iter().map(|(_, width, _, _)| *width).min() else {
        return (false, None);
    };
    candidates.retain(|(_, width, _, _)| *width == nearest_width);
    let identities = candidates
        .iter()
        .map(|(_, _, declaration, scope)| (*declaration, *scope))
        .collect::<HashSet<_>>();
    if identities.len() != 1 || candidates.len() != 1 {
        return (true, None);
    }
    let (mut binding, _, _, _) = candidates
        .pop()
        .expect("one nearest captured local type candidate exists");
    for component in &name.path()[1..] {
        let mut nested = session
            .direct_children(analyzer, &binding)
            .into_iter()
            .filter(|candidate| {
                candidate.is_class()
                    && candidate.source() == file
                    && candidate.identifier() == component
            });
        let Some(next) = nested.next() else {
            return (true, None);
        };
        if nested.next().is_some() {
            return (true, None);
        }
        binding = next;
    }
    (true, Some(binding))
}

/// Every class the type written at `spelling` gives member lookup. The caller's
/// tree serves when the spelling is written in the caller's own file; foreign
/// type arguments are captured source-arena IDs and are resolved through their
/// mounted declaration facts.
#[allow(clippy::too_many_arguments)]
fn java_receiver_types_of_spelling(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    spelling: &JavaTypeArgument,
) -> Vec<JavaReceiverType> {
    let spelling = match spelling {
        JavaTypeArgument::Active(spelling) => spelling,
        JavaTypeArgument::Captured { file, type_id } => {
            return java_receiver_types_from_source_type(
                analyzer, token, java, session, file, *type_id,
            );
        }
        JavaTypeArgument::Unknown => return Vec::new(),
        JavaTypeArgument::Owner(_) => {
            unreachable!("return projection replaces every owner slot before lookup")
        }
    };
    if &spelling.file != file {
        // Foreign receiver arguments are always captured source IDs. An
        // active spelling with another file has no legitimate AST authority.
        return Vec::new();
    }
    session
        .smallest_named_node_covering(root, spelling.start_byte, spelling.end_byte)
        .map(|node| java_receiver_types_in_tree(analyzer, token, java, session, file, source, node))
        .unwrap_or_default()
}

/// What a method's declared return type resolves to on its own.
enum JavaReturnType {
    /// The classes the spelling names, declared by a class that has
    /// `owner_arity` type parameters. Instance returns on raw receivers lose
    /// even constant arguments (JLS 4.8).
    GenericOwnerTypes {
        types: Vec<JavaReceiverType>,
        owner_arity: usize,
    },
    /// The classes the spelling names, already resolved in the method's file.
    Types(Vec<JavaReceiverType>),
    /// The spelling names the declaring class's own type parameter at this
    /// position. The receiver's type argument fills it exactly; `erasure` is
    /// what a written raw receiver supplies (JLS 4.6, 4.8).
    OwnerTypeParameter {
        index: usize,
        erasure: Vec<JavaReceiverType>,
        owner_arity: usize,
    },
    /// The spelling names the method's own type parameter. A raw instance
    /// call reads `erasure` (JLS 4.6, 4.8). `proper_bounds` is true when the
    /// parameter has at least one bound, every bound resolves to exactly one
    /// class and no bound is itself a type variable: then a call that leaves
    /// inference only the declared bounds resolves it to the intersection of
    /// `bounds` (JLS 18.4).
    MethodTypeParameter {
        bounds: Vec<JavaReceiverType>,
        erasure: Vec<JavaReceiverType>,
        proper_bounds: bool,
        owner_arity: usize,
    },
    /// The spelling names a type variable the receiver cannot supply: an
    /// enclosing class's or method's. Only a raw instance call decides it,
    /// through `erasure` (JLS 4.8); otherwise it needs the enclosing
    /// instance's type arguments.
    OtherTypeVariable {
        erasure: Vec<JavaReceiverType>,
        owner_arity: usize,
    },
    /// Several canonical source declarations project to this CodeUnit. Keep
    /// each source result until the caller can combine it with receiver
    /// substitution; selecting one declaration would make the answer depend
    /// on HashMap iteration order.
    Alternatives(Vec<JavaReturnType>),
}

fn java_return_type_from_source_facts(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    method: &CodeUnit,
) -> JavaReturnType {
    let Some(mounted) = session.query_optional_row(|| java.declaration_source_facts(token, file))
    else {
        return JavaReturnType::Types(Vec::new());
    };
    if !mounted.facts.valid_links(&mounted.source) {
        return JavaReturnType::Types(Vec::new());
    }
    let alternatives = mounted
        .declaration_units
        .iter()
        .filter(|(_, units)| units.iter().any(|unit| unit == method))
        .map(|(callable, _)| {
            let return_fact = mounted
                .facts
                .callable_returns
                .iter()
                .find(|fact| fact.callable == *callable);
            let Some(type_id) = return_fact.and_then(|fact| fact.ty) else {
                return JavaReturnType::Types(Vec::new());
            };
            java_return_type_from_source_type_fact(
                analyzer, token, java, session, file, &mounted, *callable, type_id,
            )
        })
        .collect::<Vec<_>>();
    match alternatives.len() {
        0 => JavaReturnType::Types(Vec::new()),
        1 => alternatives
            .into_iter()
            .next()
            .expect("one Java return alternative exists"),
        _ => JavaReturnType::Alternatives(alternatives),
    }
}

#[allow(clippy::too_many_arguments)]
fn java_return_type_from_source_type_fact(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    mounted: &JavaFileSourceFacts,
    callable: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
    type_id: JavaSourceTypeId,
) -> JavaReturnType {
    let class_owner = mounted
        .facts
        .declaration_owners
        .iter()
        .find_map(|(declaration, owner)| (*declaration == callable).then_some(*owner));
    let owner_arity = mounted
        .facts
        .type_parameters
        .iter()
        .filter(|fact| Some(fact.owner) == class_owner)
        .count();
    let mut id = type_id;
    let parameter = loop {
        let Some(fact) = mounted.facts.types.get(id.index()) else {
            return JavaReturnType::Types(Vec::new());
        };
        match &fact.shape {
            JavaTypeSyntaxShape::Annotated(inner) => id = *inner,
            JavaTypeSyntaxShape::Named {
                parameter: Some(parameter),
                ..
            } => break parameter,
            _ => {
                let mut types = java_receiver_types_from_source_type_facts(
                    analyzer, token, java, session, file, mounted, type_id,
                );
                if !java_classify_captured_arguments(session, mounted, class_owner, &mut types) {
                    return JavaReturnType::Types(Vec::new());
                }
                if owner_arity > 0 {
                    return JavaReturnType::GenericOwnerTypes { types, owner_arity };
                }
                return JavaReturnType::Types(types);
            }
        }
    };
    let Some(parameter_fact) = mounted
        .facts
        .type_parameters
        .iter()
        .find(|fact| fact.declaration == *parameter)
    else {
        return JavaReturnType::Types(Vec::new());
    };
    let erasure = java_source_type_parameter_erasure(
        analyzer,
        token,
        java,
        session,
        file,
        mounted,
        parameter_fact,
    );
    if class_owner == Some(parameter_fact.owner) {
        return JavaReturnType::OwnerTypeParameter {
            index: parameter_fact.ordinal as usize,
            erasure,
            owner_arity,
        };
    }
    if parameter_fact.owner == callable {
        let mut bounds = Vec::new();
        let mut proper_bounds = !parameter_fact.bounds.is_empty();
        for bound in &parameter_fact.bounds {
            let candidates = java_receiver_types_from_source_type_facts(
                analyzer, token, java, session, file, mounted, *bound,
            );
            proper_bounds &=
                candidates.len() == 1 && java_source_type_head_is_class(mounted, *bound);
            for candidate in candidates {
                java_push_receiver_type(&mut bounds, candidate);
            }
        }
        if proper_bounds
            && bounds.len() == 1
            && !java_classify_captured_arguments(session, mounted, None, &mut bounds)
        {
            return JavaReturnType::Types(Vec::new());
        }
        return JavaReturnType::MethodTypeParameter {
            bounds,
            erasure,
            proper_bounds,
            owner_arity,
        };
    }
    JavaReturnType::OtherTypeVariable {
        erasure,
        owner_arity,
    }
}

/// Only a direct parameter of the supplied owner has a substitution slot.
/// Inferred bounds have no such owner. Keep concrete siblings in either case.
fn java_classify_captured_arguments(
    session: &JavaResolutionSession<'_>,
    mounted: &JavaFileSourceFacts,
    class_owner: Option<brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId>,
    types: &mut [JavaReceiverType],
) -> bool {
    for argument in types
        .iter_mut()
        .flat_map(JavaReceiverType::listed_arguments_mut)
    {
        let JavaTypeArgument::Captured { type_id, .. } = *argument else {
            continue;
        };
        let mut pending = vec![type_id];
        while let Some(next) = pending.pop() {
            if !session.charge_scope_step() {
                return false;
            }
            let fact = &mounted.facts.types[next.index()];
            match &fact.shape {
                JavaTypeSyntaxShape::Named {
                    parameter: Some(param),
                    ..
                } => {
                    *argument = mounted
                        .facts
                        .type_parameters
                        .iter()
                        .find(|fact| {
                            fact.declaration == *param
                                && Some(fact.owner) == class_owner
                                && next == type_id
                        })
                        .map_or(JavaTypeArgument::Unknown, |fact| {
                            JavaTypeArgument::Owner(fact.ordinal as usize)
                        });
                    break;
                }
                JavaTypeSyntaxShape::Generic { base, arguments } => {
                    pending.push(*base);
                    pending.extend(arguments);
                }
                JavaTypeSyntaxShape::Annotated(inner) => pending.push(*inner),
                JavaTypeSyntaxShape::Array { element, .. } => {
                    // Primitive arrays are concrete reference types. Other
                    // elements can still hide variables or wildcards.
                    let mut leaf = *element;
                    loop {
                        if !session.charge_scope_step() {
                            return false;
                        }
                        match &mounted.facts.types[leaf.index()].shape {
                            JavaTypeSyntaxShape::Annotated(inner)
                            | JavaTypeSyntaxShape::Array { element: inner, .. } => leaf = *inner,
                            JavaTypeSyntaxShape::NonNominal => break,
                            _ => {
                                pending.push(leaf);
                                break;
                            }
                        }
                    }
                }
                JavaTypeSyntaxShape::Unknown | JavaTypeSyntaxShape::NonNominal => {
                    *argument = JavaTypeArgument::Unknown;
                    break;
                }
                JavaTypeSyntaxShape::Named {
                    parameter: None,
                    qualifier,
                    ..
                } => {
                    // A generic prefix can mention a variable even though the
                    // terminal class name has no arguments of its own.
                    if let Some(qualifier) = qualifier {
                        pending.push(*qualifier);
                    }
                }
            }
        }
    }
    true
}

/// Whether a captured type names a class rather than a type variable at its
/// head. `Box<T>` names a class even though an argument is a variable.
fn java_source_type_head_is_class(
    mounted: &JavaFileSourceFacts,
    type_id: JavaSourceTypeId,
) -> bool {
    let mut id = type_id;
    // Every child ID refers to an earlier entry, so this walk ends.
    loop {
        match mounted.facts.types.get(id.index()).map(|fact| &fact.shape) {
            Some(JavaTypeSyntaxShape::Annotated(inner))
            | Some(JavaTypeSyntaxShape::Generic { base: inner, .. }) => id = *inner,
            Some(JavaTypeSyntaxShape::Named { parameter, .. }) => return parameter.is_none(),
            _ => return false,
        }
    }
}

/// The class a captured type parameter erases to: the erasure of its leftmost
/// written bound (JLS 4.6), following a bound that is itself a type variable.
/// No bound (`java.lang.Object`), a leftmost bound that names no indexed class,
/// or a cycle of type variables answers nothing; a later bound of an
/// intersection is never the erasure.
#[allow(clippy::too_many_arguments)]
fn java_source_type_parameter_erasure<'facts>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    mounted: &'facts JavaFileSourceFacts,
    mut parameter_fact: &'facts brokk_bifrost_core::analyzer::java_facts::JavaTypeParameterFact,
) -> Vec<JavaReceiverType> {
    let mut visited = HashSet::default();
    loop {
        if !session.charge_scope_step() || !visited.insert(parameter_fact.declaration) {
            return Vec::new();
        }
        let Some(mut bound) = parameter_fact.bounds.first().copied() else {
            return Vec::new();
        };
        while let Some(JavaTypeSyntaxShape::Annotated(inner)) = mounted
            .facts
            .types
            .get(bound.index())
            .map(|fact| &fact.shape)
        {
            bound = *inner;
        }
        let Some(JavaTypeSyntaxShape::Named {
            parameter: Some(next),
            ..
        }) = mounted
            .facts
            .types
            .get(bound.index())
            .map(|fact| &fact.shape)
        else {
            return java_receiver_types_from_source_type_facts(
                analyzer, token, java, session, file, mounted, bound,
            );
        };
        let Some(next_fact) = mounted
            .facts
            .type_parameters
            .iter()
            .find(|fact| fact.declaration == *next)
        else {
            return Vec::new();
        };
        parameter_fact = next_fact;
    }
}

/// The classes a method's declared return type gives the next member lookup in
/// a chain.
///
/// The return type lives on the method's declaration AST node (the stored
/// signature keeps only the parameter list) and is written in the method's own
/// file, so that file's scope resolves it.
///
/// A return type that names one of the *declaring class's* type parameters is
/// the type argument the receiver supplied at that position (JLS 4.5.2).
/// Without that substitution the census witness stops after one hop:
/// `FieldElement<T>.add` returns `FieldElement`'s own unbounded `T`, which
/// names no class at all.
#[allow(clippy::too_many_arguments)]
fn java_method_return_types(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    receiver: &[JavaReceiverType],
    method_unit: &CodeUnit,
    inference: JavaCallInference,
) -> Vec<JavaReceiverType> {
    let method_file = method_unit.source();
    let returned = if method_file == file {
        let Some(method_range) = session.ranges(analyzer, method_unit).first().copied() else {
            return Vec::new();
        };
        java_return_type_of(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            root,
            &method_range,
        )
    } else {
        java_return_type_from_source_facts(analyzer, token, java, session, method_file, method_unit)
    };
    let mut pending_returns = vec![returned];
    let mut alternatives = Vec::new();
    while let Some(returned) = pending_returns.pop() {
        if let JavaReturnType::Alternatives(branches) = returned {
            pending_returns.extend(branches);
        } else {
            alternatives.push(returned);
        }
    }
    let mut projected = Vec::with_capacity(alternatives.len());
    for alternative in alternatives {
        let Some(types) = java_project_return_type_alternative(
            analyzer,
            token,
            java,
            session,
            file,
            source,
            root,
            receiver,
            method_unit,
            alternative,
            inference,
        ) else {
            // A missing source alternative is not evidence that a known
            // alternative is authoritative. Preserve the old conservative
            // unknown result instead of selecting by traversal order.
            return Vec::new();
        };
        projected.push(types);
    }
    let Some(first) = projected.first() else {
        return Vec::new();
    };
    let expected = first.iter().cloned().collect::<HashSet<_>>();
    if expected.is_empty()
        || projected.iter().any(|alternative| {
            let actual = alternative.iter().cloned().collect::<HashSet<_>>();
            actual != expected
        })
    {
        return Vec::new();
    }
    first.clone()
}

/// What one call site gives inference about the called method's own type
/// parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JavaCallInference {
    /// A standalone call (no target type, JLS 15.12) with no arguments and no
    /// explicit type arguments. The bound set holds only the declared bounds
    /// (JLS 18.5.1, 18.5.2.1), so each such parameter resolves from those
    /// bounds alone (JLS 18.4).
    DeclaredBoundsOnly,
    /// Arguments or explicit type arguments may decide the method's own type
    /// parameters.
    Constrained,
}

impl JavaCallInference {
    /// Reads a `method_invocation` that receiver typing reaches. Receiver
    /// typing only types expressions in standalone positions: a member
    /// access or method reference qualifier, a switch selector and a `var`
    /// initializer (JLS 14.4.1).
    fn of_standalone_call(call: Node<'_>) -> Self {
        let no_arguments = call
            .child_by_field_name("arguments")
            .is_some_and(|arguments| {
                arguments
                    .named_children(&mut arguments.walk())
                    .all(|child| child.is_extra())
            });
        if no_arguments && call.child_by_field_name("type_arguments").is_none() {
            Self::DeclaredBoundsOnly
        } else {
            Self::Constrained
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn java_project_return_type_alternative(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    receiver: &[JavaReceiverType],
    method_unit: &CodeUnit,
    returned: JavaReturnType,
    inference: JavaCallInference,
) -> Option<Vec<JavaReceiverType>> {
    let owner_arity = match &returned {
        JavaReturnType::GenericOwnerTypes { owner_arity, .. }
        | JavaReturnType::OwnerTypeParameter { owner_arity, .. }
        | JavaReturnType::MethodTypeParameter { owner_arity, .. }
        | JavaReturnType::OtherTypeVariable { owner_arity, .. } => *owner_arity,
        JavaReturnType::Types(_) => 0,
        JavaReturnType::Alternatives(_) => return None,
    };
    // The one receiver whose class declares the method decides how the
    // declared return type is viewed. Without one, or when its arguments were
    // not read, the receiver may be raw or parameterized.
    let owner = session.parent_of(analyzer, method_unit);
    let mut matching = receiver
        .iter()
        .filter(|ty| Some(&ty.unit) == owner.as_ref());
    let supplied = matching
        .next()
        .filter(|_| matching.next().is_none())
        .map(|ty| &ty.arguments);
    let view = match supplied {
        _ if owner_arity == 0 => JavaReturnView::AsWritten,
        Some(JavaReceiverTypeArguments::Listed(arguments)) => JavaReturnView::Listed {
            // A list whose length differs from the declared arity (a diamond,
            // a captured comment slot) cannot be read by position, but it is
            // still not raw.
            exact: arguments.len() == owner_arity,
            arguments,
        },
        // Static members are not erased (JLS 4.8). Unknown staticness keeps
        // both readings open.
        _ => match java_member_is_static(
            analyzer,
            session,
            method_unit,
            JavaMemberLookupKind::Method,
        ) {
            Some(true) => JavaReturnView::AsWritten,
            Some(false) if supplied == Some(&JavaReceiverTypeArguments::Absent) => {
                JavaReturnView::Raw
            }
            _ => JavaReturnView::Unread,
        },
    };
    let erased = |mut types: Vec<JavaReceiverType>| {
        for ty in &mut types {
            ty.arguments = JavaReceiverTypeArguments::Absent;
        }
        (!types.is_empty()).then_some(types)
    };
    match returned {
        JavaReturnType::Types(mut types) | JavaReturnType::GenericOwnerTypes { mut types, .. } => {
            match view {
                // JLS 4.8: an instance member of a raw use has the erased type.
                JavaReturnView::Raw => return erased(types),
                // Only the head class is the same whether the receiver is raw
                // or parameterized. `Unread` arguments keep the next hop from
                // treating the result as either.
                JavaReturnView::Unread => {
                    for ty in &mut types {
                        ty.forget_listed_arguments();
                    }
                }
                JavaReturnView::Listed { arguments, exact } => {
                    for argument in types
                        .iter_mut()
                        .flat_map(JavaReceiverType::listed_arguments_mut)
                    {
                        if let JavaTypeArgument::Owner(index) = *argument {
                            *argument = arguments
                                .get(index)
                                .filter(|_| exact)
                                .cloned()
                                .unwrap_or(JavaTypeArgument::Unknown);
                        }
                    }
                }
                // A static method cannot name the class's type parameters;
                // malformed source that does gets no substitution.
                JavaReturnView::AsWritten => {
                    for argument in types
                        .iter_mut()
                        .flat_map(JavaReceiverType::listed_arguments_mut)
                    {
                        if matches!(argument, JavaTypeArgument::Owner(_)) {
                            *argument = JavaTypeArgument::Unknown;
                        }
                    }
                }
            }
            (!types.is_empty()).then_some(types)
        }
        JavaReturnType::OwnerTypeParameter { erasure, .. }
        | JavaReturnType::MethodTypeParameter { erasure, .. }
        | JavaReturnType::OtherTypeVariable { erasure, .. }
            if matches!(view, JavaReturnView::Raw) =>
        {
            erased(erasure)
        }
        // Inference picks the bound, or a fresh variable bounded by it when the
        // bound mentions the parameter itself (JLS 18.4); either has the
        // bound's members, and a raw receiver's leftmost-bound erasure (JLS
        // 4.6) is the same class. An intersection stays closed: member lookup
        // across several bounds drops one bound's incomplete hierarchy when
        // another declares the member (#23648). The declaration reader has
        // marked slots containing type variables unknown. Even constant slots
        // are unavailable when the declaring receiver might be raw.
        JavaReturnType::MethodTypeParameter {
            mut bounds,
            proper_bounds: true,
            ..
        } if inference == JavaCallInference::DeclaredBoundsOnly && bounds.len() == 1 => {
            if matches!(view, JavaReturnView::Unread) {
                for ty in &mut bounds {
                    ty.forget_listed_arguments();
                }
            }
            Some(bounds)
        }
        JavaReturnType::OwnerTypeParameter { index, .. } => {
            let JavaReturnView::Listed {
                arguments,
                exact: true,
            } = view
            else {
                return None;
            };
            let types = java_receiver_types_of_spelling(
                analyzer,
                token,
                java,
                session,
                file,
                source,
                root,
                arguments.get(index)?,
            );
            (!types.is_empty()).then_some(types)
        }
        // The method's own variable needs inference from arguments or explicit
        // type arguments; an enclosing declaration's needs the enclosing
        // instance's arguments.
        JavaReturnType::MethodTypeParameter { .. }
        | JavaReturnType::OtherTypeVariable { .. }
        | JavaReturnType::Alternatives(_) => None,
    }
}

/// How a declared return type is read for one call.
enum JavaReturnView<'a> {
    /// The declaring class is not generic, or the method is static.
    AsWritten,
    /// A raw use of the generic declaring class.
    Raw,
    /// A parameterized use; `exact` when the list matches the declared arity.
    Listed {
        arguments: &'a [JavaTypeArgument],
        exact: bool,
    },
    /// The receiver may be raw or parameterized.
    Unread,
}

#[allow(clippy::too_many_arguments)]
fn java_return_type_of(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    method_range: &Range,
) -> JavaReturnType {
    let Some(declaration) = java_method_declaration_covering(session, root, method_range) else {
        return JavaReturnType::Types(Vec::new());
    };
    let Some(type_node) = java_scalar_method_return_type(declaration) else {
        return JavaReturnType::Types(Vec::new());
    };
    use brokk_bifrost_jvm::java::graph_support::{
        java_declared_type_parameters, java_type_parameter_in_scope,
    };
    let params = java_enclosing_type_declaration(session, declaration)
        .map(java_declared_type_parameters)
        .unwrap_or_default();
    let Some(name) =
        brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(type_node, source)
    else {
        return JavaReturnType::Types(Vec::new());
    };
    if let Some(parameter) = java_type_parameter_in_scope(type_node, source, name.as_str()) {
        let erasure =
            java_type_parameter_erasure(analyzer, token, java, session, file, source, parameter);
        let owner_arity = params.len();
        if let Some(index) = params.iter().position(|declared| *declared == parameter) {
            return JavaReturnType::OwnerTypeParameter {
                index,
                erasure,
                owner_arity,
            };
        }
        if parameter.parent().and_then(|list| list.parent()) == Some(declaration) {
            let mut bounds =
                java_type_parameter_types(analyzer, token, java, session, file, source, parameter);
            let written =
                brokk_bifrost_jvm::java::graph_support::java_type_parameter_bounds(parameter)
                    .into_iter()
                    .filter(|bound| !bound.is_extra())
                    .collect::<Vec<_>>();
            let proper_bounds = !written.is_empty()
                && written.iter().all(|bound| {
                    brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(
                        *bound, source,
                    )
                    .is_some_and(|head| {
                        java_type_parameter_in_scope(*bound, source, &head).is_none()
                    }) && java_receiver_types_in_tree(
                        analyzer, token, java, session, file, source, *bound,
                    )
                    .len()
                        == 1
                });
            if proper_bounds
                && bounds.len() == 1
                && !java_classify_active_arguments(session, root, source, &[], &mut bounds)
            {
                return JavaReturnType::Types(Vec::new());
            }
            return JavaReturnType::MethodTypeParameter {
                bounds,
                erasure,
                proper_bounds,
                owner_arity,
            };
        }
        return JavaReturnType::OtherTypeVariable {
            erasure,
            owner_arity,
        };
    }
    let mut types =
        java_receiver_types_in_tree(analyzer, token, java, session, file, source, type_node);
    if !java_classify_active_arguments(session, root, source, &params, &mut types) {
        return JavaReturnType::Types(Vec::new());
    }
    if params.is_empty() {
        JavaReturnType::Types(types)
    } else {
        JavaReturnType::GenericOwnerTypes {
            types,
            owner_arity: params.len(),
        }
    }
}

/// Active-tree counterpart of `java_classify_captured_arguments`.
fn java_classify_active_arguments(
    session: &JavaResolutionSession<'_>,
    root: Node<'_>,
    source: &str,
    params: &[Node<'_>],
    types: &mut [JavaReceiverType],
) -> bool {
    use brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope;
    for argument in types
        .iter_mut()
        .flat_map(JavaReceiverType::listed_arguments_mut)
    {
        let JavaTypeArgument::Active(spelling) = argument else {
            continue;
        };
        let Some(node) =
            session.smallest_named_node_covering(root, spelling.start_byte, spelling.end_byte)
        else {
            return false;
        };
        let mut pending = vec![(node, false, false)];
        while let Some((next, in_qualifier, array_element)) = pending.pop() {
            if !session.charge_scope_step() {
                return false;
            }
            // Match the source arena's Unknown and NonNominal leaves inside
            // a generic qualifier, including a recovered empty application.
            if in_qualifier {
                let unsupported = match next.kind() {
                    "annotation" | "marker_annotation" => continue,
                    "ERROR" | "wildcard" | "void_type" => true,
                    "array_type" => {
                        if let Some(element) = next.child_by_field_name("element") {
                            pending.push((element, true, true));
                            continue;
                        }
                        true
                    }
                    "integral_type" | "floating_point_type" | "boolean_type" => !array_element,
                    "type_arguments" => next
                        .named_children(&mut next.walk())
                        .all(|child| child.is_extra()),
                    "type_identifier" => {
                        java_node_text(next, source) == "var"
                            && next
                                .parent()
                                .is_none_or(|parent| parent.kind() != "scoped_type_identifier")
                    }
                    _ => false,
                };
                if unsupported {
                    *argument = JavaTypeArgument::Unknown;
                    break;
                }
            }
            // A type variable is never qualified and never qualifies a member
            // type (JLS 4.4, 6.5.5.2), so a segment of a qualified name is not
            // one. Type arguments inside a qualified type are still visited.
            if next.kind() == "type_identifier"
                && next
                    .parent()
                    .is_none_or(|parent| parent.kind() != "scoped_type_identifier")
                && let Some(param) =
                    java_type_parameter_in_scope(next, source, java_node_text(next, source))
            {
                *argument = params
                    .iter()
                    .position(|declared| *declared == param)
                    .filter(|_| node == next)
                    .map_or(JavaTypeArgument::Unknown, JavaTypeArgument::Owner);
                break;
            }
            pending.extend(next.named_children(&mut next.walk()).map(|child| {
                let prefix = next.kind() == "scoped_type_identifier"
                    && matches!(child.kind(), "generic_type" | "annotated_type");
                // Only annotations can wrap an array element without
                // introducing a new type argument.
                (
                    child,
                    in_qualifier || prefix,
                    array_element && next.kind() == "annotated_type",
                )
            }));
        }
    }
    true
}

/// The innermost `method_declaration` whose span covers `range`.
fn java_method_declaration_covering<'tree>(
    session: &JavaResolutionSession<'_>,
    root: Node<'tree>,
    range: &Range,
) -> Option<Node<'tree>> {
    let mut result = None;
    let mut next = Some(root);
    while let Some(node) = next {
        if !session.charge_scope_step() {
            return None;
        }
        let contains = node.start_byte() <= range.start_byte && node.end_byte() >= range.end_byte;
        if contains && java_method_result_declaration(node) {
            result = Some(node);
        }
        next = java_next_named_preorder(root, node, contains);
    }
    result
}

/// The class-like declaration that lexically encloses `node`.
fn java_enclosing_type_declaration<'tree>(
    session: &JavaResolutionSession<'_>,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut current = node.parent();
    while let Some(candidate) = current {
        if !session.charge_scope_step() {
            return None;
        }
        if matches!(
            candidate.kind(),
            "class_declaration" | "interface_declaration" | "record_declaration"
        ) {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

fn java_is_callable_declaration_name(parent: Node<'_>, name: Node<'_>) -> bool {
    parent.child_by_field_name("name") == Some(name)
        && matches!(
            parent.kind(),
            "method_declaration"
                | "annotation_type_element_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration"
        )
}

/// Resolve the name of a `scoped_type_identifier` (`B.Foo`) by resolving the
/// qualifier (`B`) and finding the nested type `Foo` in it -- directly or via a
/// superclass/interface, enforcing JLS 8.5 hiding and JLS 6.6.1 accessibility.
fn java_qualified_nested_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> JavaQualifiedNestedCandidates {
    let Some(parent) = node.parent() else {
        return JavaQualifiedNestedCandidates::Candidates(Vec::new());
    };
    if parent.kind() != "scoped_type_identifier" {
        return JavaQualifiedNestedCandidates::Candidates(Vec::new());
    }
    let mut cursor = parent.walk();
    let mut qualifier = None;
    for child in parent.named_children(&mut cursor) {
        if !session.charge_scope_step() {
            return JavaQualifiedNestedCandidates::Candidates(Vec::new());
        }
        if child.id() != node.id() && child.end_byte() <= node.start_byte() {
            qualifier = Some(child);
            break;
        }
    }
    let Some(qualifier) = qualifier else {
        return JavaQualifiedNestedCandidates::Candidates(Vec::new());
    };
    let Some(qualifier_name) =
        brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(qualifier, source)
    else {
        return JavaQualifiedNestedCandidates::Candidates(Vec::new());
    };
    match java_contextual_type_at_site(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        &qualifier_name,
        qualifier,
    ) {
        JavaContextualTypeOutcome::Incomplete(blame) => {
            return JavaQualifiedNestedCandidates::Incomplete(blame);
        }
        JavaContextualTypeOutcome::ResolvedExternal { .. }
        | JavaContextualTypeOutcome::Ambiguous(_)
        | JavaContextualTypeOutcome::AmbiguousExternal(_)
        | JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
        | JavaContextualTypeOutcome::ShadowedByTypeParameter => {
            return JavaQualifiedNestedCandidates::Candidates(Vec::new());
        }
        JavaContextualTypeOutcome::Resolved { .. }
        | JavaContextualTypeOutcome::Unbound
        | JavaContextualTypeOutcome::OpenSupertype(_) => {}
    }
    let Some(qualifier_type) = java_type_text_with_context(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        &qualifier_name,
        qualifier,
    ) else {
        return JavaQualifiedNestedCandidates::Candidates(Vec::new());
    };
    let name = java_node_text(node, source);
    let site_enclosing = session.enclosing_units(analyzer, file, node.start_byte());
    let env = SessionMemberTypeEnv::new(analyzer, java, session, token);
    match resolve_accessible_member_types_of_owner(
        &env,
        &qualifier_type,
        name,
        file,
        &site_enclosing,
    ) {
        MemberTypeStep::Resolved(unit) => JavaQualifiedNestedCandidates::Candidates(vec![unit]),
        MemberTypeStep::Ambiguous(units) => JavaQualifiedNestedCandidates::Candidates(units),
        MemberTypeStep::AmbiguousResolutions(resolutions) => {
            JavaQualifiedNestedCandidates::AmbiguousExternal(resolutions)
        }
        MemberTypeStep::Incomplete(blame) => JavaQualifiedNestedCandidates::Incomplete(blame),
        MemberTypeStep::ResolvedExternal(_) | MemberTypeStep::Missing => {
            JavaQualifiedNestedCandidates::Candidates(Vec::new())
        }
    }
}

fn java_enclosing_scoped_type_identifier<'tree>(
    session: &JavaResolutionSession<'_>,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut current = node;
    loop {
        if !session.charge_scope_step() {
            return None;
        }
        if current.kind() == "scoped_type_identifier" {
            return Some(current);
        }
        let parent = current.parent()?;
        if !matches!(
            parent.kind(),
            "annotated_type" | "generic_type" | "scoped_type_identifier"
        ) {
            return None;
        }
        current = parent;
    }
}

fn java_scoped_type_qualifier_resolves_in_source(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    file: &ProjectFile,
    source: &str,
    scoped: Node<'_>,
) -> bool {
    java_scoped_type_qualifier_text(session, scoped, source)
        .and_then(|qualifier| {
            session.resolve_type_name_in_file(analyzer, token, java, file, &qualifier)
        })
        .is_some()
}

fn java_scoped_type_qualifier_text(
    session: &JavaResolutionSession<'_>,
    scoped: Node<'_>,
    source: &str,
) -> Option<String> {
    let mut cursor = scoped.walk();
    for child in scoped.named_children(&mut cursor) {
        if !session.charge_scope_step() {
            return None;
        }
        if child.end_byte() < scoped.end_byte() {
            return brokk_bifrost_jvm::java::graph::return_type::java_type_name_from_node(
                child, source,
            );
        }
    }
    None
}

struct SessionMemberTypeEnv<'a, 's, 'q> {
    analyzer: &'a dyn IAnalyzer,
    java: &'a JavaAnalyzer,
    session: &'a JavaResolutionSession<'s>,
    token: QueryToken<'q>,
    external: LazyExternal<'a>,
    site: Option<(&'a ProjectFile, Node<'a>)>,
}

impl<'a, 's, 'q> SessionMemberTypeEnv<'a, 's, 'q> {
    fn new(
        analyzer: &'a dyn IAnalyzer,
        java: &'a JavaAnalyzer,
        session: &'a JavaResolutionSession<'s>,
        token: QueryToken<'q>,
    ) -> Self {
        Self {
            analyzer,
            java,
            session,
            token,
            external: LazyExternal::deferred(move || {
                java.external_declarations(crate::analyzer::jvm::external::ConsumedJvmModels::read(
                    analyzer,
                ))
            }),
            site: None,
        }
    }

    fn with_site(mut self, file: &'a ProjectFile, node: Node<'a>) -> Self {
        self.site = Some((file, node));
        self
    }
}

impl WorkspaceMemberTypeEnv for SessionMemberTypeEnv<'_, '_, '_> {
    fn is_live(&self) -> bool {
        self.session.observe_cancellation() && !self.session.is_stopped()
    }

    fn charge_step(&self) -> bool {
        self.session.charge_scope_step()
    }

    fn package_name_of_file(&self, file: &ProjectFile) -> String {
        self.java.package_name_of(file).unwrap_or_default()
    }

    fn raw_supertypes_of(&self, unit: &CodeUnit) -> Vec<String> {
        self.session
            .observe_peer_supertypes(self.analyzer, self.token, self.java, unit);
        let mut raw = self.java.raw_supertypes_of(unit);
        if let Some(implicit) = implicit_supertype_at_site(self.java, unit, self.site) {
            if let Err(stop) = self.external.get() {
                self.session.provider_stop.set(Some(stop));
                return raw;
            }
            if !raw.iter().any(|s| s == implicit) {
                raw.push(implicit.to_owned());
            }
        }
        raw
    }

    fn forward_classes_by_fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        self.session
            .fqn(fqn)
            .into_iter()
            .filter(CodeUnit::is_class)
            .collect()
    }

    fn parent_of_unit(&self, unit: &CodeUnit) -> Option<CodeUnit> {
        self.session.parent_of(self.analyzer, unit)
    }

    fn enclosing_class_units_at(&self, file: &ProjectFile, byte: usize) -> Vec<CodeUnit> {
        self.session.enclosing_units(self.analyzer, file, byte)
    }

    fn unit_ranges(&self, unit: &CodeUnit) -> Vec<Range> {
        self.session.ranges(self.analyzer, unit)
    }

    fn signature_metadata_of(
        &self,
        unit: &CodeUnit,
    ) -> Vec<brokk_bifrost_core::analyzer::model::SignatureMetadata> {
        java_signature_metadata(self.analyzer, Some(self.session), unit)
    }

    fn import_infos_of(
        &self,
        file: &ProjectFile,
    ) -> Vec<brokk_bifrost_core::analyzer::model::ImportInfo> {
        self.session.import_infos(self.token, self.java, file)
    }

    fn resolve_type_name_candidates_in_file(
        &self,
        file: &ProjectFile,
        normalized: &str,
    ) -> Vec<CodeUnit> {
        self.session.resolve_type_name_candidates_in_file(
            self.analyzer,
            self.token,
            self.java,
            file,
            normalized,
        )
    }

    fn direct_hierarchy_ancestors(&self, unit: &CodeUnit) -> Result<Vec<CodeUnit>, ()> {
        if unit.source().language() == Language::Java {
            if !self.session.charge_hierarchy_expansion() {
                return Err(());
            }
            self.session
                .observe_peer_supertypes(self.analyzer, self.token, self.java, unit);
            let ancestors = self.java.legacy_direct_ancestors(unit);
            if !self.session.observe_cancellation() || self.session.is_stopped() {
                return Err(());
            }
            if !ancestors.is_complete() {
                return Err(());
            }
            return Ok(self.session.track_rows(ancestors.edges));
        }
        let Some(provider) = self.analyzer.type_hierarchy_provider() else {
            return Err(());
        };
        let ancestors = self
            .session
            .direct_ancestors(self.analyzer, provider, unit)
            .map_err(|_| ())?;
        if self.session.is_stopped() {
            return Err(());
        }
        Ok(ancestors)
    }

    fn direct_external_supertypes(&self, unit: &CodeUnit) -> Result<DirectExternalSupertypes, ()> {
        self.session
            .observe_peer_supertypes(self.analyzer, self.token, self.java, unit);
        resolve_java_direct_external_supertypes(
            self.java,
            self.token,
            crate::analyzer::jvm::external::ConsumedJvmModels::read(self.analyzer),
            None,
            unit,
            implicit_supertype_at_site(self.java, unit, self.site),
            &self.session.type_names,
        )
    }

    fn inherited_external_member_types(
        &self,
        roots: &[JvmExternalType],
        subtype_package: &str,
        simple_name: &str,
    ) -> Result<Vec<JvmExternalType>, ()> {
        inherited_external_member_types_with_lazy(
            self.java,
            &self.external,
            roots,
            subtype_package,
            simple_name,
        )
    }

    fn external_supertypes(&self, fqn: &str) -> Result<Vec<String>, ()> {
        external_supertypes_with_lazy(self.java, &self.external, fqn)
    }
}

#[allow(clippy::too_many_arguments)]
fn java_contextual_type_at_site(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    normalized: &str,
    site_node: Node<'_>,
) -> JavaContextualTypeOutcome {
    let Some(parsed) = JavaTypeName::from_normalized_spelling(normalized) else {
        return JavaContextualTypeOutcome::Unbound;
    };
    // File-level lookups log `normalized` when contextual resolution leaves it
    // unbound. A lexical or member binding shadows every file-level tier (JLS
    // 6.4.1, 8.5), so it is not checked against a Scala/Kotlin peer (#22190).
    let local_type = java_local_type_in_scope(
        analyzer,
        session,
        file,
        parsed.first(),
        site_node.start_byte(),
    );
    let env = SessionMemberTypeEnv::new(analyzer, java, session, token).with_site(file, site_node);
    let outcome = resolve_contextual_java_type(
        &env,
        file,
        normalized,
        Some((source, site_node)),
        None,
        local_type,
    );
    // A type-position caller binds an `OpenSupertype` name through the
    // file-level tiers, as it does an unbound one, and the answer it reaches is
    // then incomplete. Expression heads also retain a file-level candidate;
    // expression qualifiers still refuse it.
    if let JavaContextualTypeOutcome::OpenSupertype(open) = &outcome {
        session.note_open_supertype(analyzer, open, normalized);
    }
    outcome
}

fn java_contextual_type_from_seed(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    normalized: &str,
    seed_owner: Option<CodeUnit>,
) -> JavaContextualTypeOutcome {
    let env = SessionMemberTypeEnv::new(analyzer, java, session, token);
    resolve_contextual_java_type(&env, file, normalized, None, seed_owner, None)
}

fn java_file_level_unique_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    normalized: &str,
    site: Option<(&str, Node<'_>)>,
) -> Option<CodeUnit> {
    let resolved = session.resolve_type_name_in_file(analyzer, token, java, file, normalized)?;
    // The workspace resolver cannot see the external surface. A simple name it
    // finds through an on-demand import competes with the other on-demand
    // candidates, `java.lang` included (JLS 6.4.1), and two different types
    // are an ambiguity the compiler rejects. Only the combined ladder can say.
    if !normalized.contains('.')
        && session
            .import_infos(token, java, file)
            .iter()
            .any(|import| import.is_wildcard)
        && session.observe_external_result(java_type_name_is_ambiguous(
            analyzer, token, java, session, file, normalized, site,
        ))?
    {
        return None;
    }
    Some(resolved)
}

pub(crate) fn java_type_from_node_with_context(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    type_node: Node<'_>,
) -> Option<CodeUnit> {
    java_type_text_with_context(
        analyzer,
        token,
        java,
        session,
        file,
        source,
        normalize_java_type_text(java_node_text(type_node, source)),
        type_node,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn java_type_text_with_context(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    normalized: &str,
    site_node: Node<'_>,
) -> Option<CodeUnit> {
    if normalized.is_empty() {
        return None;
    }
    match java_contextual_type_at_site(
        analyzer, token, java, session, file, source, normalized, site_node,
    ) {
        JavaContextualTypeOutcome::Resolved { unit, .. } => Some(unit),
        JavaContextualTypeOutcome::ResolvedExternal { .. }
        | JavaContextualTypeOutcome::Ambiguous(_)
        | JavaContextualTypeOutcome::AmbiguousExternal(_)
        | JavaContextualTypeOutcome::Incomplete(_)
        | JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
        | JavaContextualTypeOutcome::ShadowedByTypeParameter => None,
        JavaContextualTypeOutcome::Unbound | JavaContextualTypeOutcome::OpenSupertype(_) => {
            java_file_level_unique_type(
                analyzer,
                token,
                java,
                session,
                file,
                normalized,
                Some((source, site_node)),
            )
        }
    }
}

/// Whether the combined type ladder stops on `name` with an ambiguity or a
/// bound miss, which it has already recorded.
fn java_type_name_is_ambiguous(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &str,
    site: Option<(&str, Node<'_>)>,
) -> Result<bool, brokk_bifrost_jvm::ExternalDataStop> {
    let Some(name) = JavaTypeName::from_normalized_spelling(name) else {
        return Ok(false);
    };
    let use_site = site.map(|(source, node)| UseSite {
        token,
        source,
        node,
    });
    Ok(!matches!(
        java_resolve_type_with_jdk_snapshot(
            analyzer,
            token,
            java,
            session,
            crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
            file,
            &name,
            java.selected_jdk_identity_for_file(analyzer, file).as_ref(),
            use_site.as_ref(),
        )?,
        TypeNameOutcome::Resolved(_) | TypeNameOutcome::Unbound
    ))
}

/// Find a method- or lambda-local class visible at `byte`.
///
/// Local classes are indexed below the executable declaration that contains
/// them, rather than below the enclosing class. Their scope begins at the
/// declaration and ends with the nearest Java lexical scope node containing
/// that declaration. The AST range check prevents a sibling block or a later
/// declaration from shadowing an ordinary package or member type (#2271).
fn java_local_type_in_scope(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    normalized: &str,
    byte: usize,
) -> Option<CodeUnit> {
    let mut owner = session.enclosing_owner(analyzer, file, byte);
    while let Some(current) = owner {
        if current.is_module() {
            break;
        }
        if !current.is_class() {
            let candidates = session
                .direct_children(analyzer, &current)
                .into_iter()
                .filter(|candidate| {
                    candidate.is_class()
                        && candidate.identifier() == normalized
                        && candidate.source() == file
                        && java_local_type_candidate_visible(
                            analyzer, session, file, candidate, byte,
                        )
                })
                .collect::<Vec<_>>();
            if candidates.len() == 1 {
                return candidates.into_iter().next();
            }
            if candidates.len() > 1 {
                return None;
            }
        }
        owner = session.parent_of(analyzer, &current);
    }
    None
}

fn java_local_type_candidate_visible(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    candidate: &CodeUnit,
    byte: usize,
) -> bool {
    if candidate.source() != file {
        return false;
    }
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return false;
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    session
        .query_optional_row(|| java.java_local_class_index(token, file))
        .is_some_and(|index| index.candidate_visible(candidate, byte))
}

/// Find `normalized` as a nested type of `scope` or of one of its enclosing
/// types. The seed is a declaration rather than a position because the scope a
/// simple type name is written in is not always the position that reads it: a
/// field's declared type is written in the field's own class (#2043).
fn java_nested_type_in_scope(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    scope: Option<CodeUnit>,
    normalized: &str,
) -> Option<CodeUnit> {
    if normalized.contains('.') || normalized.is_empty() {
        return None;
    }
    let mut owner = scope;
    while let Some(current) = owner {
        let child_fqn = format!("{}.{}", current.fq_name(), normalized);
        if let Some(child) = session.fqn(&child_fqn).into_iter().find(CodeUnit::is_class) {
            return Some(child);
        }
        // A Java lexical type scope is not broken by the callable, lambda, or
        // anonymous body a scope is written in: a name written inside an
        // anonymous class body still sees the enclosing class's nested types,
        // and a class local to a method body is itself indexed under that
        // method (#2045), so every owner on the chain is asked. Only a package
        // ends the chain: packages are module parents in the analyzer graph,
        // not lexical type scopes.
        owner = session
            .parent_of(analyzer, &current)
            .filter(|parent| !parent.is_module());
    }
    None
}

/// The class an identifier's declared type names at `before_byte`.
///
/// This is the declared type itself, not the member surface a receiver of that
/// type reads: a variable declared `T` has the type parameter `T`, and saying
/// it has the parameter's bound would misreport what the declaration writes.
/// Receiver typing asks the other question through [`java_receiver_types`].
#[allow(clippy::too_many_arguments)]
fn java_type_of_identifier_before(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    name: &str,
    before_byte: usize,
) -> Option<CodeUnit> {
    let type_node = match java_identifier_declared_type_node(
        analyzer,
        token,
        session,
        file,
        source,
        root,
        name,
        before_byte,
    ) {
        Ok(type_node) => type_node?,
        Err(_) => {
            session.unavailable("Java field hierarchy is unavailable");
            return None;
        }
    };
    java_type_from_node_with_context(analyzer, token, java, session, file, source, type_node)
}

/// The type node written for the variable or field an unqualified name selects
/// at `before_byte`, when its declaration is in the active tree. `Err` names
/// the enclosing class whose open field hierarchy prevents the selection.
#[allow(clippy::too_many_arguments)]
fn java_identifier_declared_type_node<'tree>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'tree>,
    name: &str,
    before_byte: usize,
) -> Result<Option<Node<'tree>>, CodeUnit> {
    Ok(
        match java_select_simple_name(
            analyzer,
            token,
            session,
            file,
            source,
            root,
            name,
            before_byte,
        ) {
            JavaSimpleName::Local(Some(JavaLocalType::Declared(declared))) => {
                session.smallest_named_node_covering(root, declared.start_byte, declared.end_byte)
            }
            JavaSimpleName::Field { field, .. } => {
                java_field_type_node(analyzer, session, file, root, &field)
            }
            JavaSimpleName::Blocked(owner) => return Err(owner),
            JavaSimpleName::Local(_) | JavaSimpleName::Ambiguous | JavaSimpleName::Unbound => None,
        },
    )
}

/// What an unqualified Java name denotes at a use site (JLS 6.4.1, 15.11.1).
enum JavaSimpleName {
    /// A local variable, parameter or lambda parameter, with the type spelling
    /// it is declared or initialized with when the walk recorded one.
    Local(Option<JavaLocalType>),
    /// The one field the enclosing classes select, with its declaring class.
    Field {
        owner: CodeUnit,
        field: CodeUnit,
    },
    /// Several inherited fields that no hiding rule separates.
    Ambiguous,
    /// The selection could not be completed at this enclosing class: its
    /// field hierarchy is open or unavailable, or the tree and the indexed
    /// classes disagree. Only a proven miss permits a fallback.
    Blocked(CodeUnit),
    Unbound,
}

/// The outcome when several inherited fields share a receiver's simple name
/// (JLS 8.3.3).
fn java_ambiguous_inherited_field(name: &str) -> DefinitionLookupOutcome {
    // no candidates: the competing fields declare the receiver, not the member
    // this lookup asks about, so they are not candidate definitions of it.
    ambiguous_without_candidates(format!(
        "receiver `{name}` is ambiguous across inherited Java fields"
    ))
}

/// Select what an unqualified name denotes at `byte`.
///
/// Scopes nest innermost first. A local declared inside a class body shadows
/// that class's own and inherited fields, and those fields in turn shadow the
/// locals of an enclosing method and the fields of every enclosing class. A
/// field's scope is its whole class body, so a field declared after the use
/// is selected, and a field of a sibling or nested class is not.
#[allow(clippy::too_many_arguments)]
fn java_select_simple_name(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    name: &str,
    byte: usize,
) -> JavaSimpleName {
    let locals = java_visible_locals(session, file, source, root, byte);
    let lambda = java_matching_lambda_parameter(session, root, source, name, byte);
    let local = || {
        if locals.bindings.is_shadowed(name) {
            JavaSimpleName::Local(first_precise(&locals.bindings, name))
        } else {
            JavaSimpleName::Local(None)
        }
    };
    let any_local = locals.bindings.is_shadowed(name) || lambda.is_some();
    let mut stopped = None;
    let found = java_enclosing_or_inherited_field_until(
        analyzer,
        token,
        session,
        file,
        name,
        byte,
        &mut |enclosing| {
            if !any_local {
                return false;
            }
            let ranges = session.ranges(analyzer, enclosing);
            // Bodies run outermost first, so the first body inside the
            // class's declaration is the class's own body.
            let Some(body) = locals.class_bodies.iter().find(|body| {
                ranges
                    .iter()
                    .any(|range| range.start_byte <= body.start && body.end <= range.end_byte)
            }) else {
                stopped = Some(JavaSimpleName::Blocked(enclosing.clone()));
                return true;
            };
            let declared_inside = locals
                .bindings
                .is_shadowed_at_or_below_scope(body.depth, name)
                || lambda.is_some_and(|lambda| lambda.start_byte() >= body.start);
            if declared_inside {
                stopped = Some(local());
            }
            declared_inside
        },
    );
    if let Some(stopped) = stopped {
        return stopped;
    }
    match found {
        Ok(JavaEnclosingField::Unique(owner, field)) => JavaSimpleName::Field { owner, field },
        Ok(JavaEnclosingField::Ambiguous) => JavaSimpleName::Ambiguous,
        Err(owner) => JavaSimpleName::Blocked(owner),
        // No enclosing class is indexed at this site: only the locals answer.
        Ok(JavaEnclosingField::None) if any_local => local(),
        Ok(JavaEnclosingField::None) => JavaSimpleName::Unbound,
    }
}

/// The type node a field written in the active tree declares.
fn java_field_type_node<'tree>(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    root: Node<'tree>,
    field: &CodeUnit,
) -> Option<Node<'tree>> {
    if field.source() != file {
        return None;
    }
    let ranges = session.ranges(analyzer, field);
    let [range] = ranges.as_slice() else {
        return None;
    };
    let mut node = session.smallest_named_node_covering(root, range.start_byte, range.end_byte)?;
    loop {
        match node.kind() {
            "field_declaration" | "constant_declaration" => {
                return node.child_by_field_name("type");
            }
            "formal_parameter" if java_is_record_component(node) => {
                return node.child_by_field_name("type");
            }
            "class_body" | "interface_body" | "enum_body" | "program" => return None,
            _ => node = node.parent()?,
        }
    }
}

/// Whether a formal parameter declares a record component, which is a field
/// of the record rather than a local binding.
fn java_is_record_component(parameter: Node<'_>) -> bool {
    parameter
        .parent()
        .and_then(|parameters| parameters.parent())
        .is_some_and(|owner| owner.kind() == "record_declaration")
}

/// Every local binding visible at `cutoff_start`, recorded as the type spelling
/// each one is declared with.
///
/// A spelling rather than a resolved class, because what a spelling denotes
/// depends on the question: a declaration's written type is a type parameter
/// itself, while a receiver of that type reads the parameter's bound (#2048).
/// Deferring resolution to the read also keeps the walk from resolving a type
/// for every binding it passes when one of them is asked about.
///
/// Fields are not bindings here: their scope is a whole class body and
/// includes inherited members, so [`java_select_simple_name`] selects them.
fn java_bindings_before_scoped(
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    cutoff_start: usize,
) -> LocalInferenceEngine<JavaLocalType> {
    java_visible_locals(session, file, source, root, cutoff_start).bindings
}

fn java_local_binding_before(
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    name: &str,
    cutoff_start: usize,
) -> bool {
    java_bindings_before_scoped(session, file, source, root, cutoff_start).is_shadowed(name)
}

/// The local bindings visible at a cutoff, and the class bodies on the path
/// to it, outermost first.
struct JavaVisibleLocals {
    bindings: LocalInferenceEngine<JavaLocalType>,
    class_bodies: Vec<JavaClassBodyScope>,
}

/// A class body that contains the cutoff. Locals bound at `depth` or deeper
/// are declared inside it.
struct JavaClassBodyScope {
    depth: usize,
    start: usize,
    end: usize,
}

fn java_visible_locals(
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    cutoff_start: usize,
) -> JavaVisibleLocals {
    let mut locals = JavaVisibleLocals {
        bindings: LocalInferenceEngine::new(LocalInferenceConfig::default()),
        class_bodies: Vec::new(),
    };
    java_seed_active_path(session, file, source, root, cutoff_start, &mut locals);
    locals
}

fn java_seed_active_path(
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    cutoff_start: usize,
    locals: &mut JavaVisibleLocals,
) {
    let root = node;
    let mut next = Some(root);
    while let Some(node) = next {
        if !session.charge_scope_step() {
            return;
        }
        if node.start_byte() >= cutoff_start {
            next = java_next_named_preorder(root, node, false);
            continue;
        }
        let contains_cutoff = node.start_byte() <= cutoff_start && cutoff_start < node.end_byte();
        let class_body = matches!(
            node.kind(),
            "class_body" | "interface_body" | "enum_body" | "annotation_type_body"
        );
        let enters_scope = class_body || is_java_local_type_scope_node(node.kind());
        if enters_scope && !contains_cutoff {
            next = java_next_named_preorder(root, node, false);
            continue;
        }
        let bindings = &mut locals.bindings;
        if class_body {
            bindings.enter_scope();
            locals.class_bodies.push(JavaClassBodyScope {
                depth: bindings.scope_depth(),
                start: node.start_byte(),
                end: node.end_byte(),
            });
        } else if enters_scope {
            bindings.enter_scope();
            java_seed_scope_declarations(session, file, source, node, cutoff_start, bindings);
        } else {
            java_seed_inline_typed_binding(session, file, source, node, cutoff_start, bindings);
        }

        next = java_next_named_preorder(root, node, true);
    }
}

fn java_seed_scope_declarations(
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<JavaLocalType>,
) {
    for declaration in java_scope_declarations(node) {
        match declaration {
            JavaScopeDeclaration::MethodParameter(parameter) => {
                if !session.charge_scope_step() {
                    return;
                }
                if parameter.kind() == "formal_parameter" {
                    java_seed_inline_typed_binding(
                        session,
                        file,
                        source,
                        parameter,
                        cutoff_start,
                        bindings,
                    );
                }
            }
            JavaScopeDeclaration::CatchParameter(parameter) => {
                java_seed_typed_name_binding(file, source, parameter, bindings);
            }
            JavaScopeDeclaration::EnhancedForName(name) => {
                bindings.declare_shadow(java_node_text(name, source));
            }
        }
    }
    if node.kind() == "try_with_resources_statement" {
        let Some(resources) = node.child_by_field_name("resources") else {
            return;
        };
        let cutoff_in_resources =
            resources.start_byte() <= cutoff_start && cutoff_start < resources.end_byte();
        let cutoff_in_body = node.child_by_field_name("body").is_some_and(|body| {
            body.start_byte() <= cutoff_start && cutoff_start < body.end_byte()
        });
        if !cutoff_in_resources && !cutoff_in_body {
            return;
        }
        let mut cursor = resources.walk();
        for resource in resources.named_children(&mut cursor) {
            if !session.charge_scope_step() {
                return;
            }
            if resource.kind() == "resource"
                && (cutoff_in_body || resource.end_byte() <= cutoff_start)
            {
                java_seed_typed_name_binding(file, source, resource, bindings);
            }
        }
    }
}

fn java_seed_inline_typed_binding(
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<JavaLocalType>,
) {
    match node.kind() {
        "local_variable_declaration" => {
            let declared = node
                .child_by_field_name("type")
                .map(|type_node| JavaTypeSpelling::new(file, type_node));
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !session.charge_scope_step() {
                    return;
                }
                if child.kind() != "variable_declarator" {
                    continue;
                }
                let Some(name) = child.child_by_field_name("name") else {
                    continue;
                };
                // A local's scope starts at its own declarator (JLS 6.3), so a
                // later declarator does not bind inside an earlier initializer.
                if name.start_byte() >= cutoff_start {
                    break;
                }
                let binding_name = java_node_text(name, source);
                let inferred = node.child_by_field_name("type").is_some_and(|ty| {
                    ty.kind() == "type_identifier" && java_node_text(ty, source) == "var"
                });
                let binding = if inferred {
                    child
                        .child_by_field_name("value")
                        .map(|value| JavaLocalType::Initializer(JavaTypeSpelling::new(file, value)))
                } else {
                    declared.clone().map(JavaLocalType::Declared)
                };
                match binding {
                    Some(binding) => bindings.seed_symbol(binding_name, binding),
                    None => bindings.declare_shadow(binding_name),
                }
            }
        }
        "formal_parameter" if !java_is_record_component(node) => {
            java_seed_typed_name_binding(file, source, node, bindings)
        }
        // A spread parameter is always an array. Its element type must
        // never reach consumers expecting a scalar type spelling.
        "variable_declarator"
            if node.parent().is_some_and(|parent| {
                parent.kind() == "spread_parameter" && !java_is_record_component(parent)
            }) =>
        {
            if let Some(name) = node.child_by_field_name("name") {
                bindings.seed_symbol(java_node_text(name, source), JavaLocalType::Varargs);
            }
        }
        _ => {
            let Some(name) = brokk_bifrost_jvm::java::structural::java_pattern_binding_name(node)
            else {
                return;
            };
            if node.end_byte() > cutoff_start {
                return;
            }
            let binding_name = java_node_text(name, source);
            let regions = brokk_bifrost_jvm::java::structural::java_pattern_binding_regions(node);
            let covers = |range: &std::ops::Range<usize>| {
                range.start <= cutoff_start && cutoff_start < range.end
            };
            // A pattern name definitely in scope has its written type. One
            // malformed or only possibly in scope still blocks the field, so
            // the lookup fails closed instead of reading it.
            if !node.has_error() && regions.proven.iter().any(covers) {
                let written = node
                    .child_by_field_name("right")
                    .or_else(|| name.prev_named_sibling())
                    .filter(|ty| {
                        !(ty.kind() == "type_identifier" && java_node_text(*ty, source) == "var")
                    });
                match written {
                    Some(ty) => bindings.seed_symbol(
                        binding_name,
                        JavaLocalType::Declared(JavaTypeSpelling::new(file, ty)),
                    ),
                    None => bindings.declare_shadow(binding_name),
                }
            } else if node.has_error() || regions.unknown.iter().any(covers) {
                bindings.declare_shadow(binding_name);
            }
        }
    }
}

fn java_seed_typed_name_binding(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    bindings: &mut LocalInferenceEngine<JavaLocalType>,
) {
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    let binding_name = java_node_text(name, source);
    match java_declared_binding_type(node) {
        Some(type_node) => bindings.seed_symbol(
            binding_name,
            JavaLocalType::Declared(JavaTypeSpelling::new(file, type_node)),
        ),
        None => bindings.declare_shadow(binding_name),
    }
}

fn java_matching_lambda_parameter<'tree>(
    session: &JavaResolutionSession<'_>,
    root: Node<'tree>,
    source: &str,
    name: &str,
    before_byte: usize,
) -> Option<Node<'tree>> {
    let mut best = None;
    let mut next = Some(root);
    while let Some(node) = next {
        if !session.charge_scope_step() {
            return None;
        }
        let contains = node.start_byte() <= before_byte && node.end_byte() >= before_byte;
        if contains
            && node.kind() == "lambda_expression"
            && java_lambda_has_parameter(session, node, source, name, before_byte)
        {
            let span = node.end_byte() - node.start_byte();
            if best
                .map(|current: Node<'_>| span < current.end_byte() - current.start_byte())
                .unwrap_or(true)
            {
                best = Some(node);
            }
        }
        next = java_next_named_preorder(root, node, contains);
    }
    best
}

fn java_lambda_has_parameter(
    session: &JavaResolutionSession<'_>,
    lambda: Node<'_>,
    source: &str,
    name: &str,
    before_byte: usize,
) -> bool {
    let mut cursor = lambda.walk();
    for child in lambda.named_children(&mut cursor) {
        if !session.charge_scope_step() {
            return false;
        }
        if child.start_byte() >= before_byte {
            continue;
        }
        if child.kind() == "identifier" && java_node_text(child, source) == name {
            return true;
        }
        if matches!(child.kind(), "formal_parameters" | "inferred_parameters") {
            let mut inner = child.walk();
            for parameter in child.named_children(&mut inner) {
                if !session.charge_scope_step() {
                    return false;
                }
                if parameter.kind() == "identifier" && java_node_text(parameter, source) == name {
                    return true;
                }
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn java_expression_type_text(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    expression: Node<'_>,
    before_byte: usize,
) -> Result<Option<String>, Box<DefinitionLookupOutcome>> {
    Ok(match expression.kind() {
        "assignment_expression" => {
            let Some(left) = expression.child_by_field_name("left") else {
                return Ok(None);
            };
            return java_expression_type_text(
                analyzer,
                token,
                java,
                session,
                file,
                source,
                root,
                left,
                before_byte,
            );
        }
        "identifier" => {
            let name = java_node_text(expression, source);
            return java_identifier_type_text_before(
                analyzer,
                session,
                token,
                java,
                file,
                source,
                root,
                name,
                before_byte,
            );
        }
        "field_access" => {
            let Some(field_node) = expression.child_by_field_name("field") else {
                return Ok(None);
            };
            let field = java_node_text(field_node, source);
            let Some(object) = expression.child_by_field_name("object") else {
                return Ok(None);
            };
            let Some(owner) =
                java_sole_receiver_type(analyzer, token, session, file, source, root, object)?
            else {
                return Ok(None);
            };
            let Some(unit) = session
                .fqn(&format!("{}.{}", owner.unit.fq_name(), field))
                .into_iter()
                .next()
            else {
                return Ok(None);
            };
            let metadata = session.signature_metadata(analyzer, &unit);
            java_field_type_text_from_metadata(&metadata)
        }
        "method_invocation" => {
            if expression
                .child_by_field_name("name")
                .is_some_and(|node| java_node_text(node, source) == "values")
                && let Some(object) = expression.child_by_field_name("object")
            {
                let Some(type_text) = java_expression_type_text(
                    analyzer,
                    token,
                    java,
                    session,
                    file,
                    source,
                    root,
                    object,
                    before_byte,
                )?
                else {
                    return Ok(None);
                };
                if !java_is_map_type(&type_text) {
                    return Ok(None);
                }
                return Ok(java_generic_arg(&type_text, 1));
            }
            None
        }
        _ => None,
    })
}

#[allow(clippy::too_many_arguments)]
fn java_identifier_type_text_before(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    name: &str,
    before_byte: usize,
) -> Result<Option<String>, Box<DefinitionLookupOutcome>> {
    let written = |type_node: Node<'_>| {
        Some(normalize_java_type_text(java_node_text(type_node, source)).to_string())
    };
    Ok(
        match java_select_simple_name(
            analyzer,
            token,
            session,
            file,
            source,
            root,
            name,
            before_byte,
        ) {
            JavaSimpleName::Local(Some(JavaLocalType::Declared(declared))) => session
                .smallest_named_node_covering(root, declared.start_byte, declared.end_byte)
                .and_then(written),
            // An inferred local writes no type.
            JavaSimpleName::Local(_) => None,
            JavaSimpleName::Ambiguous => {
                return Err(Box::new(java_ambiguous_inherited_field(name)));
            }
            JavaSimpleName::Field { field, .. } if field.source() == file => {
                java_field_type_node(analyzer, session, file, root, &field).and_then(written)
            }
            JavaSimpleName::Field { field, .. } => {
                java_field_type_text_from_metadata(&session.signature_metadata(analyzer, &field))
            }
            JavaSimpleName::Blocked(owner) => {
                return Err(Box::new(java_hierarchy_unavailable(&owner)));
            }
            JavaSimpleName::Unbound => session
                .resolve_type_name_in_file(analyzer, token, java, file, name)
                .map(|_| name.to_string()),
        },
    )
}

fn java_generic_arg(type_text: &str, index: usize) -> Option<String> {
    let start = type_text.find('<')?;
    let end = type_text.rfind('>')?;
    if end <= start {
        return None;
    }
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut arg_start = start + 1;
    let inner = &type_text[start + 1..end];
    for (offset, ch) in inner.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                args.push(inner[arg_start - start - 1..offset].trim().to_string());
                arg_start = start + 1 + offset + ch.len_utf8();
            }
            _ => {}
        }
    }
    args.push(type_text[arg_start..end].trim().to_string());
    args.get(index).filter(|arg| !arg.is_empty()).cloned()
}

fn java_is_map_type(type_text: &str) -> bool {
    matches!(
        java_raw_type_name(type_text).as_deref(),
        Some("Map")
            | Some("HashMap")
            | Some("LinkedHashMap")
            | Some("NavigableMap")
            | Some("SortedMap")
            | Some("TreeMap")
            | Some("ConcurrentMap")
            | Some("ConcurrentHashMap")
    )
}

fn java_raw_type_name(type_text: &str) -> Option<String> {
    let raw = type_text
        .trim()
        .split('<')
        .next()
        .unwrap_or(type_text)
        .trim();
    java_terminal_segment(raw)
}

/// The final `.`-joined segment of a Java-spelled qualified name (an import
/// path or type reference, with any generic argument list already stripped by
/// the caller). Java identifiers never contain a literal `.`, so re-tokenizing
/// with the shared structured splitter and taking the last segment reproduces
/// `rsplit('.').next()`'s terminal split exactly.
fn java_terminal_segment(path: &str) -> Option<String> {
    brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Java, path)
        .pop()
        .filter(|segment| !segment.is_empty())
}

/// The per-candidate attribution the Java member walk records while it runs,
/// built only when a trace is being recorded (#1477). The walk itself decides
/// nothing from it; it is an emission of facts the walk already holds: which
/// hierarchy type each candidate was found on, at which BFS depth, and through
/// which first-discovery parent chain.
#[derive(Default)]
struct JavaMemberTrace {
    /// First-discovery parent of each ancestor the walk expanded, which makes
    /// the route reconstruction a bounded walk back to the receiver's owner.
    parents: HashMap<CodeUnit, CodeUnit>,
    /// Candidate declaration -> (hierarchy type it was found on, BFS depth).
    found: HashMap<CodeUnit, (CodeUnit, usize)>,
}

impl JavaMemberTrace {
    fn record_found(&mut self, candidates: &[CodeUnit], found_on: &CodeUnit, depth: usize) {
        brokk_bifrost_analysis::analyzer::usages::get_definition::record_member_trace_found(
            &mut self.found,
            candidates,
            || found_on.clone(),
            depth,
        );
    }

    /// The exact hierarchy route from `base` to the type `candidate` was found
    /// on, as first-discovery hops. The provider reports undifferentiated
    /// ancestors, so every hop is [`HierarchyRelation::Supertype`].
    fn route(&self, base: &CodeUnit, candidate: &CodeUnit) -> Vec<trace::HierarchyHopRecord> {
        use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;

        let Some((found_on, depth)) = self.found.get(candidate) else {
            return Vec::new();
        };
        let (route, _) = trace::hierarchy_route_from_predecessors(
            found_on,
            *depth,
            |current, _| current == base,
            |current| {
                self.parents
                    .get(current)
                    .cloned()
                    .map(|parent| (parent, HierarchyRelation::Supertype))
            },
            |unit| Some(unit.clone()),
        )
        .expect("Java hierarchy route nodes always have declaration identities");
        debug_assert_eq!(
            route.len(),
            *depth,
            "the first-discovery chain must be exactly the BFS depth"
        );
        route
    }

    fn enrichment(
        &self,
        base: &CodeUnit,
        candidate: &CodeUnit,
        applicability: brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict,
    ) -> Option<trace::MemberEnrichment> {
        let (found_on, depth) = self.found.get(candidate)?;
        Some(trace::member_enrichment(
            found_on.clone(),
            *depth,
            applicability,
            self.route(base, candidate),
        ))
    }

    /// Stage attribution for the candidates this lookup is about to bind, and
    /// record every refused candidate it discarded as a rejected row.
    ///
    /// `applicability` is the *same* value the caller used to decide what to
    /// bind (#1478 M3): the winners here are the winners the resolver bound,
    /// and each row's verdict and typed reason are the ones the check produced.
    /// `bound` is what the seam actually returns, which is `winners` where the
    /// call's argument count is known, the whole considered set where it is not
    /// (every verdict is then `unknown`), and empty where nothing accepted the
    /// call. A bound candidate is never reported as rejected.
    ///
    /// On the resolution axis a refused candidate keeps
    /// [`RejectionReason::CallableApplicabilityDeferred`]: that reason now
    /// points at real evidence rather than standing in for it, because the
    /// candidate's applicability row carries the exact callable reason.
    fn stage_selection(
        &self,
        base: &CodeUnit,
        applicability: &ApplicabilityOutcome,
        bound: &[CodeUnit],
    ) {
        let tier_of = |unit: &CodeUnit| {
            self.found.get(unit).map(|(_, depth)| {
                brokk_bifrost_analysis::analyzer::usages::get_definition::member_precedence_tier(
                    *depth,
                )
            })
        };
        for verdict in &applicability.verdicts {
            if verdict.verdict != ApplicabilityVerdict::Inapplicable
                || bound.contains(&verdict.candidate)
            {
                continue;
            }
            trace::record_rejected_unit(
                &verdict.candidate,
                tier_of(&verdict.candidate),
                RejectionReason::CallableApplicabilityDeferred,
                Some(trace::CallableApplicabilityRecord::from(verdict)),
                self.enrichment(base, &verdict.candidate, ApplicabilityVerdict::Inapplicable),
            );
        }
        trace::stage_winner_tier(bound, bound.iter().filter_map(tier_of));
        trace::stage_applicability_context(bound, applicability, |unit, verdict| {
            self.enrichment(base, unit, verdict)
        });
    }
}

/// Resolve a bare Java member through each lexical class scope, from the
/// innermost class outward. Each scope runs its complete member and ancestor
/// walk before the next scope starts (#1905).
#[allow(clippy::too_many_arguments)]
fn java_member_candidates_in_enclosing_chain(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    owners: Vec<CodeUnit>,
    initial_static_context: bool,
    outer_static_context: bool,
    member: &str,
    kind: JavaMemberLookupKind,
    arity: Option<usize>,
    call_site: Option<JavaCallSite<'_, '_>>,
    field_site: Option<Node<'_>>,
) -> JavaEnclosingMemberResolution {
    let mut innermost_failure = None;
    let mut walk_incomplete = false;
    let mut static_context = initial_static_context;
    for (owner_index, owner) in owners.into_iter().enumerate() {
        if owner_index > 0 {
            static_context |= outer_static_context;
        }
        if !session.charge_scope_step() {
            return JavaEnclosingMemberResolution {
                outcome: no_definition(
                    "java_resolution_stopped",
                    "Java member resolution stopped before completion",
                ),
                static_import_fallback_allowed: false,
            };
        }
        let outcome = java_member_candidates(
            analyzer,
            token,
            session,
            &owner,
            member,
            kind,
            arity,
            call_site.map(|site| JavaCallSite {
                lexical_owner: true,
                ..site
            }),
        );
        if session.is_stopped() {
            return JavaEnclosingMemberResolution {
                outcome,
                static_import_fallback_allowed: false,
            };
        }
        let mut outcome = if static_context {
            java_static_context_member_outcome(analyzer, session, outcome, kind, member)
        } else {
            outcome
        };
        // A declaration on this class hides inherited fields. Otherwise an
        // open hierarchy can add a field even when another branch found one.
        if field_site.is_some_and(|site| !java_bare_identifier_can_denote_type(site))
            && kind == JavaMemberLookupKind::Field
            && arity.is_none()
            && matches!(
                outcome.status,
                DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::Resolved
                    | DefinitionLookupStatus::Ambiguous
                    | DefinitionLookupStatus::Incomplete
            )
            && java_owned_member_candidates(
                session.fqn(&format!("{}.{member}", owner.fq_name())),
                kind,
                &owner,
            )
            .is_empty()
            && let Some(coverage) =
                java_open_field_hierarchy(analyzer, token, session, &owner, member, |_, _, _| false)
        {
            outcome.status = DefinitionLookupStatus::Incomplete;
            outcome
                .diagnostics
                .retain(|diagnostic| diagnostic.kind != "no_indexed_definition");
            let message = match coverage.cause {
                Some(cause) => format!(
                    "supertype `{}` of `{}` is not fully indexed and may declare field `{member}`",
                    cause.spelling,
                    cause.owner.fq_name()
                ),
                None => format!(
                    "hierarchy metadata for `{}` is incomplete and may declare field `{member}`",
                    owner.fq_name()
                ),
            };
            outcome.diagnostics.push(DefinitionLookupDiagnostic {
                kind: "unavailable_java_hierarchy_facts".into(),
                message,
                claim: None,
            });
            return JavaEnclosingMemberResolution {
                outcome,
                static_import_fallback_allowed: false,
            };
        }
        // A scope whose own hierarchy leaves the indexed workspace has not
        // answered the lookup: an anonymous body written against `Runnable`,
        // or a local class implementing an interface this workspace does not
        // index, reaches that gate for every name it does not itself declare.
        // Java stops the simple-name walk only at the scope that declares the
        // name, so the boundary claim must not stop it either -- it is kept as
        // the reported failure instead, so a site nothing else resolves still
        // reports the boundary it crossed (#1126's invariant, applied to the
        // lexical chain, #2046).
        let crossed_boundary = outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary;
        if outcome.status != DefinitionLookupStatus::NoDefinition && !crossed_boundary {
            return JavaEnclosingMemberResolution {
                outcome,
                static_import_fallback_allowed: false,
            };
        }
        if !crossed_boundary {
            match java_member_declared_in_hierarchy(analyzer, session, &owner, member, kind) {
                JavaMemberHierarchyResolution::Declared
                | JavaMemberHierarchyResolution::Incomplete => {
                    return JavaEnclosingMemberResolution {
                        outcome,
                        static_import_fallback_allowed: false,
                    };
                }
                JavaMemberHierarchyResolution::NoDeclaration => {}
            }
        }
        walk_incomplete |= crossed_boundary;
        innermost_failure.get_or_insert(outcome);
        let Some(owner_is_static) = java_class_is_static(analyzer, session, &owner) else {
            return JavaEnclosingMemberResolution {
                outcome: diagnostic_outcome(
                    DefinitionLookupStatus::Unavailable,
                    "unavailable_java_staticness",
                    format!(
                        "canonical staticness metadata for `{}` is absent or conflicting",
                        owner.fq_name()
                    ),
                ),
                static_import_fallback_allowed: false,
            };
        };
        static_context |= owner_is_static;
    }
    let outcome = innermost_failure.unwrap_or_else(|| {
        no_definition(
            "no_enclosing_class",
            format!("`{member}` has no enclosing indexed Java class"),
        )
    });
    JavaEnclosingMemberResolution {
        static_import_fallback_allowed: !walk_incomplete
            && outcome.status == DefinitionLookupStatus::NoDefinition,
        outcome,
    }
}

fn java_class_is_static(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
) -> Option<bool> {
    let alternatives = session.signature_metadata(analyzer, owner);
    java_consistent_metadata_flag(&alternatives, |metadata| metadata.class_like_is_static())
}

fn java_member_is_static(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    member: &CodeUnit,
    kind: JavaMemberLookupKind,
) -> Option<bool> {
    let alternatives = session.signature_metadata(analyzer, member);
    java_consistent_metadata_flag(&alternatives, |metadata| match kind {
        JavaMemberLookupKind::Field => metadata.field_is_static(),
        JavaMemberLookupKind::Method => metadata.callable_is_static(),
        JavaMemberLookupKind::Type => false,
    })
}

fn java_consistent_metadata_flag<T>(alternatives: &[T], flag: impl Fn(&T) -> bool) -> Option<bool> {
    let is_set = flag(alternatives.first()?);
    alternatives
        .iter()
        .all(|alternative| flag(alternative) == is_set)
        .then_some(is_set)
}

fn java_static_context_member_outcome(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    outcome: DefinitionLookupOutcome,
    kind: JavaMemberLookupKind,
    member: &str,
) -> DefinitionLookupOutcome {
    if outcome.definitions.is_empty() {
        return outcome;
    }
    let mut definitions = Vec::new();
    for candidate in &outcome.definitions {
        let Some(is_static) = java_member_is_static(analyzer, session, candidate, kind) else {
            return diagnostic_outcome(
                DefinitionLookupStatus::Unavailable,
                "unavailable_java_staticness",
                format!(
                    "canonical staticness metadata for `{}` is absent or conflicting",
                    candidate.fq_name()
                ),
            );
        };
        if is_static {
            definitions.push(candidate.clone());
        }
    }
    if definitions.is_empty() {
        return no_definition(
            "java_static_context",
            format!("`{member}` is an instance Java member outside a static context"),
        );
    }
    if definitions.len() == outcome.definitions.len() {
        outcome
    } else {
        candidates_outcome(definitions)
    }
}

enum JavaMemberHierarchyResolution {
    Declared,
    NoDeclaration,
    Incomplete,
}

fn java_hierarchy_unavailable(owner: &CodeUnit) -> DefinitionLookupOutcome {
    diagnostic_outcome(
        DefinitionLookupStatus::Unavailable,
        "unavailable_java_hierarchy_facts",
        format!(
            "hierarchy metadata for `{}` is incomplete or ambiguous",
            owner.fq_name()
        ),
    )
}

// Interface static methods are never inherited and are callable on an
// interface only through that interface's type qualifier. Unknown metadata
// retains the candidates without claiming a complete inventory.
fn java_remove_interface_static_methods(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    candidates: &mut Vec<CodeUnit>,
) -> bool {
    if candidates.is_empty() {
        return true;
    }
    match java_is_interface(analyzer, owner) {
        Ok(false) => true,
        Err(_) => false,
        Ok(true) => {
            let mut complete = true;
            candidates.retain(|candidate| {
                match java_member_is_static(
                    analyzer,
                    session,
                    candidate,
                    JavaMemberLookupKind::Method,
                ) {
                    Some(true) => false,
                    Some(false) => true,
                    None => {
                        complete = false;
                        true
                    }
                }
            });
            complete
        }
    }
}

// Private methods and interface static methods are not inherited. Missing or
// conflicting visibility retains the candidate and prevents narrowing.
fn java_remove_uninherited_methods(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    candidates: &mut Vec<CodeUnit>,
) -> bool {
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    let mut complete = true;
    candidates.retain(|candidate| {
        let metadata = session.signature_metadata(analyzer, candidate);
        let visibility = metadata
            .first()
            .and_then(|entry| entry.callable_declared_visibility());
        if visibility.is_none()
            || metadata
                .iter()
                .any(|entry| entry.callable_declared_visibility() != visibility)
        {
            complete = false;
            return true;
        }
        match visibility {
            Some(DeclaredVisibility::Private) => false,
            Some(
                DeclaredVisibility::Public
                | DeclaredVisibility::Protected
                | DeclaredVisibility::PackagePrivate,
            ) => true,
            _ => {
                complete = false;
                true
            }
        }
    });
    let static_complete =
        java_remove_interface_static_methods(analyzer, session, owner, candidates);
    complete && static_complete
}

fn java_member_declared_in_hierarchy(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    member: &str,
    kind: JavaMemberLookupKind,
) -> JavaMemberHierarchyResolution {
    // Declarations on the owner shadow enclosing methods even when static;
    // only methods found on ancestors are subject to inheritance filtering.
    let direct = java_owned_member_candidates(
        session.fqn(&format!("{}.{}", owner.fq_name(), member)),
        kind,
        owner,
    );
    if session.is_stopped() {
        return JavaMemberHierarchyResolution::Incomplete;
    }
    if !direct.is_empty() {
        return JavaMemberHierarchyResolution::Declared;
    }
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        return JavaMemberHierarchyResolution::Incomplete;
    };
    let mut seen = HashSet::default();
    seen.insert(owner.clone());
    let Ok(mut level) = session.direct_ancestors(analyzer, provider, owner) else {
        return JavaMemberHierarchyResolution::Incomplete;
    };
    if session.is_stopped() {
        return JavaMemberHierarchyResolution::Incomplete;
    }
    while !level.is_empty() {
        let mut next = Vec::new();
        for current in level {
            if !seen.insert(current.clone()) {
                continue;
            }
            let mut candidates = java_owned_member_candidates(
                session.fqn(&format!("{}.{}", current.fq_name(), member)),
                kind,
                &current,
            );
            if kind == JavaMemberLookupKind::Method
                && !java_remove_uninherited_methods(analyzer, session, &current, &mut candidates)
            {
                return JavaMemberHierarchyResolution::Incomplete;
            }
            if !candidates.is_empty() {
                return JavaMemberHierarchyResolution::Declared;
            }
            if session.is_stopped() {
                return JavaMemberHierarchyResolution::Incomplete;
            }
            let Ok(ancestors) = session.direct_ancestors(analyzer, provider, &current) else {
                return JavaMemberHierarchyResolution::Incomplete;
            };
            next.extend(ancestors);
            if session.is_stopped() {
                return JavaMemberHierarchyResolution::Incomplete;
            }
        }
        level = next;
    }
    JavaMemberHierarchyResolution::NoDeclaration
}

#[allow(clippy::too_many_arguments)]
fn java_member_candidates(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    member: &str,
    kind: JavaMemberLookupKind,
    arity: Option<usize>,
    call_site: Option<JavaCallSite<'_, '_>>,
) -> DefinitionLookupOutcome {
    let support: &dyn BoundedDefinitionLookup = session;
    let owner_fqn = owner.fq_name();
    let mut member_trace = trace::recording().then(JavaMemberTrace::default);
    let mut candidates =
        java_owned_member_candidates(support.fqn(&format!("{owner_fqn}.{member}")), kind, owner);
    sort_units(&mut candidates);
    candidates.dedup();
    if kind == JavaMemberLookupKind::Method
        && call_site.is_some_and(|site| !site.interface_static_qualifier && !site.lexical_owner)
        && !java_remove_interface_static_methods(analyzer, session, owner, &mut candidates)
    {
        let mut outcome = candidates_outcome(candidates);
        outcome.status = DefinitionLookupStatus::Incomplete;
        return outcome;
    }
    if let Some(state) = member_trace.as_mut() {
        state.record_found(&candidates, owner, 0);
    }
    // One applicability computation decides what to bind and what to report
    // (#1478 M3): `winners` is the production filter, `verdicts` is the
    // evidence, and neither can drift from the other.
    let hierarchy = analyzer.type_hierarchy_provider();
    let owner_site = call_site.filter(|_| {
        candidates.len() > 1
            && hierarchy.is_some_and(|provider| {
                session
                    .direct_ancestors(analyzer, provider, owner)
                    .is_ok_and(|ancestors| {
                        java_overload_set_is_complete(
                            analyzer,
                            token,
                            session,
                            owner,
                            ancestors,
                            &HashSet::from_iter([owner.clone()]),
                            member,
                            |_| true,
                        )
                    })
            })
    });
    let applicability =
        java_candidate_applicability(analyzer, session, &candidates, arity, owner_site);
    if arity.is_some() && !applicability.winners.is_empty() {
        if let Some(state) = member_trace.as_ref() {
            state.stage_selection(owner, &applicability, &applicability.winners);
        }
        return candidates_outcome(applicability.winners);
    }
    if !candidates.is_empty() && arity.is_none() {
        if let Some(state) = member_trace.as_ref() {
            state.stage_selection(owner, &applicability, &candidates);
        }
        return candidates_outcome(candidates);
    }
    if !candidates.is_empty() {
        // Arity is known and nothing accepted (#1755): the direct set is
        // discarded, never bound. Record the discard as rejected rows.
        if let Some(state) = member_trace.as_ref() {
            state.stage_selection(owner, &applicability, &[]);
        }
    }

    if let Some(provider) = analyzer.type_hierarchy_provider() {
        let mut seen = HashSet::default();
        let mut level = match session.direct_ancestors(analyzer, provider, owner) {
            Ok(ancestors) => ancestors,
            Err(JavaHierarchyFactError::MetadataUnavailable) => {
                return java_hierarchy_unavailable(owner);
            }
        };
        if let Some(state) = member_trace.as_mut() {
            for ancestor in &level {
                state
                    .parents
                    .entry(ancestor.clone())
                    .or_insert_with(|| owner.clone());
            }
        }
        seen.insert(owner.clone());
        let mut depth = 0usize;
        while !level.is_empty() {
            depth += 1;
            let mut level_candidates = Vec::new();
            let mut declaring_owner_by_candidate = HashMap::default();
            let mut next_level = Vec::new();
            for ancestor in level {
                if !session.observe_cancellation() {
                    return no_definition(
                        "java_resolution_interrupted",
                        "Java member hierarchy resolution was interrupted",
                    );
                }
                if !seen.insert(ancestor.clone()) {
                    continue;
                }
                let mut found = java_owned_member_candidates(
                    support.fqn(&format!("{}.{}", ancestor.fq_name(), member)),
                    kind,
                    &ancestor,
                );
                if kind == JavaMemberLookupKind::Method
                    && !java_remove_uninherited_methods(analyzer, session, &ancestor, &mut found)
                {
                    level_candidates.extend(found);
                    let mut outcome = candidates_outcome(level_candidates);
                    outcome.status = DefinitionLookupStatus::Incomplete;
                    return outcome;
                }
                if let Some(state) = member_trace.as_mut() {
                    state.record_found(&found, &ancestor, depth);
                }
                for candidate in &found {
                    declaring_owner_by_candidate.insert(candidate.clone(), ancestor.clone());
                }
                level_candidates.extend(found);
                let expanded = match session.direct_ancestors(analyzer, provider, &ancestor) {
                    Ok(ancestors) => ancestors,
                    Err(JavaHierarchyFactError::MetadataUnavailable) => {
                        return java_hierarchy_unavailable(&ancestor);
                    }
                };
                if let Some(state) = member_trace.as_mut() {
                    for next in &expanded {
                        state
                            .parents
                            .entry(next.clone())
                            .or_insert_with(|| ancestor.clone());
                    }
                }
                next_level.extend(expanded);
            }
            sort_units(&mut level_candidates);
            level_candidates.dedup();
            let level_site = call_site.filter(|_| {
                level_candidates.len() > 1
                    && java_overload_set_is_complete(
                        analyzer,
                        token,
                        session,
                        owner,
                        next_level.clone(),
                        &seen,
                        member,
                        |_| true,
                    )
            });
            let level_applicability = java_candidate_applicability(
                analyzer,
                session,
                &level_candidates,
                arity,
                level_site,
            );
            if arity.is_some() && !level_applicability.winners.is_empty() {
                let winners = match java_prefer_class_method_candidates(
                    analyzer,
                    kind,
                    level_applicability.winners.clone(),
                    &declaring_owner_by_candidate,
                ) {
                    Ok(winners) => winners,
                    Err(JavaHierarchyFactError::MetadataUnavailable) => {
                        return diagnostic_outcome(
                            DefinitionLookupStatus::Unavailable,
                            "unavailable_java_hierarchy_facts",
                            format!(
                                "canonical interface metadata for `{}` is absent or conflicting",
                                owner.fq_name()
                            ),
                        );
                    }
                };
                if let Some(state) = member_trace.as_ref() {
                    state.stage_selection(owner, &level_applicability, &winners);
                }
                return candidates_outcome(winners);
            }
            if !level_candidates.is_empty() {
                if arity.is_none() {
                    let candidates = match java_prefer_class_method_candidates(
                        analyzer,
                        kind,
                        level_candidates,
                        &declaring_owner_by_candidate,
                    ) {
                        Ok(candidates) => candidates,
                        Err(JavaHierarchyFactError::MetadataUnavailable) => {
                            return diagnostic_outcome(
                                DefinitionLookupStatus::Unavailable,
                                "unavailable_java_hierarchy_facts",
                                format!(
                                    "canonical interface metadata for `{}` is absent or conflicting",
                                    owner.fq_name()
                                ),
                            );
                        }
                    };
                    if let Some(state) = member_trace.as_ref() {
                        state.stage_selection(owner, &level_applicability, &candidates);
                    }
                    return candidates_outcome(candidates);
                }
                // JLS 15.12.2 applicability (#1755): a level set with no
                // accepting overload is discarded, never bound. Record the
                // discard as rejected rows while the walk still knows them.
                if let Some(state) = member_trace.as_ref() {
                    state.stage_selection(owner, &level_applicability, &[]);
                }
            }
            level = next_level;
        }
    }
    let Some(expected) = arity else {
        return no_definition(
            "no_indexed_definition",
            format!("`{owner_fqn}.{member}` is not indexed as a Java definition"),
        );
    };
    // JLS 15.12.2 applicability: an overload whose parameter list cannot accept
    // this argument list is not the target, and the inverse usage scan already
    // refuses such a site (`callable_arity_matches_target`). Binding it anyway
    // was the forward side's #1755 defect. When the owner's hierarchy leaves the
    // indexed workspace, the accepting declaration is on the far side of that
    // boundary, which is what the site must report.
    gated_boundary(
        || !java_hierarchy_crosses_external_or_unindexed_supertype(analyzer, token, session, owner),
        format!(
            "`{owner_fqn}.{member}` is inherited from a Java supertype not indexed in this workspace"
        ),
        // Reached only with a known arity, so the claimed member is a method.
        UnindexedClaim::unindexed_owner(format!("{owner_fqn}.{member}"), ClaimSubjectRole::Member),
        "no_accepting_overload",
        format!("no indexed `{owner_fqn}.{member}` overload accepts {expected} arguments"),
    )
}

fn java_prefer_class_method_candidates(
    analyzer: &dyn IAnalyzer,
    kind: JavaMemberLookupKind,
    candidates: Vec<CodeUnit>,
    declaring_owner_by_candidate: &HashMap<CodeUnit, CodeUnit>,
) -> Result<Vec<CodeUnit>, JavaHierarchyFactError> {
    if kind != JavaMemberLookupKind::Method || candidates.len() < 2 {
        return Ok(candidates);
    }
    let mut owners = candidates
        .iter()
        .map(|candidate| {
            declaring_owner_by_candidate
                .get(candidate)
                .expect("hierarchy candidate has its declaring owner")
                .clone()
        })
        .collect::<Vec<_>>();
    sort_units(&mut owners);
    owners.dedup();
    let preferred = java_preferred_declaring_owners(analyzer, &owners)?;
    Ok(candidates
        .into_iter()
        .filter(|candidate| {
            preferred.contains(
                declaring_owner_by_candidate
                    .get(candidate)
                    .expect("hierarchy candidate has its declaring owner"),
            )
        })
        .collect())
}

/// Coverage of `owner`'s supertype closure by the workspace index.
///
/// `java_direct_ancestors` drops a supertype spelling it cannot resolve, so the
/// resolved ancestors alone cannot tell a complete hierarchy from a truncated
/// one. The raw `extends`/`implements` spellings can, put through the very same
/// forward type-name tiers that dropped them.
///
/// A spelling is written in the declaration's own lexical scope, so the
/// enclosing-scope tier runs first: `new SetView() { ... }` inside
/// `Sets.union()` extends the workspace's own `Sets.SetView`, which the
/// file-level tier alone cannot see (#2161). Reporting that indexed supertype
/// as an unindexed one excused a genuine forward gap as an import boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JavaHierarchySupertypeCoverage {
    Workspace,
    External,
    Unindexed,
    Unknown,
}

struct JavaHierarchyCoverage {
    kind: JavaHierarchySupertypeCoverage,
    cause: Option<JavaHierarchyCoverageCause>,
}

struct JavaHierarchyCoverageCause {
    owner: CodeUnit,
    spelling: String,
}

impl JavaHierarchyCoverage {
    fn unknown(kind: JavaHierarchySupertypeCoverage) -> Self {
        Self { kind, cause: None }
    }

    fn written(kind: JavaHierarchySupertypeCoverage, owner: &CodeUnit, spelling: String) -> Self {
        Self {
            kind,
            cause: Some(JavaHierarchyCoverageCause {
                owner: owner.clone(),
                spelling,
            }),
        }
    }
}

fn java_hierarchy_crosses_unindexed_supertype(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
) -> bool {
    java_hierarchy_supertype_coverage(analyzer, token, session, owner, |_| false, |_, _, _| false)
        .kind
        == JavaHierarchySupertypeCoverage::Unindexed
}

/// Workspace-only member inventories cannot rule out members declared by an
/// external supertype, even when the external type itself resolves.
fn java_hierarchy_crosses_external_or_unindexed_supertype(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
) -> bool {
    java_hierarchy_supertype_coverage(analyzer, token, session, owner, |_| false, |_, _, _| false)
        .kind
        != JavaHierarchySupertypeCoverage::Workspace
}

fn java_hierarchy_supertype_coverage(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    stop: impl Fn(&CodeUnit) -> bool,
    external: impl Fn(&JavaAnalyzer, &ProjectFile, &str) -> bool,
) -> JavaHierarchyCoverage {
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return JavaHierarchyCoverage::unknown(JavaHierarchySupertypeCoverage::Unknown);
    };
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        return JavaHierarchyCoverage::unknown(JavaHierarchySupertypeCoverage::Unknown);
    };
    let mut coverage = JavaHierarchyCoverage::unknown(JavaHierarchySupertypeCoverage::Workspace);
    let mut seen = HashSet::default();
    seen.insert(owner.clone());
    let mut queue = VecDeque::from([owner.clone()]);
    while let Some(unit) = queue.pop_front() {
        if !session.observe_cancellation() {
            return JavaHierarchyCoverage::unknown(JavaHierarchySupertypeCoverage::Unknown);
        }
        if stop(&unit) {
            continue;
        }
        session.observe_peer_supertypes(analyzer, token, java, &unit);
        for raw in java.raw_supertypes_of(&unit) {
            let normalized = raw.as_str();
            use brokk_bifrost_jvm::java::graph::return_type::LexicalTypeResolution;
            match brokk_bifrost_jvm::java::graph_support::resolve_java_header_type_name(
                java, token, &unit, normalized,
            ) {
                LexicalTypeResolution::Resolved(_) => continue,
                LexicalTypeResolution::Blocked | LexicalTypeResolution::Stopped => {
                    return JavaHierarchyCoverage::written(
                        JavaHierarchySupertypeCoverage::Unindexed,
                        &unit,
                        raw,
                    );
                }
                LexicalTypeResolution::NotFound => {}
            }
            let parent_seed = session.parent_of(analyzer, &unit);
            if java_nested_type_in_scope(analyzer, session, Some(unit.clone()), normalized)
                .is_some()
            {
                continue;
            }
            let contextual = java_contextual_type_from_seed(
                analyzer,
                token,
                java,
                session,
                unit.source(),
                normalized,
                parent_seed,
            );
            match contextual {
                JavaContextualTypeOutcome::Resolved { .. } => continue,
                JavaContextualTypeOutcome::ResolvedExternal { .. } => {
                    coverage = JavaHierarchyCoverage::written(
                        JavaHierarchySupertypeCoverage::External,
                        &unit,
                        raw,
                    );
                    continue;
                }
                JavaContextualTypeOutcome::Ambiguous(_)
                | JavaContextualTypeOutcome::AmbiguousExternal(_)
                | JavaContextualTypeOutcome::Incomplete(_)
                | JavaContextualTypeOutcome::OpenSupertype(_) => {
                    return JavaHierarchyCoverage::written(
                        JavaHierarchySupertypeCoverage::Unindexed,
                        &unit,
                        raw,
                    );
                }
                JavaContextualTypeOutcome::MissingMemberOfBoundPrefix
                | JavaContextualTypeOutcome::ShadowedByTypeParameter
                | JavaContextualTypeOutcome::Unbound => {
                    if session
                        .resolve_type_name_in_file(analyzer, token, java, unit.source(), normalized)
                        .is_none()
                    {
                        if matches!(contextual, JavaContextualTypeOutcome::Unbound)
                            && external(java, unit.source(), normalized)
                        {
                            coverage = JavaHierarchyCoverage::written(
                                JavaHierarchySupertypeCoverage::External,
                                &unit,
                                raw,
                            );
                            continue;
                        }
                        return JavaHierarchyCoverage::written(
                            JavaHierarchySupertypeCoverage::Unindexed,
                            &unit,
                            raw,
                        );
                    }
                }
            }
        }
        let Ok(ancestors) = session.direct_ancestors(analyzer, provider, &unit) else {
            return JavaHierarchyCoverage::unknown(JavaHierarchySupertypeCoverage::Unindexed);
        };
        for ancestor in ancestors {
            if seen.insert(ancestor.clone()) {
                queue.push_back(ancestor);
            }
        }
    }
    coverage
}

/// Whether the methods named `member` found so far are every method of that
/// name Java overload resolution considers for `owner` (JLS 15.12.2.1).
///
/// The member walk binds at the nearest hierarchy level that accepts the call,
/// but Java chooses among all inherited members at once. Argument types may
/// therefore refine a level only when no supertype beyond it declares the
/// name: `beyond` is the next unwalked level and `seen` holds every type
/// already walked. A hierarchy that leaves the indexed workspace cannot show
/// that absence. `is_competitor` excludes any declaration already accounted for
/// by the caller's proof.
#[allow(clippy::too_many_arguments)] // The frontier and competitor predicate are independent evidence.
fn java_overload_set_is_complete(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    beyond: Vec<CodeUnit>,
    seen: &HashSet<CodeUnit>,
    member: &str,
    is_competitor: impl Fn(&CodeUnit) -> bool,
) -> bool {
    // Every Java class inherits the `java.lang.Object` methods and every
    // interface declares them implicitly (JLS 4.3.2, 9.2). The workspace does
    // not index `Object`, so no workspace walk can show that one of these
    // names has no further overload.
    if brokk_bifrost_resolution::resolution::fact_source::language_implicit_root_member_names(
        Language::Java,
    )
    .contains(&member)
    {
        return false;
    }
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        return false;
    };
    let support: &dyn BoundedDefinitionLookup = session;
    let mut visited = seen.clone();
    let mut queue = VecDeque::from(beyond);
    while let Some(ancestor) = queue.pop_front() {
        if !session.observe_cancellation() {
            return false;
        }
        if !visited.insert(ancestor.clone()) {
            continue;
        }
        let mut candidates = java_owned_member_candidates(
            support.fqn(&format!("{}.{}", ancestor.fq_name(), member)),
            JavaMemberLookupKind::Method,
            &ancestor,
        );
        if !java_remove_uninherited_methods(analyzer, session, &ancestor, &mut candidates)
            || candidates.iter().any(&is_competitor)
        {
            return false;
        }
        let Ok(ancestors) = session.direct_ancestors(analyzer, provider, &ancestor) else {
            return false;
        };
        queue.extend(ancestors);
    }
    !java_hierarchy_crosses_external_or_unindexed_supertype(analyzer, token, session, owner)
}

/// The members `owner` itself declares, out of everything the workspace
/// indexes under `owner`'s fully qualified name.
///
/// Two filters apply. The kind filter keeps a field lookup off a method of the
/// same name. The physical-owner filter keeps a mirrored source tree from
/// turning one declaration into a pair of peers: a Java class body lives in
/// exactly one compilation unit, so a member indexed under this owner's name
/// but written in another file belongs to another copy of the owner, not to
/// this one (#2045). When no candidate shares the owner's file the set is
/// returned untouched, which leaves a cross-file collision honestly ambiguous.
fn java_owned_member_candidates(
    candidates: Vec<CodeUnit>,
    kind: JavaMemberLookupKind,
    owner: &CodeUnit,
) -> Vec<CodeUnit> {
    brokk_bifrost_jvm::java::graph_support::java_same_file_candidates(
        java_filter_member_candidates(candidates, kind),
        owner.source(),
    )
}

fn java_filter_member_candidates(
    candidates: Vec<CodeUnit>,
    kind: JavaMemberLookupKind,
) -> Vec<CodeUnit> {
    candidates
        .into_iter()
        .filter(|unit| match kind {
            JavaMemberLookupKind::Field => unit.is_field(),
            JavaMemberLookupKind::Method => unit.is_function(),
            JavaMemberLookupKind::Type => unit.is_class(),
        })
        .collect()
}

/// Whether a static import (single, or on-demand of a workspace type) brings a
/// workspace field named `name` into scope.
fn java_static_import_binds_workspace_field(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &str,
) -> bool {
    java_static_imported_workspace_field(analyzer, token, session, file, name).is_some()
}

// Known implicit roots and their inheritable static method names.
fn java_static_import_root_complete(root: &str, member: &str) -> bool {
    match root {
        "java.lang.Object" | "java.lang.Record" => true,
        "java.lang.Enum" => member != "valueOf",
        _ => false,
    }
}

// This proof deliberately follows only class extends edges: interface statics
// are not inherited, and incomplete implements edges do not affect it.
fn java_static_import_superclasses_complete(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    java: &JavaAnalyzer,
    session: &JavaResolutionSession<'_>,
    owner: &CodeUnit,
    member: &str,
    arity: Option<usize>,
) -> bool {
    let support: &dyn BoundedDefinitionLookup = session;
    let mut current = owner.clone();
    let mut seen = HashSet::default();
    for _ in 0..256 {
        if !session.observe_cancellation() || !seen.insert(current.clone()) {
            return false;
        }
        let Some((source, tree)) =
            crate::analyzer::java::parse_declaring_file(analyzer, current.source())
        else {
            return false;
        };
        let ranges = analyzer.ranges_of(&current);
        let [range] = ranges.as_slice() else {
            return false;
        };
        let Some(mut node) = tree
            .root_node()
            .named_descendant_for_byte_range(range.start_byte, range.end_byte)
        else {
            return false;
        };
        while !matches!(
            node.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ) {
            let Some(parent) = node.parent() else {
                return false;
            };
            node = parent;
        }
        if node.has_error()
            || node.is_missing()
            || node
                .child_by_field_name("name")
                .is_none_or(|name| java_node_text(name, &source) != current.identifier())
        {
            return false;
        }
        if node.kind() == "interface_declaration" {
            return true;
        }
        match node.kind() {
            "enum_declaration" => {
                return java_static_import_root_complete("java.lang.Enum", member);
            }
            "record_declaration" => {
                return java_static_import_root_complete("java.lang.Record", member);
            }
            "class_declaration" => {}
            _ => return false,
        }
        let Some(superclass) = node.child_by_field_name("superclass") else {
            return true;
        };
        let mut cursor = superclass.walk();
        let children: Vec<_> = superclass.named_children(&mut cursor).collect();
        let [type_node] = children.as_slice() else {
            return false;
        };
        let Some(resolved) = java_resolve_supertype_node(
            analyzer, token, java, &current, &source, *type_node, session,
        ) else {
            return false;
        };
        match resolved {
            JavaTypeResolution::Source(parent) => {
                let mut methods = java_owned_member_candidates(
                    support.fqn(&format!("{}.{member}", parent.fq_name())),
                    JavaMemberLookupKind::Method,
                    &parent,
                );
                if !java_remove_uninherited_methods(analyzer, session, &parent, &mut methods) {
                    return false;
                }
                let applicable = arity_applicability(&methods, arity, |method| {
                    java_declared_arity(analyzer, Some(session), method)
                });
                if applicable.winners.iter().any(|method| {
                    java_member_is_static(analyzer, session, method, JavaMemberLookupKind::Method)
                        != Some(false)
                }) {
                    return false;
                }
                current = parent;
            }
            JavaTypeResolution::External(hit) => {
                return java_static_import_root_complete(hit.into_type().fqn(), member);
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)] // Call-site and lookup context are independent evidence.
fn java_static_import_candidates(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    member: &str,
    kind: JavaMemberLookupKind,
    arity: Option<usize>,
    call_site: Option<JavaCallSite<'_, '_>>,
) -> JavaStaticImportResolution {
    let support: &dyn BoundedDefinitionLookup = session;
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return JavaStaticImportResolution {
            outcome: no_definition(
                "no_java_analyzer",
                "no Java analyzer is available for static import resolution",
            ),
            external_owner: None,
            evidence: CallEvidence::default(),
        };
    };
    session.record_static_member(token, java, file, member);
    let mut candidates = Vec::new();
    let mut single_candidates = Vec::new();
    let mut external_owners = HashSet::default();
    for import in session.import_infos(token, java, file) {
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        if path.kind
            != Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::StaticMember)
        {
            continue;
        }
        if kind != JavaMemberLookupKind::Method {
            if import.is_wildcard {
                let owner = path.render_segments(".");
                let mut owner_candidates =
                    java_filter_member_candidates(support.fqn(&format!("{owner}.{member}")), kind);
                if owner_candidates.is_empty() {
                    // Static imports may also name nested types.
                    owner_candidates = java_filter_member_candidates(
                        support.fqn(&format!("{owner}.{member}")),
                        JavaMemberLookupKind::Type,
                    );
                }
                if owner_candidates.is_empty()
                    && let Some((leaf, outer_segments)) = path.segments.split_last()
                    && !outer_segments.is_empty()
                {
                    // On-demand static imports may land on nested types too.
                    owner_candidates = java_filter_member_candidates(
                        support.fqn(&format!("{}${leaf}.{member}", outer_segments.join("."))),
                        kind,
                    );
                }
                if owner_candidates.is_empty() && !java_workspace_fqn_exists(support, &owner) {
                    external_owners.insert(owner);
                }
                candidates.extend(owner_candidates);
                continue;
            }
            let Some((imported_member, owner_segments)) = path.segments.split_last() else {
                continue;
            };
            if owner_segments.is_empty() || imported_member != member {
                continue;
            }
            let owner = owner_segments.join(".");
            let path_fqn = path.render_segments(".");
            let mut imported = java_filter_member_candidates(support.fqn(&path_fqn), kind);
            if imported.is_empty() {
                // Static imports may also name nested types
                // (`import static com.x.Tacos.Burritos`).
                imported = java_filter_member_candidates(
                    support.fqn(&path_fqn),
                    JavaMemberLookupKind::Type,
                );
            }
            if imported.is_empty() {
                // The index keys nested types with `$`, not `.` (tier-4
                // spoon/mockito static-import claims).
                imported = java_filter_member_candidates(
                    support.fqn(&format!("{owner}${imported_member}")),
                    kind,
                );
            }
            if imported.is_empty() && !java_workspace_fqn_exists(support, &owner) {
                external_owners.insert(owner);
            }
            single_candidates.extend(imported);
            continue;
        }
        let owner_segments = if import.is_wildcard {
            path.segments.as_slice()
        } else {
            let Some((imported, owner)) = path.segments.split_last() else {
                continue;
            };
            if imported != member || owner.is_empty() {
                continue;
            }
            owner
        };
        let owner_name = owner_segments.join(".");
        // A package/type boundary determines which separators the index uses
        // for nested types. Inspect all possible boundaries and fail closed on
        // multiple indexed owners instead of selecting one by spelling.
        let mut owners = Vec::new();
        let mut workspace_owner = false;
        for boundary in 1..=owner_segments.len() {
            let indexed = if boundary == owner_segments.len() {
                owner_name.clone()
            } else {
                format!(
                    "{}${}",
                    owner_segments[..boundary].join("."),
                    owner_segments[boundary..].join("$")
                )
            };
            workspace_owner |= java_workspace_fqn_exists(support, &indexed);
            owners.extend(
                support
                    .fqn(&indexed)
                    .into_iter()
                    .filter(|unit| unit.is_class()),
            );
        }
        sort_units(&mut owners);
        owners.dedup();
        if kind == JavaMemberLookupKind::Method
            && ((owners.is_empty() && workspace_owner)
                || owners.len() > 1
                || owners.first().is_some_and(|owner| {
                    !java_static_import_superclasses_complete(
                        analyzer, token, java, session, owner, member, arity,
                    )
                }))
        {
            return JavaStaticImportResolution {
                outcome: diagnostic_outcome(
                    DefinitionLookupStatus::Incomplete,
                    "incomplete_java_static_import_hierarchy",
                    format!("superclass methods of `{owner_name}` are not fully indexed"),
                ),
                external_owner: None,
                evidence: CallEvidence::default(),
            };
        }
        let indexed_owner = owners
            .first()
            .map_or_else(|| owner_name.clone(), |owner| owner.fq_name());
        let member_fqn = format!("{indexed_owner}.{member}");
        let mut imported = java_filter_member_candidates(support.fqn(&member_fqn), kind);
        if imported.is_empty() {
            imported =
                java_filter_member_candidates(support.fqn(&member_fqn), JavaMemberLookupKind::Type);
        }
        if imported.is_empty() && !import.is_wildcard {
            imported = java_filter_member_candidates(
                support.fqn(&format!("{indexed_owner}${member}")),
                kind,
            );
        }
        if kind == JavaMemberLookupKind::Method && owners.is_empty() && !imported.is_empty() {
            return JavaStaticImportResolution {
                outcome: diagnostic_outcome(
                    DefinitionLookupStatus::Incomplete,
                    "incomplete_java_static_import_hierarchy",
                    format!("owner of `{owner_name}` is not fully indexed"),
                ),
                external_owner: None,
                evidence: CallEvidence::default(),
            };
        }
        if imported.is_empty()
            && owners.is_empty()
            && !java_workspace_fqn_exists(support, &owner_name)
        {
            external_owners.insert(owner_name);
        }
        if import.is_wildcard {
            candidates.extend(imported);
        } else {
            single_candidates.extend(imported);
        }
    }
    // JLS 6.4.1 shadows only same-signature imports; signature proof is
    // deferred to PR2, so competing owners remain open.
    candidates.extend(single_candidates);
    sort_units(&mut candidates);
    candidates.dedup();
    let arity_candidates = arity_applicability(&candidates, arity, |unit| {
        java_declared_arity(analyzer, Some(session), unit)
    })
    .winners;
    // An external identity is safe only for one unambiguous external route.
    // Workspace candidates and competing owners remain a typed boundary; they
    // must not be converted into a name-only summary binding.
    let saw_external = !external_owners.is_empty();
    // Sorted so the boundary message below names the same owners in the same
    // order on every run, whatever order the import list produced them in.
    let mut external_owners = external_owners.into_iter().collect::<Vec<_>>();
    external_owners.sort();
    let external_owner = (arity_candidates.is_empty() && external_owners.len() == 1)
        .then(|| external_owners.first().cloned())
        .flatten();
    let mut parsed = HashMap::default();
    let owner_count = arity_candidates
        .iter()
        .filter_map(|candidate| {
            candidate
                .fq_name()
                .rsplit_once('.')
                .map(|(owner, _)| owner.to_owned())
        })
        .collect::<HashSet<_>>()
        .len();
    let safe_site = call_site.filter(|site| {
        owner_count <= 1
            && arity_candidates.iter().all(|candidate| {
                java_member_is_static(analyzer, session, candidate, kind) == Some(true)
                    && java_declared_arity(analyzer, Some(session), candidate)
                        .is_some_and(|arity| !arity.is_repeated())
                    && java_candidate_access_proven(analyzer, candidate, *site, &mut parsed)
            })
    });
    let applicability =
        java_candidate_applicability(analyzer, session, &candidates, arity, safe_site);
    if arity.is_some() && !saw_external && !applicability.winners.is_empty() {
        java_record_callable_applicability(&applicability, &applicability.winners);
        return JavaStaticImportResolution {
            outcome: candidates_outcome(applicability.winners),
            external_owner: None,
            evidence: CallEvidence::default(),
        };
    }
    // A statically imported overload that cannot accept the call's argument list
    // is not the target (#1755), so it never stands in for one that can.
    if !candidates.is_empty() && !saw_external && arity.is_none() {
        java_record_callable_applicability(&applicability, &candidates);
        return JavaStaticImportResolution {
            outcome: candidates_outcome(candidates),
            external_owner: None,
            evidence: CallEvidence::default(),
        };
    }
    if !candidates.is_empty() {
        java_record_callable_applicability(&applicability, &[]);
    }
    // `saw_external` is set only when an import target is both unindexed and
    // `!java_workspace_fqn_exists(owner)`, so `!saw_external` is the workspace
    // gate (no double work -- the flag already carries the check).
    //
    // The claim names those owners, not the bare `member`. What the gate above
    // proved unindexed is the import route; `member` is only its last segment,
    // and a workspace that indexes nothing of the sort can still spell that
    // segment elsewhere. butterknife's `import static
    // com.android.tools.lint.checks.infrastructure.TestLintTask.lint` is the
    // shape: the owner is genuinely external, but naming the claim `lint` read
    // as a denial of the indexed package `butterknife.lint`, whose last
    // segment is spelled the same way (#3293).
    let evidence = match (external_owner.as_deref(), arity, kind) {
        (Some(owner), Some(arity), JavaMemberLookupKind::Method) => session
            .query_optional_row(|| {
                java_resolve_member_with_selected_jdk(
                    analyzer,
                    token,
                    java,
                    file,
                    &format!("{owner}.{member}"),
                    None,
                    JvmMemberKind::Method,
                    session,
                )
                .and_then(|resolved| {
                    let parameter_count = resolved.applicable_parameter_count(false, arity)?;
                    let declaring = resolved
                        .fqn()
                        .rsplit_once('.')
                        .map_or(resolved.fqn(), |(owner, _)| owner);
                    (declaring == owner).then(|| {
                        (
                            parameter_count,
                            resolved.jdk_artifact_sha256().map(str::to_owned),
                        )
                    })
                })
            })
            .map(|(parameter_count, callee_jdk_artifact)| {
                java_external_call_evidence(
                    owner,
                    member,
                    JavaExternalReceiverForm::TypeQualifier,
                    parameter_count,
                    java.selected_jdk_artifact_for_file(analyzer, file),
                    callee_jdk_artifact.as_deref(),
                )
            })
            .unwrap_or_default(),
        _ => CallEvidence::default(),
    };
    JavaStaticImportResolution {
        outcome: gated_boundary(
            || !saw_external,
            format!(
                "`{member}` appears to cross a Java static import boundary at `{}` not indexed in this workspace",
                external_owners.join(", ")
            ),
            // The single unambiguous external route carries the qualified owner
            // path; competing routes leave only the bare member spelling.
            UnindexedClaim::external_boundary(
                external_owner.clone().unwrap_or_else(|| member.to_string()),
                ClaimSubjectRole::Any,
            ),
            "no_static_import_match",
            format!("`{member}` did not match an indexed Java static import"),
        ),
        external_owner,
        evidence,
    }
}

/// Attach exact selected-JDK call evidence to a native external static-import
/// boundary. The native resolver owns the boundary decision; this helper only
/// proves the imported owner/member identity and call arity from the same
/// structured import facts and selected JDK that back ordinary Java calls.
pub(crate) fn expand_java_external_static_import_callee(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    callee_text: &str,
    site: &ExternalCalleeSite<'_>,
) -> Option<ImportedExternalCallee> {
    let node = site.tree.root_node().named_descendant_for_byte_range(
        site.callee_start_byte,
        site.callee_start_byte.saturating_add(1),
    )?;
    if node.kind() != "identifier" || site.source.get(node.byte_range())? != callee_text {
        return None;
    }
    let invocation = node.parent().filter(|parent| {
        parent.kind() == "method_invocation"
            && parent.child_by_field_name("name") == Some(node)
            && parent.child_by_field_name("object").is_none()
    })?;
    let arity = argument_list_arity(invocation.child_by_field_name("arguments")?);
    let scope = AnalyzerQueryScope::new(analyzer);
    let support =
        brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup::new(
            analyzer,
            Language::Java,
        );
    let session = JavaResolutionSession::unbounded(&support);
    session.type_names.activate(analyzer);
    let resolution = java_static_import_candidates(
        analyzer,
        scope.token(),
        &session,
        file,
        callee_text,
        JavaMemberLookupKind::Method,
        Some(arity),
        None,
    );
    if resolution.outcome.status != DefinitionLookupStatus::UnresolvableImportBoundary
        || resolution.external_owner.is_none()
    {
        return None;
    }
    if session.peer_downgrade(analyzer).is_some() || session.is_stopped() {
        return None;
    }
    let proof = resolution.evidence.exact_external_call?;
    let identity = resolution.evidence.external_callee_identity?;
    // The evidence carries the selected JDK artifact only when it agrees with
    // the artifact that supplied the exact imported member.
    Some(ImportedExternalCallee::proven(proof, identity))
}

fn java_import_boundary_for_type(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    name: &str,
) -> bool {
    let support: &dyn BoundedDefinitionLookup = session;
    for import in session.import_infos(token, java, file) {
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        if path.kind
            == Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::StaticMember)
        {
            continue;
        }
        if import.is_wildcard {
            let package = path.render_segments(".");
            if !package.is_empty() {
                let exists = java_workspace_package_exists(support, &package);
                session.observe_peer_package(analyzer, &package);
                if !exists {
                    return true;
                }
            }
            continue;
        }
        if path.segments.last().map(String::as_str) == Some(name) {
            let package = path.segments[..path.segments.len() - 1].join(".");
            let missing = !java_workspace_package_exists(support, &package);
            session.observe_peer_package(analyzer, &package);
            return missing;
        }
    }
    false
}

fn java_workspace_fqn_exists(support: &dyn BoundedDefinitionLookup, fqn: &str) -> bool {
    if support.fqn_exists(fqn) {
        return true;
    }
    // Scala objects use their JVM singleton name in the declaration index,
    // while Java static imports spell the source name without the trailing
    // `$`. Keep this a language-scoped exact-FQN check so an unrelated
    // same-named declaration cannot suppress an external boundary.
    let scala_object_fqn = format!("{fqn}$");
    support
        .fqn_in_language(&scala_object_fqn, Language::Scala)
        .iter()
        .any(|unit| unit.fq_name() == scala_object_fqn)
}

fn java_workspace_package_exists(support: &dyn BoundedDefinitionLookup, package: &str) -> bool {
    support.package_exists(package) || support.fqn_prefix_exists(package)
}

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::enclosing_call_reference_candidate;

pub(crate) fn java_call_reference_candidate(node: Node<'_>) -> bool {
    enclosing_call_reference_candidate(
        node,
        |parent, current| {
            (parent.kind() == "method_invocation"
                && parent.child_by_field_name("name") == Some(current))
                || (parent.kind() == "object_creation_expression"
                    && parent.child_by_field_name("type") == Some(current))
        },
        |parent| matches!(parent.kind(), "scoped_type_identifier" | "generic_type"),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_definition_dispatch<'a>(
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<
        'a,
        '_,
    >,
    request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
    source: &std::sync::Arc<str>,
    tree: &Option<tree_sitter::Tree>,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    _operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    _go_session: Option<
        &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    >,
) -> std::ops::ControlFlow<
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
> {
    let evidence;
    let outcome = {
        if let Some(resolver) = language_support_for_hook(Language::Java, "structural_receiver")
            .and_then(|support| support.structural_receiver())
        {
            let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer,
                file: &request.file,
                source,
                tree: tree.as_ref(),
                site,
                budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                cancellation,
            };
            return std::ops::ControlFlow::Break(
                match resolver.resolve_definition_with_call_evidence_bounded(query) {
                    BoundedResolution::Complete {
                        value: (outcome, evidence),
                        ..
                    } => DefinitionResolution {
                        outcome,
                        evidence,
                        call_binding_discharge_digests: Vec::new(),
                    },
                    BoundedResolution::Exceeded { limit, .. } => exceeded_budget(
                        limit,
                        format!(
                            "Java definition resolution exceeded its {} budget",
                            limit.as_str()
                        ),
                    )
                    .into(),
                    BoundedResolution::Unavailable { reason, .. } => diagnostic_outcome(
                        DefinitionLookupStatus::Unavailable,
                        "input_unavailable",
                        reason,
                    )
                    .into(),
                    BoundedResolution::Cancelled { .. } => {
                        cancelled("Java definition resolution was cancelled").into()
                    }
                },
            );
        }

        let resolution = java::resolve_java(
            analyzer,
            context.bounded_support(),
            &request.file,
            source,
            tree.as_ref(),
            site,
        );
        evidence = resolution.evidence;
        resolution.outcome
    };
    std::ops::ControlFlow::Continue(DefinitionResolution {
        outcome,
        evidence,
        call_binding_discharge_digests: Vec::new(),
    })
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn trial_definition(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
) -> Option<DefinitionResolution> {
    trial_definition_in_batch(query, None)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn trial_definition_in_batch(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    batch: Option<&brokk_bifrost_analysis::analyzer::native_points::NativePointBatch>,
) -> Option<DefinitionResolution> {
    std::env::var_os("BIFROST_TRIAL_NATIVE_JAVA")?;
    let language = Language::Java;
    Some(
        match crate::analyzer::java::native_points::resolve_java_definition_with_evidence_in_batch(
            query,
            batch,
            || {},
        ) {
            BoundedResolution::Complete { value, .. } => DefinitionResolution {
                outcome: value.outcome,
                evidence: value.evidence,
                call_binding_discharge_digests: value.call_binding_reason_digests,
            },
            BoundedResolution::Exceeded { limit, .. } => exceeded_budget(
                limit,
                format!(
                    "{language:?} definition resolution exceeded its {} budget",
                    limit.as_str()
                ),
            )
            .into(),
            BoundedResolution::Unavailable { reason, .. } => diagnostic_outcome(
                DefinitionLookupStatus::Unavailable,
                "input_unavailable",
                reason,
            )
            .into(),
            BoundedResolution::Cancelled { .. } => {
                cancelled(format!("{language:?} definition resolution was cancelled")).into()
            }
        },
    )
}

#[cfg(test)]
mod canonical_constructor_tests {

    use crate::analyzer::usages::get_definition::java::*;

    use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;

    use brokk_bifrost_core::analyzer::model::CodeUnit;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_core::analyzer::model::CodeUnitType;

    use crate::analyzer::JavaAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::analyzer::model::ProjectFile;
    use brokk_bifrost_core::analyzer::model::SignatureMetadata;
    use brokk_bifrost_jvm::java::graph::resolver::{TargetSpec, java_callable_arity};
    use brokk_bifrost_jvm::java::graph_support::java_callable_facts;
    use tree_sitter::Parser;

    fn java_owner(
        fixture: &BuiltInlineTestProject,
        file_name: &str,
        identifier: &str,
    ) -> (JavaAnalyzer, ProjectFile, CodeUnit) {
        let java = JavaAnalyzer::new(fixture.project_dyn());
        let file = fixture.file(file_name);
        let owner = java
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.is_class() && unit.identifier() == identifier)
            .expect("written Java owner");
        (java, file, owner)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22013: first peer language must invalidate a warm Java answer without SQL on absent delegates"
    )]
    fn pure_java_recorded_peer_questions_issue_no_sql() {
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {} ")
            .build();
        let java = JavaAnalyzer::new(project.project_dyn());
        let support = AnalyzerDefinitionLookup::new(&java, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            java.inner().analyzer_store().as_ref(),
        );
        let trace = brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::begin_production_general_sql_trace(store);
        assert!(!session.fqn("App").is_empty());
        brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::checkpoint_production_selected_sql_trace();
        let (_, reads) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(&java, || {
                assert!(
                    session
                        .fqn_in_language("q.Widget", Language::Scala)
                        .is_empty()
                );
                assert!(
                    session
                        .fqn_in_language("q.Widget", Language::Kotlin)
                        .is_empty()
                );
            });
        let sql = brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::finish_production_general_sql_trace(store);
        drop(trace);
        assert_eq!(
            sql.statement_count(),
            0,
            "absent peer delegates issue no SQL"
        );
        assert!(
            !reads.keys().is_empty(),
            "the negative reads must be recorded"
        );
        eprintln!(
            "#22013 absent peer SQL={} recorded_keys={}",
            sql.statement_count(),
            reads.keys().len()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22013: read capture made a pure-Java answer incomplete through the peer work budget"
    )]
    fn peer_name_capture_matches_uncaptured_long_names() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::read_ledger::{IndexFamily, ReadKey};

        let project = InlineTestProject::with_language(Language::Java)
            .file("Use.java", "class Use {}")
            .build();
        let java = JavaAnalyzer::new(project.project_dyn());
        let support = AnalyzerDefinitionLookup::new(&java, Language::Java);
        let scope = AnalyzerQueryScope::new(&java);
        for count in [90, 91, 100] {
            let parts: Vec<String> = (0..count).map(|n| format!("Name{n}")).collect();
            let name = parts.join(".");
            let plain = JavaResolutionSession::unbounded(&support);
            plain.observe_peer_type(
                &java,
                scope.token(),
                &java,
                &project.file("Use.java"),
                &name,
            );
            let plain_doubt = plain.peer_downgrade(&java);
            let captured = JavaResolutionSession::unbounded(&support);
            let (captured_doubt, reads) = capture_query_reads(&java, || {
                captured.observe_peer_type(
                    &java,
                    scope.token(),
                    &java,
                    &project.file("Use.java"),
                    &name,
                );
                captured.peer_downgrade(&java)
            });
            assert!(
                plain_doubt.is_none() && captured_doubt.is_none(),
                "{count} segments"
            );
            assert!(!captured.type_names.state().names.is_empty());
            for part in &parts {
                for key in [part.clone(), format!("{part}$")] {
                    assert!(
                        reads
                            .keys()
                            .contains(&ReadKey::index(IndexFamily::DefinitionIdentifier, key))
                    );
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22013: peer-name observation consumed the Java scope budget"
    )]
    fn peer_name_observation_does_not_charge_scope_budget() {
        let project = InlineTestProject::new()
            .file("Use.java", "class Use {}")
            .file("q/Other.scala", "package q\nclass Other")
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        let analyzer = workspace.analyzer();
        let scala = brokk_bifrost_analysis::analyzer::resolve_analyzer::<
            crate::analyzer::scala::ScalaAnalyzer,
        >(analyzer)
        .expect("Scala peer delegate");
        assert!(brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider::forward_definition_sources_may_exist(scala));
        let java =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<JavaAnalyzer>(analyzer).unwrap();
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::new(
            &support,
            ResolutionSession::bounded_with_total_work(ReceiverAnalysisBudget::default(), 1, None),
            true,
        );
        let scope = AnalyzerQueryScope::new(analyzer);
        let (result, _) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
                session.observe_peer_type(
                    analyzer,
                    scope.token(),
                    java,
                    &project.file("Use.java"),
                    "Missing",
                );
                assert!(session.peer_downgrade(analyzer).is_none());
                session.finish(())
            });
        assert!(!session.is_stopped());
        assert!(matches!(result, BoundedResolution::Complete { .. }));
        assert!(!session.type_names.state().names.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22013: cancellation during a peer identifier batch must not publish a Java answer"
    )]
    fn peer_identifier_batch_cancellation_stops_answer() {
        struct CancelDuringBatch<'a>(&'a CancellationToken);
        impl BoundedDefinitionLookup for CancelDuringBatch<'_> {
            fn fqn(&self, _: &str) -> Vec<CodeUnit> {
                unreachable!()
            }
            fn fqn_in_language(&self, _: &str, _: Language) -> Vec<CodeUnit> {
                unreachable!()
            }
            fn file_identifier(&self, _: &ProjectFile, _: &str) -> Vec<CodeUnit> {
                unreachable!()
            }
            fn fqn_direct_children(&self, _: &str) -> Vec<CodeUnit> {
                unreachable!()
            }
            fn package_exists(&self, _: &str) -> bool {
                unreachable!()
            }
            fn package_exists_in_language(&self, _: &str, _: Language) -> bool {
                unreachable!()
            }
            fn fqn_prefix_exists(&self, _: &str) -> bool {
                unreachable!()
            }
            fn identifiers_in_language(
                &self,
                _: Language,
                _: &[String],
            ) -> std::io::Result<Vec<CodeUnit>> {
                self.0.cancel();
                Ok(Vec::new())
            }
        }
        let project = InlineTestProject::new()
            .file("Use.java", "class Use {}")
            .file("q/Other.scala", "package q\nclass Other")
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        let analyzer = workspace.analyzer();
        let scala = brokk_bifrost_analysis::analyzer::resolve_analyzer::<
            crate::analyzer::scala::ScalaAnalyzer,
        >(analyzer)
        .expect("Scala peer delegate");
        assert!(brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider::forward_definition_sources_may_exist(scala));
        let java =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<JavaAnalyzer>(analyzer).unwrap();
        let cancellation = CancellationToken::new();
        let support = CancelDuringBatch(&cancellation);
        let session = JavaResolutionSession::bounded(
            &support,
            ReceiverAnalysisBudget::default(),
            Some(&cancellation),
        );
        let scope = AnalyzerQueryScope::new(analyzer);
        let (result, _) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
                session.observe_peer_type(
                    analyzer,
                    scope.token(),
                    java,
                    &project.file("Use.java"),
                    "Widget",
                );
                assert!(session.peer_downgrade(analyzer).is_none());
                session.finish_reported(())
            });
        assert!(matches!(result, BoundedResolution::Cancelled { .. }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17483: nested overload argument typing restarted the expression budget"
    )]
    fn nested_overload_arguments_share_expression_budget() {
        let nested = format!("{}1{}", "f(".repeat(24), ")".repeat(24));
        let source = format!(
            "class App {{ int f(int x) {{ return x; }} long f(long x) {{ return x; }} void run() {{ {nested}; }} }}"
        );
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("App.java", &source)
            .build();
        let (java, file, _) = java_owner(&fixture, "App.java", "App");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(&source).unwrap();
        let start = source.find(&nested).unwrap();
        let call = tree
            .root_node()
            .descendant_for_byte_range(start, start + nested.len())
            .unwrap();
        assert_eq!(call.kind(), "method_invocation");
        let analyzer = &java as &dyn IAnalyzer;
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let scope = AnalyzerQueryScope::new(analyzer);
        INVOCATION_BINDING_ENTRIES.with(|count| count.set(0));
        let binding = java_method_invocation_binding(
            analyzer,
            scope.token(),
            &session,
            &file,
            &source,
            tree.root_node(),
            call,
        );
        let entries = INVOCATION_BINDING_ENTRIES.with(Cell::get);
        assert!(
            entries > 1 && entries <= crate::analyzer::java::JAVA_EXPRESSION_DEPTH_LIMIT + 1,
            "visited {entries} invocations"
        );
        assert_eq!(
            binding.outcome.definitions.len(),
            2,
            "{:#?}",
            binding.outcome
        );

        // Receiver traversal reaches f(1) with no expression budget left.
        // The literal still proves the int overload without recursive typing.
        let chain = format!("f(1){}", ".next()".repeat(8));
        let source = format!(
            "class App {{ App f(int x) {{ return this; }} App f(long x) {{ return this; }} App next() {{ return this; }} void run() {{ {chain}; }} }}"
        );
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("App.java", &source)
            .build();
        let (java, file, _) = java_owner(&fixture, "App.java", "App");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(&source).unwrap();
        let start = source.find(&chain).unwrap();
        let call = tree
            .root_node()
            .descendant_for_byte_range(start, start + chain.len())
            .unwrap();
        assert_eq!(call.kind(), "method_invocation");
        let analyzer = &java as &dyn IAnalyzer;
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let scope = AnalyzerQueryScope::new(analyzer);
        let binding = java_method_invocation_binding(
            analyzer,
            scope.token(),
            &session,
            &file,
            &source,
            tree.root_node(),
            call,
        );
        assert_eq!(
            binding.outcome.definitions.len(),
            1,
            "{:#?}",
            binding.outcome
        );
        assert_eq!(binding.outcome.definitions[0].identifier(), "next");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17483: external contextual supertypes left workspace overload inventories falsely closed"
    )]
    fn external_contextual_supertype_keeps_overload_inventory_open() {
        let temp = tempfile::tempdir().unwrap();
        let source_dir = temp.path().join("src/dependency");
        let classes = temp.path().join("classes");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::create_dir_all(&classes).unwrap();
        let base = source_dir.join("Base.java");
        std::fs::write(&base, "package dependency; public class Base { public static class Parent { public long open() { return 1; } } }").unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            std::process::Command::new("javac")
                .arg("-d")
                .arg(&classes)
                .arg(&base),
        );
        let jar = temp.path().join("dependency.jar");
        brokk_bifrost_analysis::test_support::run_command_success(
            std::process::Command::new("jar")
                .current_dir(&classes)
                .arg("cf")
                .arg(&jar)
                .arg("."),
        );
        let source = "class Holder extends dependency.Base { class Child extends Parent { int open(Object... xs) { return 1; } } }";
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let mut config = brokk_bifrost_analysis::test_support::no_host_jdk_config();
        config.jvm.external_dependencies.artifact_paths.push(
            brokk_bifrost_analysis::analyzer::JvmExternalArtifact {
                artifact_path: jar,
                source_artifact_path: None,
                coordinate: None,
                origin: brokk_bifrost_analysis::analyzer::JvmExternalArtifactOrigin::Explicit,
            },
        );
        let workspace = project.workspace_analyzer(config.clone());
        let catalog =
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackCatalog::open_ephemeral(
                Default::default(),
            )
            .unwrap();
        let request = brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(), controls: Vec::new(), limits: Default::default(),
        };
        let cancellation = CancellationToken::new();
        let activation = workspace.activate_dependency_packs(
            &config,
            &[brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem::Jvm],
            brokk_bifrost_analysis::analyzer::workspace::DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &request,
                limits: Default::default(),
                cancellation: &cancellation,
            },
        );
        assert!(matches!(activation.runtime, Some(brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready { .. })), "{activation:?}");
        let analyzer = workspace.analyzer();
        let file = project.file("App.java");
        let child = analyzer
            .declarations(&file)
            .into_iter()
            .find(|u| u.is_class() && u.identifier() == "Child")
            .unwrap();
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let scope = AnalyzerQueryScope::new(analyzer);
        assert!(
            java_hierarchy_supertype_coverage(
                analyzer,
                scope.token(),
                &session,
                &child,
                |_| false,
                |_, _, _| false
            )
            .kind
                == JavaHierarchySupertypeCoverage::External
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17483: implicit varargs with arguments donated an unproven return declaration"
    )]
    fn implicit_varargs_arguments_do_not_prove_a2_return_selection() {
        let source = "class App { String open(String... xs) { return null; } void run() { open(1); open(); } }";
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let (java, file, _) = java_owner(&fixture, "App.java", "App");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let analyzer = &java as &dyn IAnalyzer;
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let scope = AnalyzerQueryScope::new(analyzer);
        let call = |text: &str| {
            let start = source.find(text).unwrap();
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, start + text.len())
                .unwrap();
            assert_eq!(node.kind(), "method_invocation");
            node
        };
        assert!(matches!(
            a2_java_source_invocation_return_declaration(
                analyzer,
                scope.token(),
                &session,
                &file,
                source,
                call("open(1)")
            ),
            JavaSourceInvocationReturn::UnprovenApplicability
        ));
        assert!(matches!(
            a2_java_source_invocation_return_declaration(
                analyzer,
                scope.token(),
                &session,
                &file,
                source,
                call("open()")
            ),
            JavaSourceInvocationReturn::Source { .. }
        ));
    }

    #[test]
    fn field_type_metadata_requires_complete_agreement() {
        let complete = vec![
            SignatureMetadata::new("value", Vec::new()).with_return_type_text(Some("Target")),
            SignatureMetadata::new("value", Vec::new()).with_return_type_text(Some("Target")),
        ];
        assert_eq!(
            brokk_bifrost_jvm::java::graph::resolver::java_field_type_text_from_metadata(&complete)
                .as_deref(),
            Some("Target")
        );

        let missing = vec![SignatureMetadata::new("value", Vec::new())];
        assert!(
            brokk_bifrost_jvm::java::graph::resolver::java_field_type_text_from_metadata(&missing)
                .is_none()
        );

        let conflicting = vec![
            SignatureMetadata::new("value", Vec::new()).with_return_type_text(Some("Target")),
            SignatureMetadata::new("value", Vec::new()).with_return_type_text(Some("Other")),
        ];
        assert!(
            brokk_bifrost_jvm::java::graph::resolver::java_field_type_text_from_metadata(
                &conflicting
            )
            .is_none()
        );
    }

    #[test]
    fn constructor_context_uses_constructor_bit_for_same_named_method() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "Widget.java",
                "class Widget { Widget(int size) {} int Widget() { return 0; } }\n",
            )
            .build();
        let (java, _file, owner) = java_owner(&fixture, "Widget.java", "Widget");
        let candidates = java
            .direct_children(&owner)
            .into_iter()
            .filter(CodeUnit::is_function)
            .collect::<Vec<_>>();
        let context = java
            .constructor_context(&owner, candidates, Some(1))
            .expect("canonical constructor facts");

        assert_eq!(context.constructors.len(), 1);
        assert!(
            java.signature_metadata(&context.constructors[0])
                .iter()
                .all(|metadata| metadata.callable_is_constructor())
        );
        assert!(!context.owner_shape_accepts);
    }

    #[test]
    fn record_constructor_is_explicit_before_canonical_owner_fallback() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("Point.java", "record Point(int x) { Point(int x) {} }\n")
            .build();
        let (java, _file, owner) = java_owner(&fixture, "Point.java", "Point");
        let candidates = java
            .direct_children(&owner)
            .into_iter()
            .filter(CodeUnit::is_function)
            .collect::<Vec<_>>();
        let explicit = java
            .constructor_context(&owner, candidates, Some(1))
            .expect("record constructor facts");
        assert_eq!(explicit.constructors.len(), 1);
        assert!(explicit.owner_shape_accepts);

        let fallback = java
            .constructor_context(&owner, Vec::new(), Some(1))
            .expect("record canonical owner shape");
        assert!(fallback.constructors.is_empty());
        assert!(fallback.owner_shape_accepts);
    }

    #[test]
    fn missing_or_conflicting_callable_facts_are_not_proven_misses() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "Worker.java",
                "class Worker { public static void run() {} public void run() {} }\n",
            )
            .build();
        let (java, _file, owner) = java_owner(&fixture, "Worker.java", "Worker");
        let member = java
            .direct_children(&owner)
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "run")
            .expect("same-named methods");

        assert_eq!(java.signature_metadata(&member).len(), 2);
        assert!(java_callable_facts(&java, &member).is_none());
        assert!(java_callable_arity(&java, &member).is_none());
        assert!(TargetSpec::from_target(&java, &member).is_none());

        let analyzer = &java as &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        // This function-shaped unit is deliberately absent from the index, so
        // its canonical metadata read is empty. The applicability contract
        // must retain it as unknown rather than turn missing rows into a miss.
        let unknown = CodeUnit::new(
            member.source().clone(),
            CodeUnitType::Function,
            owner.fq_name(),
            "unrecorded",
        );
        let applicability = java_candidate_applicability(
            analyzer,
            &session,
            std::slice::from_ref(&unknown),
            Some(1),
            None,
        );
        assert_eq!(applicability.winners, vec![unknown]);
        assert_eq!(applicability.verdicts.len(), 1);
        assert_eq!(
            applicability.verdicts[0].verdict,
            ApplicabilityVerdict::Unknown
        );

        let synthetic_fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "Host.java",
                "class Host { Runnable value = new Runnable() { public void run() {} }; }\n",
            )
            .build();
        let (synthetic_java, _file, synthetic_owner) =
            java_owner(&synthetic_fixture, "Host.java", "Host");
        let anonymous = synthetic_java
            .all_declarations()
            .find(|unit| unit.source() == synthetic_owner.source() && unit.is_synthetic());
        // The synthetic class has no source-owned constructor shape. It is an
        // unavailable read, not evidence that an implicit constructor is absent.
        let anonymous = anonymous.expect("anonymous class unit");
        assert!(
            synthetic_java
                .constructor_context(&anonymous, Vec::new(), Some(0))
                .is_none()
        );
    }

    #[test]
    fn foreign_source_return_retains_qualified_generic_owner() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "Factory.java",
                "class Box<T> { class Inner {} } class Factory { Box<String>.Inner make() { return null; } }\n",
            )
            .file("Use.java", "class Use {}\n")
            .build();
        let (java, file, owner) = java_owner(&fixture, "Factory.java", "Factory");
        let method = java
            .direct_children(&owner)
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "make")
            .expect("foreign factory method");
        let analyzer = &java as &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let scope = AnalyzerQueryScope::new(analyzer);
        let JavaReturnType::Types(types) = java_return_type_from_source_facts(
            analyzer,
            scope.token(),
            &java,
            &session,
            &file,
            &method,
        ) else {
            panic!("one nominal return type");
        };
        assert_eq!(types.len(), 1);
        assert_eq!(types[0].unit.identifier(), "Inner");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23722: foreign returns rejected dotted trivia and missed type variables in qualifiers"
    )]
    fn java_qualified_argument_projection_after_reopen() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::persistent_store_context_without_automatic_gc;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

        let source = r#"package p;
class FooB {}
class List<E> {}
@interface Ann {}
class BoxB<E> { E take() { return null; } }
class Outer<U> {
    class Nested { U outer() { return null; } }
    class Mid<V> { class Leaf {} }
}
class Derived<T> extends BoxB<Outer<T>.Nested> {
    BoxB<Outer<T>.Nested> variable() { return this; }
    BoxB<Outer<T>.Mid<String>.Leaf> multi() { return null; }
    BoxB<Outer<List<T>>.Nested> deep() { return null; }
    BoxB<Outer<?>.Nested> wild() { return null; }
    BoxB<Outer<List<?>>.Nested> nestedWild() { return null; }
    BoxB<Outer<>.Nested> malformed() { return null; }
    BoxB<Outer<int[]>.Nested> primArray() { return null; }
    BoxB<Outer<@Ann int[][]>.Nested> annotatedArray() { return null; }
    BoxB<Outer<p.var.FooB>.Nested> varPkg() { return null; }
    BoxB<Outer<T[]>.Nested> variableArray() { return null; }
    BoxB<Outer<List<?>[]>.Nested> wildArray() { return null; }
    BoxB<Outer<var>.Nested> inferred() { return null; }
    BoxB<T> direct() { return null; }
}
class Factory {
    <V extends BoxB<p /* comment */ . FooB>> V spaced() { return null; }
    <V extends BoxB<Outer.@Ann Nested>> V annotated() { return null; }
    <V extends BoxB<Outer<FooB>.Nested>> V concrete() { return null; }
}"#;
        let caller = "package p; class Use { Factory factory; }";
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("p/Factory.java", source)
            .file("p/Use.java", caller)
            .file("p/var/FooB.java", "package p.var; public class FooB {}")
            .build();
        let open = || {
            let project = fixture.project_dyn();
            let context = persistent_store_context_without_automatic_gc(project.as_ref()).unwrap();
            let mut config = AnalyzerConfig::default();
            config.jvm.standard_library_discovery.discover_java_home = false;
            JavaAnalyzer::new_with_config_store_context(project, config, context, None).unwrap()
        };
        let library = fixture.file("p/Factory.java");
        let project_returns = |java: &JavaAnalyzer, file: ProjectFile, text: &str| {
            let tree = brokk_bifrost_jvm::java::declarations::parse_tree(text).unwrap();
            let support = AnalyzerDefinitionLookup::new(java, Language::Java);
            let session = JavaResolutionSession::unbounded(&support);
            let scope = AnalyzerQueryScope::new(java);
            let declarations = java.all_declarations().collect::<Vec<_>>();
            let returned = |name: &str| {
                let method = declarations
                    .iter()
                    .find(|unit| unit.is_function() && unit.identifier() == name)
                    .unwrap_or_else(|| panic!("missing {name} in {declarations:?}"));
                if method.source() == &file {
                    java_return_type_of(
                        java,
                        scope.token(),
                        java,
                        &session,
                        &file,
                        text,
                        tree.root_node(),
                        &session.ranges(java, method)[0],
                    )
                } else {
                    java_return_type_from_source_facts(
                        java,
                        scope.token(),
                        java,
                        &session,
                        &library,
                        method,
                    )
                }
            };
            assert!(matches!(
                returned("outer"),
                JavaReturnType::OtherTypeVariable { .. }
            ));
            let mut results = Vec::new();
            for name in [
                "spaced",
                "concrete",
                "annotated",
                "direct",
                "variable",
                "multi",
                "deep",
                "wild",
                "nestedWild",
                "malformed",
                "primArray",
                "annotatedArray",
                "varPkg",
                "variableArray",
                "wildArray",
                "inferred",
            ] {
                let boxes = match returned(name) {
                    JavaReturnType::GenericOwnerTypes { types, .. } => types,
                    JavaReturnType::MethodTypeParameter {
                        bounds,
                        proper_bounds: true,
                        ..
                    } => bounds,
                    _ => panic!("{name}: expected an owner return or a proper bound"),
                };
                let [boxed] = boxes.as_slice() else {
                    panic!("{name}: {boxes:?}")
                };
                assert_eq!(boxed.unit.identifier(), "BoxB");
                let JavaReceiverTypeArguments::Listed(slots) = &boxed.arguments else {
                    panic!("{name}: expected a written argument")
                };
                if name == "direct" {
                    assert_eq!(slots.as_slice(), [JavaTypeArgument::Owner(0)]);
                    continue;
                }
                let [slot] = slots.as_slice() else {
                    panic!("{name}: {slots:?}")
                };
                let values = java_receiver_types_of_spelling(
                    java,
                    scope.token(),
                    java,
                    &session,
                    &file,
                    text,
                    tree.root_node(),
                    slot,
                );
                let resolved = match values.as_slice() {
                    [ty] => Some(ty.unit.identifier().to_owned()),
                    [] if *slot == JavaTypeArgument::Unknown => None,
                    _ => panic!("{name}: {slot:?} produced {values:?}"),
                };
                results.push((name, resolved));
            }
            scope.read_completion().unwrap();
            results
        };
        let active = project_returns(&open(), library.clone(), source);
        let reopened = open();
        // Package lookup independently reads the file. Warm only that memo,
        // then force the declaration reader through the persisted facts.
        assert_eq!(reopened.cached_package_name(&library).as_deref(), Some("p"));
        reopened.inner().clear_transient_file_states_for_test();
        std::fs::remove_file(library.abs_path()).unwrap();
        assert!(
            reopened
                .inner()
                .canonical_source_read(&library, "java")
                .unwrap()
                .retained_primary()
                .is_none()
        );
        let foreign = project_returns(&reopened, fixture.file("p/Use.java"), caller);
        assert_eq!(foreign, active);
        for (name, result) in foreign {
            let expected = match name {
                "spaced" => Some("FooB"),
                "concrete" | "annotated" | "primArray" | "annotatedArray" | "varPkg" => {
                    Some("Nested")
                }
                _ => None,
            };
            assert_eq!(result.as_deref(), expected, "{name}");
        }
    }

    #[test]
    fn foreign_source_facts_resolve_local_anonymous_return_nominal() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "Factory.java",
                "class Factory { Object make() { class Local { void ping() {} } return new Local() {}; } }\n",
            )
            .file("Use.java", "class Use { void use(Factory factory) { factory.make(); } }\n")
            .build();
        let (java, file, owner) = java_owner(&fixture, "Factory.java", "Factory");
        let method = java
            .direct_children(&owner)
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "make")
            .expect("foreign factory method");
        let analyzer = &java as &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let scope = AnalyzerQueryScope::new(analyzer);
        let mounted = java
            .declaration_source_facts(scope.token(), &file)
            .expect("foreign Java source facts");
        let anonymous = mounted
            .declaration_units
            .iter()
            .find_map(|(callable, units)| {
                units.iter().any(|unit| unit == &method).then(|| {
                    mounted.facts.anonymous_returns.iter().find(|fact| {
                        fact.callable == *callable
                            && matches!(
                                fact.status,
                                brokk_bifrost_core::analyzer::java_facts::JavaAnonymousReturnStatus::AllAnonymous
                            )
                            && !fact.returns.is_empty()
                    })
                })
            })
            .flatten()
            .expect("canonical anonymous return fact");
        let entry = anonymous.returns.first().expect("anonymous return entry");
        let types = java_receiver_types_from_source_type_facts(
            analyzer,
            scope.token(),
            &java,
            &session,
            &file,
            mounted.as_ref(),
            entry.declared_type,
        );
        assert_eq!(types.len(), 1);
        assert_eq!(types[0].unit.identifier(), "Local");
    }

    #[test]
    fn foreign_source_return_alternatives_require_agreement() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "Factory.java",
                "class Factory { class Target {} class Other {} Target make() { return null; } Other make() { return null; } }\n",
            )
            .file("Use.java", "class Use {}\n")
            .build();
        let (java, factory_file, owner) = java_owner(&fixture, "Factory.java", "Factory");
        let method = java
            .direct_children(&owner)
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "make")
            .expect("foreign overloaded return method");
        let analyzer = &java as &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        let scope = AnalyzerQueryScope::new(analyzer);
        let raw = java_return_type_from_source_facts(
            analyzer,
            scope.token(),
            &java,
            &session,
            &factory_file,
            &method,
        );
        let JavaReturnType::Alternatives(alternatives) = raw else {
            panic!("duplicate source declaration bridges must remain alternatives");
        };
        assert_eq!(alternatives.len(), 2);

        let use_file = fixture.file("Use.java");
        let use_source = "class Use {}\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .expect("Java parser language");
        let tree = parser.parse(use_source, None).expect("parsed use fixture");
        let projected = java_method_return_types(
            analyzer,
            scope.token(),
            &java,
            &session,
            &use_file,
            use_source,
            tree.root_node(),
            &[JavaReceiverType::plain(owner)],
            &method,
            JavaCallInference::Constrained,
        );
        assert!(
            projected.is_empty(),
            "conflicting same-key foreign returns cannot establish a precise receiver"
        );
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22169: one budget step read every direct parent's members before the next check"
    )]
    fn annotation_owner_wide_hierarchy_is_bounded() {
        use super::*;
        use brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome;
        use brokk_bifrost_jvm::java::graph::{
            AnnotationGapKind, AnnotationOwnerProof, JavaGraphSource,
        };
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingHierarchy<'a> {
            inner: &'a dyn brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider,
            visits: &'a AtomicUsize,
        }
        impl brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider for CountingHierarchy<'_> {
            fn get_direct_ancestors(
                &self,
                unit: &CodeUnit,
            ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
                self.visits.fetch_add(1, Ordering::Relaxed);
                self.inner.get_direct_ancestors(unit)
            }

            fn get_direct_descendants(
                &self,
                unit: &CodeUnit,
            ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
                self.inner.get_direct_descendants(unit)
            }
        }

        for count in [4, 70] {
            let mut source = String::from("@interface Ann { int x(); } ");
            for n in 0..count {
                source.push_str(&format!("interface I{n} {{}} "));
            }
            let parents = (0..count)
                .map(|n| format!("I{n}"))
                .collect::<Vec<_>>()
                .join(", ");
            source.push_str(&format!(
                "class Use implements {parents} {{ void f() {{ @Ann(x = 1) int v = 0; }} }}"
            ));
            let project = InlineTestProject::with_language(Language::Java)
                .file("Use.java", &source)
                .build();
            let java = JavaAnalyzer::new(project.project_dyn());
            let file = project.file("Use.java");
            let tree = brokk_bifrost_jvm::java::declarations::parse_tree(&source).unwrap();
            let start = source.find("@Ann(x").unwrap();
            let end = start + "@Ann(x = 1)".len();
            let annotation = tree
                .root_node()
                .named_descendant_for_byte_range(start, end)
                .unwrap();
            assert_eq!(annotation.kind(), "annotation");
            let scope = AnalyzerQueryScope::new(&java);
            let cancellation = CancellationToken::new();
            let steps = Cell::new(0);
            let hierarchy_visits = AtomicUsize::new(0);
            let hierarchy = CountingHierarchy {
                inner: java.type_hierarchy_provider().unwrap(),
                visits: &hierarchy_visits,
            };
            let result =
                brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier(
                    &java,
                    &cancellation,
                    |frontier| {
                        steps.set(0);
                        let graph = JavaGraphSource {
                            token: scope.token(),
                            index: &java,
                            hierarchy: Some(&hierarchy),
                            relational_definitions: frontier,
                        };
                        brokk_bifrost_jvm::java::graph::annotation_owner_proof(
                            &java,
                            &graph,
                            &file,
                            &source,
                            annotation,
                            &|| {
                                steps.set(steps.get() + 1);
                                true
                            },
                        )
                    },
                );
            if count == 4 {
                assert!(
                    matches!(
                        result,
                        RelationalFrontierOutcome::Complete(AnnotationOwnerProof::Source { .. })
                    ),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(
                        result,
                        RelationalFrontierOutcome::Complete(AnnotationOwnerProof::Gap {
                            kind: AnnotationGapKind::Incomplete,
                            ref reason,
                        }) if reason.contains("visit cap")
                    ),
                    "{result:?}"
                );
                assert_eq!(hierarchy_visits.load(Ordering::Relaxed), 64);
                assert!(steps.get() >= hierarchy_visits.load(Ordering::Relaxed));
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22169: annotation local-type probing ran before the resolution budget could stop it"
    )]
    fn annotation_local_type_refusal_stops_without_import_fallback() {
        use super::*;
        use brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome;
        use brokk_bifrost_jvm::java::graph::{
            AnnotationGapKind, AnnotationOwnerProof, JavaGraphSource,
        };
        use std::cell::Cell;

        let mut source = String::from("import q.Ann; class Use { void f() { ");
        for n in 0..12 {
            source.push_str(&format!("class Local{n} {{}} "));
        }
        source.push_str("class Ann {} @Ann(x = 1) int v = 0; } }");
        let project = InlineTestProject::with_language(Language::Java)
            .file("Use.java", &source)
            .file("Ann.java", "package q; public @interface Ann { int x(); }")
            .build();
        let java = JavaAnalyzer::new(project.project_dyn());
        let file = project.file("Use.java");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(&source).unwrap();
        let start = source.find("@Ann(x").unwrap();
        let end = start + "@Ann(x = 1)".len();
        let annotation = tree
            .root_node()
            .named_descendant_for_byte_range(start, end)
            .unwrap();
        let scope = AnalyzerQueryScope::new(&java);
        for refusal in [1, 4, 12] {
            let steps = Cell::new(0);
            let result =
                brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier(
                    &java,
                    &CancellationToken::new(),
                    |frontier| {
                        let graph = JavaGraphSource {
                            token: scope.token(),
                            index: &java,
                            hierarchy: java.type_hierarchy_provider(),
                            relational_definitions: frontier,
                        };
                        brokk_bifrost_jvm::java::graph::annotation_owner_proof(
                            &java,
                            &graph,
                            &file,
                            &source,
                            annotation,
                            &|| {
                                steps.set(steps.get() + 1);
                                steps.get() < refusal
                            },
                        )
                    },
                );
            assert_eq!(steps.get(), refusal);
            assert!(
                matches!(
                    result,
                    RelationalFrontierOutcome::Complete(AnnotationOwnerProof::Gap {
                        kind: AnnotationGapKind::Incomplete,
                        ref reason,
                    }) if reason.contains("local type resolution")
                ),
                "refusal {refusal}: {result:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22169: go-to-definition on an annotation key walked inherited member types outside the resolution budget"
    )]
    fn annotation_key_hierarchy_honors_scope_budget() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
        let mut source = String::from("@interface Ann { int x(); } class B0 {} ");
        for n in 1..20 {
            source.push_str(&format!("class B{n} extends B{} {{}} ", n - 1));
        }
        source.push_str("class Use extends B19 { void f() { @Ann(x = 1) int v = 0; } }");
        let project = InlineTestProject::with_language(Language::Java)
            .file("Use.java", &source)
            .build();
        let java = JavaAnalyzer::new(project.project_dyn());
        let file = project.file("Use.java");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(&source).unwrap();
        let start = source.find("x = 1").unwrap();
        let site = ResolvedReferenceSite {
            path: file.to_string(),
            text: "x".into(),
            range: Range {
                start_byte: start,
                end_byte: start + 1,
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start,
            focus_end_byte: start + 1,
        };
        let support = AnalyzerDefinitionLookup::new(&java, Language::Java);
        let session = JavaResolutionSession::new(
            &support,
            ResolutionSession::bounded_with_total_work(ReceiverAnalysisBudget::default(), 45, None),
            true,
        );
        let result = resolve_java_bounded(&java, &session, &file, &source, Some(&tree), &site);
        assert!(
            matches!(result, BoundedResolution::Exceeded { .. }),
            "{result:?}"
        );
    }

    #[test]
    fn wildcard_ambiguity_provider_stop_blocks_argument_fallback() {
        use super::*;
        use crate::analyzer::jvm::external::with_external_data_stop_for_test;
        use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
        let project = InlineTestProject::with_language(Language::Java)
            .file("dep/Mode.java", "package dep; public class Mode {}")
            .file(
                "Use.java",
                "import dep.*; class Use { void accept(Mode m) {} }",
            )
            .build();
        let java = JavaAnalyzer::new(project.project_dyn());
        let file = project.file("Use.java");
        let support = AnalyzerDefinitionLookup::new(&java, Language::Java);
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&java);
        let baseline = JavaResolutionSession::unbounded(&support);
        let resolved = java_file_level_unique_type(
            &java,
            scope.token(),
            &java,
            &baseline,
            &file,
            "Mode",
            None,
        );
        assert_eq!(
            resolved
                .as_ref()
                .map(|unit| unit.fq_name().to_string())
                .as_deref(),
            Some("dep.Mode")
        );
        let session = JavaResolutionSession::unbounded(&support);
        let resolved = with_external_data_stop_for_test(|| {
            java_file_level_unique_type(&java, scope.token(), &java, &session, &file, "Mode", None)
        });
        assert!(resolved.is_none());
        assert!(
            session.is_stopped(),
            "ambiguity lookup must stop the session"
        );
        assert!(session.provider_stop.get().is_some());
        // Conversion only enters its fallback on Complete { value: None }.
        assert!(matches!(
            session.finish(resolved),
            BoundedResolution::Unavailable { .. }
        ));
    }

    #[test]
    fn cancellation_during_unprepared_lookup_wins_over_provider_stop() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}")
            .build();
        let java = JavaAnalyzer::new(project.project_dyn());
        let support = AnalyzerDefinitionLookup::new(&java, Language::Java);
        let cancellation = CancellationToken::new();
        let session = JavaResolutionSession::bounded(
            &support,
            ReceiverAnalysisBudget::default(),
            Some(&cancellation),
        );
        let _scope = AnalyzerQueryScope::capturing_read_incompleteness(&java);
        assert!(
            crate::analyzer::jvm::external::with_external_data_stop_for_test(|| {
                session.query_external_optional::<()>(|| {
                    cancellation.cancel();
                    java.external_declaration_index().map(|_| Some(()))
                })
            })
            .is_none()
        );
        assert!(session.provider_stop.get().is_some());
        assert!(
            matches!(session.finish_reported(()), BoundedResolution::Cancelled { work } if work.scope_nodes > 0)
        );
    }

    #[test]
    fn witness_member_rows_charge_one_optional_lookup_each() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}")
            .build();
        let java = JavaAnalyzer::new(project.project_dyn());
        let support = AnalyzerDefinitionLookup::new(&java, Language::Java);
        for member in ["method", "field"] {
            let session = JavaResolutionSession::new(
                &support,
                ResolutionSession::bounded_with_total_work(
                    ReceiverAnalysisBudget::default(),
                    2,
                    None,
                ),
                true,
            );
            let before = session.resolution().scope_step_calls();
            assert_eq!(
                session.query_external_optional(|| Ok(Some(member))),
                Some(member)
            );
            assert_eq!(
                session.resolution().scope_step_calls() - before,
                2,
                "{member} must charge the same one optional row as the original success path"
            );
            assert!(
                matches!(session.resolution().finish(()), BoundedResolution::Complete { work, .. } if work.scope_nodes == 2)
            );
        }
    }

    #[test]
    fn typed_proof_refusal_blocks_only_operational_and_budget_fallback() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        assert!(!super::java_typed_proof_blocks_fallback(&[]));
        assert!(!super::java_typed_proof_blocks_fallback(&[
            QueryReadIncomplete::SemanticEvidenceGap("known gap".into()),
        ]));
        for reason in [
            QueryReadIncomplete::SemanticEvidenceUnavailable("read failed".into()),
            QueryReadIncomplete::Cancelled,
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    "fixed_limit",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
        ] {
            assert!(super::java_typed_proof_blocks_fallback(&[reason]));
        }
    }

    use crate::analyzer::usages::get_definition::java::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn workspace_reference_overloads_keep_unknown_hierarchy_open() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
        use brokk_bifrost_core::analyzer::exception_handling::collect_nodes_by_kind;
        let source = "class A extends Missing {} class B {} class App { void f(A a) {} void f(B b) {} void g(A value) { f(value); } }";
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let java = JavaAnalyzer::from_project(project.project().clone());
        let file = project.file("App.java");
        let candidates = java
            .all_declarations()
            .filter(|unit| unit.is_function() && unit.identifier() == "f")
            .collect::<Vec<_>>();
        assert_eq!(candidates.len(), 2);
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let calls = collect_nodes_by_kind(tree.root_node(), "argument_list");
        assert_eq!(calls.len(), 1);
        let actuals = [calls[0].named_child(0).expect("call argument")];
        let site = JavaCallSite {
            file: &file,
            source,
            arguments: Some(&actuals),
            has_explicit_type_arguments: false,
            interface_static_qualifier: false,
            lexical_owner: false,
            remaining: crate::analyzer::java::JAVA_EXPRESSION_DEPTH_LIMIT,
        };
        let support = AnalyzerDefinitionLookup::new(&java, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        assert!(
            java_source_reference_applicability(
                &java,
                &session,
                &candidates,
                site,
                &mut HashMap::default()
            )
            .is_none()
        );
    }

    // Hard-won: #17011: comment extras after new were counted as enclosing receivers.
    // Exercise the lookup's AST guard directly; #17040 tracks the separate indexing crash.
    #[test]
    fn creation_receiver_qualification_skips_comments() {
        let source = "class C { void f(Outer outer) { new /* a */ /* b */ Base(); new <String> Base(); outer /* d */ . /* e */ new /* c */ Inner(); } }";
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let creation = |expression: &str| {
            let start = source.find(expression).unwrap();
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, start + expression.len())
                .unwrap();
            assert_eq!(node.kind(), "object_creation_expression");
            node
        };
        let unqualified = creation("new /* a */ /* b */ Base()");
        let qualified = creation("outer /* d */ . /* e */ new /* c */ Inner()");
        let generic_constructor = creation("new <String> Base()");
        assert!(
            generic_constructor
                .child_by_field_name("type_arguments")
                .is_some()
        );
        assert!(java_creation_starts_with_new(unqualified));
        assert!(!java_creation_starts_with_new(qualified));
        let enclosing =
            brokk_bifrost_jvm::java::graph_support::java_object_creation_enclosing_expression;
        assert!(
            enclosing(
                unqualified,
                unqualified.child_by_field_name("type").unwrap()
            )
            .is_none()
        );
        let actual = enclosing(qualified, qualified.child_by_field_name("type").unwrap()).unwrap();
        assert_eq!(java_node_text(actual, source), "outer");
    }

    // Hard-won: #17011: an anonymous initializer may inherit a field with the enclosing parameter's name.
    #[test]
    fn identity_binding_stops_at_anonymous_initializer() {
        let source = "class C { void f(First r) { r.direct(); new Holder() {{ r.inner(); }}; } }";
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let node = |text: &str| {
            let start = source.find(text).unwrap();
            tree.root_node()
                .descendant_for_byte_range(start, start + 1)
                .unwrap()
        };
        let ty = node("First");
        assert!(java_identity_binding_visible_at_use(ty, node("r.direct")));
        assert!(!java_identity_binding_visible_at_use(ty, node("r.inner")));
    }

    #[test]
    fn identity_binder_memo_shares_tree_across_scopes_and_requests() {
        use brokk_bifrost_core::domain_memo::DomainMemo;
        use std::sync::atomic::Ordering;
        let source = "class C { void a(Object p) { if (p instanceof String x) { x.toString(); x.length(); } } void b(Object p) { p.toString(); } }";
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let memo = JavaIdentityBinderMemo::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1 << 20),
        );
        fn site<'tree>(tree: &'tree Tree, source: &str, text: &str) -> Node<'tree> {
            let start = source.find(text).unwrap();
            tree.root_node()
                .descendant_for_byte_range(start, start + 1)
                .unwrap()
        }
        let read = |request, tree: &Tree, text, cancellation| {
            java_identity_pattern_names_with_memo(
                Some(&memo),
                Some(request),
                Some(tree),
                source,
                site(tree, source, text),
                cancellation,
            )
        };
        assert!(read(1, &tree, "x.toString", None).unwrap().contains("x"));
        assert!(read(1, &tree, "x.length", None).unwrap().contains("x"));
        assert_eq!(memo.scans.load(Ordering::Relaxed), 1);
        assert!(!read(1, &tree, "p.toString", None).unwrap().contains("x"));
        assert_eq!(memo.scans.load(Ordering::Relaxed), 2);
        // Both scopes share one paid tree backing, using the same calibrated
        // native estimate as the prepared-syntax cache.
        let keys = memo.entries.keys_for_test();
        assert_eq!(keys.len(), 1);
        let entry = memo.entries.peek(&keys[0]).unwrap();
        assert_eq!(
            entry.tree_charge,
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(
                source.len()
            )
        );
        assert_eq!(entry.scopes.lock().unwrap().entries.len(), 2);
        assert_eq!(
            brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&*entry),
            std::mem::size_of::<JavaIdentityBinderEntry>()
                + entry.tree_charge
                + entry.slots_charge
                + JAVA_BINDER_NAMES_BUDGET,
        );
        drop(entry);
        let second_tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        assert!(
            read(1, &second_tree, "x.length", None)
                .unwrap()
                .contains("x")
        );
        assert_eq!(memo.scans.load(Ordering::Relaxed), 3);
        assert!(read(2, &tree, "x.length", None).unwrap().contains("x"));
        assert_eq!(memo.scans.load(Ordering::Relaxed), 3);
        let small = JavaIdentityBinderMemo::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024),
        );
        for _ in 0..2 {
            assert!(
                java_identity_pattern_names_with_memo(
                    Some(&small),
                    Some(1),
                    Some(&tree),
                    source,
                    site(&tree, source, "x.length"),
                    None
                )
                .unwrap()
                .contains("x")
            );
        }
        assert!(small.entries.keys_for_test().is_empty());
        assert_eq!(small.scans.load(Ordering::Relaxed), 2);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        assert!(read(1, &tree, "x.length", Some(&cancellation)).is_none());
        assert_eq!(memo.scans.load(Ordering::Relaxed), 3);
        assert!(
            java_identity_pattern_names_with_memo(
                None,
                None,
                None,
                source,
                site(&tree, source, "x.length"),
                None
            )
            .unwrap()
            .contains("x")
        );
    }

    #[test]
    #[hardwon(
        "#3699: External constructor proof keeps the semantic model’s constructor member identity and arity"
    )]
    fn external_constructor_keeps_the_model_member_identity() {
        use brokk_bifrost_analysis::analyzer::semantic_model::*;
        use serde_json::json;
        let source = "import example.Box; class App { Object make(int value) { return new Box(value); } Object field() { return new Box(0) {}.value; } }";
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let result = workspace
            .ensure_resolution_for_languages(&[Language::Java], &cancellation, &cancellation)
            .unwrap();
        assert!(
            matches!(
                result,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{result:?}"
        );
        let pack = compile_source(SourceFormat::Json, &serde_json::to_vec(&json!({
            "schema_version": 2, "pack_id": "test.constructor", "version": "1.0.0",
            "producer": {"name": "contract", "version": "1.0.0"}, "language": "java", "ecosystem": "jdk",
            "compatibility": {"bifrost": ">=0.8.0, <1.0.0", "toolchains": [{"name": "jdk", "requirement": ">=17.0.0"}]},
            "provenance": {"source": "test:inline"}, "license": "Apache-2.0", "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "declarations", "activation": [{"toolchain": {"name": "jdk", "version": ">=17.0.0"}, "targets": ["jvm"], "configurations": []}],
                "payload": {"kind": "declaration_facts", "types": [{
                    "id": "box", "name": "example.Box", "type_kind": "class", "visibility": "public",
                    "is_abstract": false, "is_sealed": false,
                    "locator": {"kind": "artifact", "path": "example/Box.java", "symbol": "example.Box"}
                }], "members": [{
                    "id": "box.init", "owner": "box", "name": "<init>", "member_kind": "constructor",
                    "visibility": "public", "is_static": false, "is_abstract": false, "is_virtual": false,
                    "callable_family_complete": true,
                    "signature": {"parameters": [{"name": "value", "type": {"kind": "named", "name": "int"}}]},
                    "locator": {"kind": "artifact", "path": "example/Box.java", "symbol": "box.init"}
                }, {
                    "id": "box.value", "owner": "box", "name": "value", "member_kind": "field",
                    "visibility": "public", "is_static": false, "is_abstract": false, "is_virtual": false,
                    "signature": {"parameters": [], "returns": {"kind": "named", "name": "java.lang.String"}},
                    "locator": {"kind": "artifact", "path": "example/Box.java", "symbol": "box.value"}
                }]}
            }]
        })).unwrap(), &CompilerOptions::default()).expect("valid contract pack");
        let catalog =
            SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).expect("catalog");
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "constructor-contract".into(),
                },
            )
            .expect("register pack");
        let activation = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "java".into(),
                    ecosystem: "jdk".into(),
                    package: None,
                    module: None,
                    toolchain: Some(CatalogCoordinate {
                        name: "jdk".into(),
                        version: Some(semver::Version::new(21, 0, 0)),
                    }),
                    target: Some("jvm".into()),
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            },
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert!(
            matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
            "{activation:#?}"
        );
        let analyzer = workspace.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        // Anonymous construction still supplies the ordinary external field
        // type; it cannot supply a selected invocation identity.
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let field_text = "new Box(0) {}.value";
        let field_start = source.find(field_text).unwrap();
        let field = tree
            .root_node()
            .descendant_for_byte_range(field_start, field_start + field_text.len())
            .unwrap();
        assert_eq!(field.kind(), "field_access");
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer).expect("Java analyzer");
        let support = brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup::new(analyzer, Language::Java);
        let session = JavaResolutionSession::unbounded(&support);
        assert_eq!(
            java_external_field_type(
                java,
                scope.token(),
                &session,
                &project.file("App.java"),
                source,
                field
            ),
            Some(TypeRef::named("java.lang.String")),
        );
        let start = source.find("Box(value)").expect("constructor token");
        let outcomes = resolve_call_target_batch_with_source(
            analyzer,
            scope.token(),
            vec![DefinitionLookupRequest {
                file: project.file("App.java"),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + 3),
            }],
            project.file("App.java"),
            Arc::from(source),
            None,
        );
        let [outcome] = outcomes.as_slice() else {
            panic!("one call: {outcomes:#?}");
        };
        let proof = outcome
            .exact_external_call
            .as_ref()
            .expect("external constructor evidence");
        assert_eq!(proof.canonical_callee(), "example.Box.<init>");
        assert_eq!(proof.parameter_count(), 1);
        assert!(!proof.has_receiver());

        let call_start = source.find("Box(value)").expect("constructor token");
        let site = ResolvedReferenceSite {
            path: project.file("App.java").to_string(),
            text: "Box".into(),
            range: Range {
                start_byte: call_start,
                end_byte: call_start + 3,
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: call_start,
            focus_end_byte: call_start + 3,
        };
        let tree =
            brokk_bifrost_jvm::java::declarations::parse_tree(source).expect("Java source parses");
        let native =
            crate::analyzer::java::native_points::resolve_java_definition_with_evidence_bounded(
                brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                    analyzer,
                    file: &project.file("App.java"),
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget:
                        brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                    cancellation: None,
                },
                || {},
            );
        let BoundedResolution::Complete { value: native, .. } = native else {
            panic!("native constructor call evidence: {native:?}");
        };
        let proof = native
            .evidence
            .exact_external_call()
            .unwrap_or_else(|| panic!("native external constructor evidence: {native:#?}"));
        assert_eq!(proof.canonical_callee(), "example.Box.<init>");
        assert_eq!(proof.parameter_count(), 1);
        assert!(!proof.has_receiver());
        assert_eq!(
            native
                .evidence
                .external_callee_identity()
                .map(|identity| (identity.owner_fqn(), identity.member())),
            Some(("example.Box", "<init>"))
        );
    }

    #[test]
    fn selected_jdk_does_not_turn_an_external_library_call_into_a_jdk_call() {
        let evidence =
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence {
            authored_block: None,
                language: "java".to_owned(),
                ecosystem: "jdk".to_owned(),
                package: None,
                module: None,
                toolchain: None,
                target: Some("jvm".to_owned()),
                configuration: None,
                production_input_digest: None,
verified_raw_artifacts: (Some("a".repeat(64))).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
            };
        for declared_artifact in [None, Some("different-artifact")] {
            let call = java_external_call_evidence(
                "com.example.Library",
                "run",
                JavaExternalReceiverForm::BoundValue,
                0,
                Some(evidence.clone()),
                declared_artifact,
            );
            assert!(
                call.exact_external_call
                    .as_ref()
                    .unwrap()
                    .source_jdk_artifact()
                    .is_none(),
                "the selected source JDK does not identify this callee"
            );
        }
        let jdk_call = java_external_call_evidence(
            "java.lang.String",
            "trim",
            JavaExternalReceiverForm::BoundValue,
            0,
            Some(evidence.clone()),
            evidence.single_raw_sha256().as_deref(),
        );
        assert_eq!(
            jdk_call
                .exact_external_call
                .as_ref()
                .unwrap()
                .source_jdk_artifact(),
            Some(&evidence)
        );
    }

    #[test]
    #[hardwon(
        "#3361: Java var inference from a factory return resolves the same member as an explicit local type declaration"
    )]
    fn java_var_factory_return_resolves_member_like_explicit_type() {
        let native_trial = std::env::var_os("BIFROST_TRIAL_NATIVE_JAVA").is_some();
        for declared in ["var", "Store"] {
            let source = format!(
                "import api.Store; class App {{ void run() {{ {declared} store = Store.open(); store.put(1); }} }}"
            );
            let project = InlineTestProject::with_language(Language::Java)
                .file("App.java", &source)
                .file("api/Store.java", "package api; public final class Store { public static native Store open(); public native void put(int value); }")
                .build();
            let workspace = project.workspace_analyzer(
                brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            );
            let analyzer = workspace.analyzer();
            let scope = AnalyzerQueryScope::new(analyzer);
            let start = source.find("put(1)").expect("member call");
            let outcomes = resolve_call_target_batch_with_source(
                analyzer,
                scope.token(),
                vec![DefinitionLookupRequest {
                    file: project.file("App.java"),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + 3),
                }],
                project.file("App.java"),
                Arc::from(source),
                None,
            );
            assert_eq!(outcomes.len(), 1);
            let lookup = &outcomes[0];
            let outcome = &lookup.outcome;
            if native_trial {
                assert_eq!(
                    lookup.authority,
                    DefinitionResolutionAuthority::NativeJavaSelected,
                    "the trial result comes from the selected native operation: {lookup:?}"
                );
            }
            assert_eq!(
                outcome.status,
                DefinitionLookupStatus::Resolved,
                "{outcome:?}"
            );
            assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
            assert_eq!(outcome.definitions[0].fq_name(), "api.Store.put");
        }
    }

    /// #3522: a Java call publishes structured external evidence only when the
    /// declaration surface proves the owner, the member, the receiver shape,
    /// and one applicable signature. The canonical `<owner>.<member>` text is
    /// not that proof.
    #[test]
    #[hardwon(
        "#3522: Checks Java external call evidence appears only when the exact declared signature accepts the call"
    )]
    fn java_external_member_call_publishes_structured_evidence_only_for_an_applicable_signature() {
        use crate::analyzer::jvm::external::TestClassFile;

        use crate::analyzer::jvm::external::TestClassMethod;

        use crate::analyzer::jvm::external::write_test_class_jar;

        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

        use brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig;

        use brokk_bifrost_core::analyzer::config::JvmExternalArtifact;

        use brokk_bifrost_core::analyzer::config::JvmExternalDependencies;

        let source = "class App {\n    void run(java.util.List<String> values, String raw, com.example.Over over) {\n        values.size();\n        values.size(1);\n        java.net.URLDecoder.decode(raw);\n        java.net.URLDecoder.decode(raw, \"UTF-8\");\n        over.m(raw);\n    }\n}\n";
        let jar_dir = tempfile::tempdir().expect("jar directory");
        let jar_path = jar_dir.path().join("external-members.jar");
        write_test_class_jar(
            &jar_path,
            &[
                TestClassFile {
                    internal_name: "java/lang/String",
                    super_internal_name: "java/lang/Object",
                    methods: &[],
                    private_nested: false,
                },
                TestClassFile {
                    internal_name: "java/util/List",
                    super_internal_name: "java/lang/Object",
                    methods: &[
                        TestClassMethod {
                            name: "size",
                            descriptor: "()I",
                            is_static: false,
                        },
                        TestClassMethod {
                            name: "add",
                            descriptor: "(Ljava/lang/Object;)Z",
                            is_static: false,
                        },
                    ],
                    private_nested: false,
                },
                TestClassFile {
                    internal_name: "java/net/URLDecoder",
                    super_internal_name: "java/lang/Object",
                    methods: &[
                        TestClassMethod {
                            name: "decode",
                            descriptor: "(Ljava/lang/String;)Ljava/lang/String;",
                            is_static: true,
                        },
                        TestClassMethod {
                            name: "decode",
                            descriptor: "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                            is_static: true,
                        },
                    ],
                    private_nested: false,
                },
                TestClassFile {
                    internal_name: "com/example/Over",
                    super_internal_name: "java/lang/Object",
                    methods: &[
                        TestClassMethod {
                            name: "m",
                            descriptor: "(Ljava/lang/String;)V",
                            is_static: false,
                        },
                        TestClassMethod {
                            name: "m",
                            descriptor: "(I)V",
                            is_static: false,
                        },
                    ],
                    private_nested: false,
                },
            ],
        );
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let config = AnalyzerConfig {
            jvm: JvmAnalyzerConfig {
                external_dependencies: JvmExternalDependencies {
                    artifact_paths: vec![JvmExternalArtifact {
                        artifact_path: jar_path,
                        ..JvmExternalArtifact::default()
                    }],
                    ..JvmExternalDependencies::default()
                },
                ..JvmAnalyzerConfig::default()
            },
            ..AnalyzerConfig::default()
        };
        let workspace = project.workspace_analyzer(config);
        let analyzer = workspace.analyzer();
        let file = project.file("App.java");
        let source = Arc::<str>::from(source);

        let batch = |member: &str, occurrence: usize| {
            let start_byte = source
                .match_indices(member)
                .nth(occurrence)
                .expect("member token")
                .0;
            let scope = AnalyzerQueryScope::new(analyzer);
            let mut outcomes = resolve_call_target_batch_with_source(
                analyzer,
                scope.token(),
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start_byte),
                    end_byte: Some(start_byte + member.len()),
                }],
                file.clone(),
                Arc::clone(&source),
                None,
            );
            assert_eq!(outcomes.len(), 1, "{outcomes:?}");
            outcomes.pop().expect("one request answers once")
        };

        let size = batch("size", 0);
        let proof = size.exact_external_call.as_ref().unwrap_or_else(|| {
            panic!("values.size() must publish an exact external call: {size:?}")
        });
        assert_eq!(proof.canonical_callee(), "java.util.List.size");
        assert_eq!(proof.parameter_count(), 0);
        assert!(proof.has_receiver());
        assert!(
            proof.source_jdk_artifact().is_none(),
            "an external jar member cannot infer a source JDK without a configured binding"
        );
        assert_eq!(size.call_application, CallApplicationKind::BoundReceiver);
        let identity = size
            .external_callee_identity
            .as_ref()
            .expect("the same resolution names the external callee");
        assert_eq!(identity.language(), Language::Java);
        assert_eq!(identity.owner_fqn(), "java.util.List");
        assert_eq!(identity.member(), "size");
        assert_eq!(
            size.outcome.resolved_reference_target(),
            Some("java.util.List.size")
        );

        let mismatched = batch("size", 1);
        assert!(
            mismatched.exact_external_call.is_none()
                && mismatched.external_callee_identity.is_none(),
            "an arity the surface does not declare stays unproved even when the canonical name is known: {mismatched:?}"
        );
        assert_eq!(
            mismatched.outcome.resolved_reference_target(),
            Some("java.util.List.size"),
            "canonical text remains available without becoming structured proof: {mismatched:?}"
        );

        let decode = batch("decode", 0);
        let decode_proof = decode.exact_external_call.as_ref().unwrap_or_else(|| {
            panic!("URLDecoder.decode(String) must publish a static proof: {decode:?}")
        });
        assert_eq!(
            decode_proof.canonical_callee(),
            "java.net.URLDecoder.decode"
        );
        assert_eq!(decode_proof.parameter_count(), 1);
        assert!(!decode_proof.has_receiver());
        assert_eq!(
            decode.call_application,
            CallApplicationKind::PackageFunction
        );
        let decode_identity = decode
            .external_callee_identity
            .as_ref()
            .expect("static external callee identity");
        assert_eq!(decode_identity.owner_fqn(), "java.net.URLDecoder");
        assert_eq!(decode_identity.member(), "decode");

        let decode_two = batch("decode", 1);
        let decode_two_proof = decode_two
            .exact_external_call
            .as_ref()
            .expect("the two-argument overload is a different applicable signature");
        assert_eq!(decode_two_proof.parameter_count(), 2);
        assert!(!decode_two_proof.has_receiver());

        let ambiguous_member = source.find("over.m(").expect("ambiguous call") + "over.".len();
        let ambiguous = {
            let scope = AnalyzerQueryScope::new(analyzer);
            let mut outcomes = resolve_call_target_batch_with_source(
                analyzer,
                scope.token(),
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(ambiguous_member),
                    end_byte: Some(ambiguous_member + 1),
                }],
                file.clone(),
                Arc::clone(&source),
                None,
            );
            assert_eq!(outcomes.len(), 1, "{outcomes:?}");
            outcomes.pop().expect("one request answers once")
        };
        if std::env::var_os("BIFROST_TRIAL_NATIVE_JAVA").is_some() {
            let proof = ambiguous.exact_external_call.as_ref().unwrap_or_else(|| {
                panic!("String selects the external m(String) overload: {ambiguous:?}")
            });
            assert_eq!(proof.parameter_count(), 1);
            assert!(proof.has_receiver());
            assert_eq!(
                ambiguous
                    .external_callee_identity
                    .as_ref()
                    .map(|identity| { (identity.owner_fqn(), identity.member()) }),
                Some(("com.example.Over", "m"))
            );
        } else {
            assert!(
                ambiguous.exact_external_call.is_none()
                    && ambiguous.external_callee_identity.is_none(),
                "the incumbent external member proof has no argument-type selector: {ambiguous:?}"
            );
        }

        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut materialization_budget =
            brokk_bifrost_analysis::analyzer::semantic::SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest::new(
                    &mut materialization_budget,
                    &cancellation,
                ),
            )
            .expect("Java semantic materialization")
            .available_value()
            .cloned()
            .expect("Java semantic artifact");
        let oracle = workspace.semantic_oracle_provider();
        let mut observed = Vec::new();
        for procedure in artifact.procedures() {
            for call in procedure.call_sites() {
                let handle = artifact
                    .procedure_handle(procedure.id())
                    .and_then(|procedure| procedure.call_site_handle(call.id))
                    .expect("scoped call handle");
                let span = procedure
                    .source_mapping(call.source)
                    .expect("call source mapping")
                    .locator
                    .anchor()
                    .span();
                let text = source[span.start_byte() as usize..span.end_byte() as usize].to_owned();
                let mut budget =
                    brokk_bifrost_analysis::analyzer::semantic::SemanticBudget::default();
                let outcome =
                    brokk_bifrost_analysis::analyzer::semantic::DispatchOracle::resolve_call(
                        &oracle,
                        &handle,
                        &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest::new(
                            &mut budget,
                            &cancellation,
                        ),
                    )
                    .expect("Java external dispatch");
                let result = outcome
                    .available_value()
                    .expect("dispatch retains a result");
                let boundary = result
                    .boundaries()
                    .iter()
                    .find(|boundary| boundary.unmaterialized_external_target().is_some())
                    .cloned();
                observed.push((text, boundary));
            }
        }
        observed.sort_by(|left, right| left.0.cmp(&right.0));
        let bound = |text: &str| {
            observed
                .iter()
                .find(|(call, _)| call == text)
                .and_then(|(_, boundary)| boundary.as_ref())
                .unwrap_or_else(|| panic!("missing call boundary for {text}: {observed:?}"))
        };
        let size_boundary = bound("values.size()");
        let size_target = size_boundary
            .unmaterialized_external_target()
            .expect("production call binding retains the external target");
        assert!(size_target.has_resolver_owned_call_shape());
        assert_eq!(size_target.owner_fqn(), "java.util.List");
        assert_eq!(size_target.member(), "size");
        assert_eq!(size_target.arity(), 0);
        assert!(size_target.has_receiver());
        let size_identity = size_boundary
            .external_callee_identity()
            .expect("call binding retains the resolver identity");
        assert_eq!(size_identity.owner_fqn(), "java.util.List");
        assert_eq!(size_identity.member(), "size");

        let mismatched_boundary = bound("values.size(1)");
        assert!(
            mismatched_boundary
                .unmaterialized_external_target()
                .is_none_or(|target| !target.has_resolver_owned_call_shape()),
            "canonical text must not become resolver-owned call shape: {mismatched_boundary:?}"
        );
        assert!(mismatched_boundary.external_callee_identity().is_none());

        let static_boundary = bound("java.net.URLDecoder.decode(raw)");
        let static_target = static_boundary
            .unmaterialized_external_target()
            .expect("static external call binds");
        assert!(static_target.has_resolver_owned_call_shape());
        assert!(static_target.resolver_proves_static_call());
        assert!(!static_target.has_receiver());
        assert_eq!(static_target.arity(), 1);
        assert_eq!(static_target.owner_fqn(), "java.net.URLDecoder");
    }

    /// #3522 landing controls: the shared seven-probe contract for Java
    /// external-member call evidence, kept beside the producer it exercises.
    ///
    /// Each probe states one exact boundary of the published proof: a declared
    /// instance call at its own arity publishes both structured fields; a
    /// wrong-arity call, an instance member written through a type name, a
    /// chained receiver whose inner call does not apply, an unresolved
    /// receiver, and a workspace declaration that shadows the external owner
    /// all keep *both* fields absent while the canonical boundary text stays
    /// available; and a declared static call keeps its static authority with no
    /// value receiver. The fixture's `java/util/List` also carries two
    /// same-arity `ambiguous` overloads, so a name-only reading of the family
    /// cannot pass as one applicable signature.
    mod judge_3522_contract_probes {

        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_core::analyzer::query_token::QueryScope;

        use crate::analyzer::jvm::external::TestClassFile;

        use crate::analyzer::jvm::external::TestClassMethod;

        use crate::analyzer::jvm::external::write_test_class_jar;

        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::CallTargetLookupOutcome;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

        use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
        use brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_call_target_batch_with_source;

        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

        use brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig;

        use brokk_bifrost_core::analyzer::config::JvmExternalArtifact;

        use brokk_bifrost_core::analyzer::config::JvmExternalDependencies;
        use brokk_bifrost_test_macros::hardwon;
        use std::sync::Arc;

        fn fixture(
            source: &str,
        ) -> (
            tempfile::TempDir,
            BuiltInlineTestProject,
            brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        ) {
            let jar_dir = tempfile::tempdir().expect("jar directory");
            let jar_path = jar_dir.path().join("judge-members.jar");
            write_test_class_jar(
                &jar_path,
                &[
                    TestClassFile {
                        internal_name: "java/util/List",
                        super_internal_name: "java/lang/Object",
                        methods: &[
                            TestClassMethod {
                                name: "size",
                                descriptor: "()I",
                                is_static: false,
                            },
                            TestClassMethod {
                                name: "ambiguous",
                                descriptor: "(I)I",
                                is_static: false,
                            },
                            TestClassMethod {
                                name: "ambiguous",
                                descriptor: "(Ljava/lang/String;)I",
                                is_static: false,
                            },
                        ],
                        private_nested: false,
                    },
                    TestClassFile {
                        internal_name: "fixture/Factory",
                        super_internal_name: "java/lang/Object",
                        methods: &[
                            TestClassMethod {
                                name: "make",
                                descriptor: "()Ljava/util/List;",
                                is_static: false,
                            },
                            TestClassMethod {
                                name: "open",
                                descriptor: "()I",
                                is_static: true,
                            },
                        ],
                        private_nested: false,
                    },
                ],
            );
            let project = InlineTestProject::with_language(Language::Java)
                .file("App.java", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig {
                jvm: JvmAnalyzerConfig {
                    external_dependencies: JvmExternalDependencies {
                        artifact_paths: vec![JvmExternalArtifact {
                            artifact_path: jar_path,
                            ..JvmExternalArtifact::default()
                        }],
                        ..JvmExternalDependencies::default()
                    },
                    ..JvmAnalyzerConfig::default()
                },
                ..AnalyzerConfig::default()
            });
            (jar_dir, project, workspace)
        }

        fn lookup(source: &str, needle: &str) -> CallTargetLookupOutcome {
            let (_jars, project, workspace) = fixture(source);
            let analyzer = workspace.analyzer();
            let file = project.file("App.java");
            let scope = AnalyzerQueryScope::new(analyzer);
            let start = source.find(needle).expect("member needle");
            resolve_call_target_batch_with_source(
                analyzer,
                scope.token(),
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + needle.find('(').unwrap_or(needle.len())),
                }],
                file,
                Arc::from(source),
                None,
            )
            .pop()
            .expect("one outcome")
        }

        fn assert_unproved(source: &str, needle: &str) {
            let outcome = lookup(source, needle);
            assert!(
                outcome.exact_external_call.is_none() && outcome.external_callee_identity.is_none(),
                "unproved call must keep BOTH fields absent: {outcome:#?}"
            );
        }

        #[test]
        #[hardwon("#3522: declared Java external call publishes exact proof and identity")]
        fn declared_zero_arity_call_is_proved() {
            let outcome = lookup(
                "class App { void f(java.util.List values) { values.size(); } }",
                "size()",
            );
            assert!(
                outcome.exact_external_call.is_some() && outcome.external_callee_identity.is_some(),
                "declared call must publish BOTH fields: {outcome:#?}"
            );
        }

        #[test]
        #[hardwon("#3522: wrong-arity Java external call stays unproved")]
        fn wrong_arity_stays_unproved() {
            assert_unproved(
                "class App { void f(java.util.List values) { values.size(1); } }",
                "size(1)",
            );
        }

        #[test]
        #[hardwon("#3522: type-qualified instance call cannot claim external proof")]
        fn instance_member_through_type_stays_unproved() {
            assert_unproved(
                "class App { void f() { java.util.List.size(); } }",
                "size()",
            );
        }

        #[test]
        #[hardwon("#3522: inapplicable inner call cannot prove a chained receiver")]
        fn inapplicable_inner_call_cannot_prove_chained_receiver() {
            assert_unproved(
                "class App { void f(fixture.Factory factory) { factory.make(1).size(); } }",
                "size()",
            );
        }

        #[test]
        #[hardwon("#3522: unresolved Java receiver cannot claim external proof")]
        fn unresolved_receiver_stays_unproved() {
            assert_unproved("class App { void f() { unknown.size(); } }", "size()");
        }

        #[test]
        #[hardwon("#3522: workspace shadow blocks external proof")]
        fn workspace_shadow_stays_unproved() {
            assert_unproved(
                "class List { int size() { return 0; } } class App { void f(List values) { values.size(); } }",
                "size();",
            );
        }

        #[test]
        #[hardwon("#3522: declared static call retains resolver authority")]
        fn declared_static_call_retains_static_authority() {
            use brokk_bifrost_core::cancellation::CancellationToken;

            use brokk_bifrost_analysis::analyzer::semantic::oracle::traits::DispatchOracle;

            use brokk_bifrost_analysis::analyzer::semantic::SemanticBudget;

            use brokk_bifrost_analysis::analyzer::semantic::SemanticRequest;
            let source = "class App { int f() { return fixture.Factory.open(); } }";
            let (_jars, project, workspace) = fixture(source);
            let file = project.file("App.java");
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("Java semantic materialization")
                .available_value()
                .cloned()
                .expect("artifact");
            let oracle = workspace.semantic_oracle_provider();
            let mut observed = 0;
            for procedure in artifact.procedures() {
                for call in procedure.call_sites() {
                    let handle = artifact
                        .procedure_handle(procedure.id())
                        .and_then(|procedure| procedure.call_site_handle(call.id))
                        .expect("call handle");
                    let mut budget = SemanticBudget::default();
                    let answer = DispatchOracle::resolve_call(
                        &oracle,
                        &handle,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .expect("dispatch");
                    for boundary in answer
                        .available_value()
                        .expect("dispatch result")
                        .boundaries()
                    {
                        if let Some(target) = boundary.unmaterialized_external_target()
                            && target.owner_fqn() == "fixture.Factory"
                            && target.member() == "open"
                        {
                            observed += 1;
                            assert!(
                                target.resolver_proves_static_call(),
                                "declared static call lost static authority: {target:#?}"
                            );
                            assert!(
                                !target.has_receiver(),
                                "static call cannot bind a value receiver"
                            );
                        }
                    }
                }
            }
            assert_eq!(
                observed, 1,
                "fixture must produce one external static target"
            );
        }
    }
}

#[cfg(test)]
use std::sync::Arc;
