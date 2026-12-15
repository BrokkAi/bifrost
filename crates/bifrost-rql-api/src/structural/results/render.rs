use super::CodeQueryCallableSignature;
use super::CodeQueryMatch;
use super::CodeQueryOccurrenceTarget;
use super::CodeQueryProgramPointBoundary;
use super::CodeQueryResult;
use super::CodeQueryResultValue;

impl CodeQueryResult {
    pub fn structural_matches(&self) -> Vec<&CodeQueryMatch> {
        self.results
            .iter()
            .filter_map(|result| match &result.value {
                CodeQueryResultValue::StructuralMatch { value } => Some(value),
                CodeQueryResultValue::Declaration { .. }
                | CodeQueryResultValue::Procedure { .. }
                | CodeQueryResultValue::ProgramPoint { .. }
                | CodeQueryResultValue::ControlEdge { .. }
                | CodeQueryResultValue::TypestateFinding { .. }
                | CodeQueryResultValue::ClassSetRow { .. }
                | CodeQueryResultValue::AbsentMemberFinding { .. }
                | CodeQueryResultValue::AbsentMemberWitness { .. }
                | CodeQueryResultValue::TypestateWitness { .. }
                | CodeQueryResultValue::FlowEndpoint { .. }
                | CodeQueryResultValue::FlowWitness { .. }
                | CodeQueryResultValue::TaintFinding { .. }
                | CodeQueryResultValue::RustMarkerImpl { .. }
                | CodeQueryResultValue::RustPointerFinding { .. }
                | CodeQueryResultValue::File { .. }
                | CodeQueryResultValue::ReferenceSite { .. }
                | CodeQueryResultValue::CallSite { .. }
                | CodeQueryResultValue::ExpressionSite { .. }
                | CodeQueryResultValue::JsxAttributeValue { .. }
                | CodeQueryResultValue::ReceiverAnalysis { .. }
                | CodeQueryResultValue::MemberTargetAnalysis { .. }
                | CodeQueryResultValue::ReceiverOutcome { .. }
                | CodeQueryResultValue::ReceiverEvidence { .. }
                | CodeQueryResultValue::PointsToCandidate { .. }
                | CodeQueryResultValue::FieldWriteValue { .. }
                | CodeQueryResultValue::RuntimeKeyedReadValue { .. }
                | CodeQueryResultValue::CallShape { .. }
                | CodeQueryResultValue::CallResult { .. }
                | CodeQueryResultValue::ResultSubjectUse { .. }
                | CodeQueryResultValue::CallArgumentGroup { .. }
                | CodeQueryResultValue::CallArgument { .. }
                | CodeQueryResultValue::CallBinding { .. }
                | CodeQueryResultValue::CallEffect { .. }
                | CodeQueryResultValue::CallResultContract { .. }
                | CodeQueryResultValue::CallResultObligation { .. }
                | CodeQueryResultValue::ResultContractUse { .. }
                | CodeQueryResultValue::ResultContractFailureUse { .. }
                | CodeQueryResultValue::NilnessOperation { .. }
                | CodeQueryResultValue::SwitchCoverage { .. }
                | CodeQueryResultValue::AssignmentRelation { .. }
                | CodeQueryResultValue::DetachedTaskTransfer { .. }
                | CodeQueryResultValue::ProcedureEffect { .. }
                | CodeQueryResultValue::CallableSignature { .. }
                | CodeQueryResultValue::LiteralOccurrence { .. }
                | CodeQueryResultValue::CallableMetrics { .. }
                | CodeQueryResultValue::SignatureParameter { .. }
                | CodeQueryResultValue::DecoratedParameter { .. }
                | CodeQueryResultValue::CallableApplicability { .. }
                | CodeQueryResultValue::OverloadSelection { .. }
                | CodeQueryResultValue::MemberSelection { .. }
                | CodeQueryResultValue::DispatchOutcome { .. }
                | CodeQueryResultValue::DispatchTarget { .. }
                | CodeQueryResultValue::MemberFamily { .. }
                | CodeQueryResultValue::MemberFamilyEdge { .. }
                | CodeQueryResultValue::PythonHierarchyFact { .. }
                | CodeQueryResultValue::Occurrence { .. }
                | CodeQueryResultValue::LexicalScope { .. }
                | CodeQueryResultValue::Binding { .. }
                | CodeQueryResultValue::ResolutionCandidate { .. }
                | CodeQueryResultValue::CandidateHop { .. }
                | CodeQueryResultValue::GenerationSite { .. }
                | CodeQueryResultValue::Export { .. }
                | CodeQueryResultValue::DeclarationState { .. }
                | CodeQueryResultValue::ReferenceEdge { .. } => None,
                CodeQueryResultValue::QualifiedPath { .. }
                | CodeQueryResultValue::PathSegment { .. }
                | CodeQueryResultValue::StateEvent { .. }
                | CodeQueryResultValue::BindingInitializerCall { .. }
                | CodeQueryResultValue::FieldWrite { .. }
                | CodeQueryResultValue::FieldRead { .. }
                | CodeQueryResultValue::FlowRelation { .. }
                | CodeQueryResultValue::ControlRelation { .. }
                | CodeQueryResultValue::BranchRelation { .. }
                | CodeQueryResultValue::Directive { .. }
                | CodeQueryResultValue::CppExpression { .. }
                | CodeQueryResultValue::GuardedPath { .. }
                | CodeQueryResultValue::ContractCase { .. }
                | CodeQueryResultValue::ValueTransfer { .. }
                | CodeQueryResultValue::LoopRelation { .. }
                | CodeQueryResultValue::FailureHandlerState { .. }
                | CodeQueryResultValue::StatementReachability { .. }
                | CodeQueryResultValue::PendingCleanupFlow { .. }
                | CodeQueryResultValue::PythonRuleFact { .. }
                | CodeQueryResultValue::Guard { .. }
                | CodeQueryResultValue::LockHeld { .. }
                | CodeQueryResultValue::SourceSet { .. }
                | CodeQueryResultValue::BuildTarget { .. }
                | CodeQueryResultValue::FileTargetOwnership { .. }
                | CodeQueryResultValue::TopologyEdge { .. }
                | CodeQueryResultValue::BuildConfiguration { .. }
                | CodeQueryResultValue::RewritePath { .. }
                | CodeQueryResultValue::DependencyEvidence { .. }
                | CodeQueryResultValue::ConfigurationFact { .. }
                | CodeQueryResultValue::CrossDomain { .. }
                | CodeQueryResultValue::Pair { .. } => None,
            })
            .collect()
    }

    pub fn result_count_line(&self) -> String {
        format!(
            "{} result{}{}",
            self.results.len(),
            if self.results.len() == 1 { "" } else { "s" },
            if self.truncated {
                " (truncated; refine the query or raise limit)"
            } else {
                ""
            },
        )
    }

    /// Human/agent-readable rendering following SearchTools conventions:
    /// structured JSON stays canonical, this is the display form.
    pub fn render_text(&self) -> String {
        self.render_text_with_diagnostics(self.diagnostics.iter())
    }

    /// Render rows without diagnostic records for a separately paged host view.
    pub fn render_text_without_diagnostics(&self) -> String {
        self.render_text_with_diagnostics(std::iter::empty())
    }

    fn render_text_with_diagnostics<'a>(
        &self,
        diagnostics: impl IntoIterator<Item = super::DiagnosticRef<'a>>,
    ) -> String {
        let mut out = self.render_rows_text();
        for diagnostic in diagnostics {
            out.push_str(&diagnostic_line(diagnostic));
        }
        out
    }

    /// Render rows plus diagnostics whose shared prefix and suffix blocks are
    /// factored once per cluster. Host views that page diagnostics use it so a
    /// page of near-identical diagnostics states its shared evidence once;
    /// `render_text` keeps one line per diagnostic for every other consumer.
    pub fn render_text_with_compacted_diagnostics<'a>(
        &self,
        diagnostics: impl IntoIterator<Item = super::DiagnosticRef<'a>>,
    ) -> String {
        let mut out = self.render_rows_text();
        out.push_str(&Self::render_compacted_diagnostics(diagnostics));
        out
    }

    /// Diagnostic blocks with each cluster's shared prefix and suffix stated
    /// once. Every diagnostic of a factored cluster keeps its own framed
    /// block, so `shared prefix + block text + shared suffix` reproduces the
    /// whole message of every member of that cluster byte for byte. A
    /// diagnostic outside a factored cluster renders as one plain line.
    ///
    /// Clusters cover exactly the diagnostics passed in, in this order, so a
    /// host that pages passes only the diagnostics it renders and no block
    /// depends on a diagnostic this text does not show. A diagnostic with no
    /// cluster partner renders as one plain line.
    pub fn render_compacted_diagnostics<'a>(
        diagnostics: impl IntoIterator<Item = super::DiagnosticRef<'a>>,
    ) -> String {
        let diagnostics: Vec<super::DiagnosticRef<'a>> = diagnostics.into_iter().collect();
        let clusters = diagnostic_clusters(&diagnostics);
        // Record index to its cluster, so a record renders in list order
        // without searching the clusters.
        let mut cluster_of = vec![usize::MAX; diagnostics.len()];
        for (position, cluster) in clusters.iter().enumerate() {
            for member in &cluster.members {
                cluster_of[*member] = position;
            }
        }
        debug_assert!(
            cluster_of.iter().all(|position| *position != usize::MAX),
            "every record belongs to a cluster"
        );
        let mut out = String::new();
        for (index, diagnostic) in diagnostics.iter().enumerate() {
            let cluster = &clusters[cluster_of[index]];
            if cluster.first() != index {
                // Already rendered with the cluster it joined.
                continue;
            }
            if cluster.members.len() < 2 {
                out.push_str(&diagnostic_line(*diagnostic));
                continue;
            }
            let shared = cluster.shared_bounds(&diagnostics);
            // A record joins a cluster only while the cluster's own bounds
            // stay above the gate, so this cannot fall below it.
            debug_assert!(
                shared.prefix + shared.suffix >= DIAGNOSTIC_CLUSTER_MIN_SHARED_BYTES,
                "a factored cluster keeps its shared text above the gate"
            );
            out.push_str(&render_diagnostic_cluster(cluster, shared, &diagnostics));
        }
        out
    }

    fn render_rows_text(&self) -> String {
        let mut out = String::new();
        if self.results.is_empty() {
            out.push_str("No query results.\n");
        } else {
            out.push_str(&format!("{}\n", self.result_count_line()));
            for result in &self.results {
                out.push('\n');
                match &result.value {
                    CodeQueryResultValue::Pair { value } => {
                        out.push_str(&format!(
                            "[pair] left={} right={}\n",
                            serde_json::to_string(&value.left).expect("left result serializes"),
                            serde_json::to_string(&value.right).expect("right result serializes")
                        ));
                    }
                    CodeQueryResultValue::StructuralMatch { value: m } => {
                        let lines = m.line_span_label();
                        out.push_str(&format!("{}:{} [{}] `{}`", m.path, lines, m.kind, m.text));
                        if let Some(enclosing) = &m.enclosing_symbol {
                            out.push_str(&format!(" in {enclosing}"));
                        }
                        out.push('\n');
                        for capture in &m.captures {
                            out.push_str(&format!(
                                "  ${} = `{}` (line {})\n",
                                capture.name, capture.text, capture.start_line
                            ));
                        }
                    }
                    CodeQueryResultValue::Declaration { value } => {
                        let lines = line_span_label(value.start_line, value.end_line);
                        out.push_str(&format!(
                            "{}:{} [{}] {}",
                            value.path, lines, value.kind, value.fq_name
                        ));
                        if let Some(signature) = &value.signature {
                            out.push_str(&format!(" `{signature}`"));
                        }
                        out.push('\n');
                    }
                    CodeQueryResultValue::Procedure { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [procedure; {}; proof={}; completeness={}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.procedure_kind,
                            value.evidence.proof.label(),
                            value.evidence.completeness.label(),
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::ProgramPoint { value } => {
                        let boundary = CodeQueryProgramPointBoundary::row_label(value.boundary);
                        out.push_str(&format!(
                            "{}:{}:{} [program point; {}; proof={}; completeness={}; {} event{}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            boundary,
                            value.evidence.proof.label(),
                            value.evidence.completeness.label(),
                            value.event_count,
                            if value.event_count == 1 { "" } else { "s" },
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::ControlEdge { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [control edge; {}; proof={}; completeness={}] {} -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.edge_kind,
                            value.evidence.proof.label(),
                            value.evidence.completeness.label(),
                            value.source.id,
                            value.target.id,
                        ));
                    }
                    CodeQueryResultValue::TypestateFinding { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [typestate finding; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.certainty.label(),
                            value.finding_kind.presentation_label(),
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::TypestateWitness { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [typestate witness; {} step{}{}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.steps.len(),
                            if value.steps.len() == 1 { "" } else { "s" },
                            if value.truncated { "; truncated" } else { "" },
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::FlowEndpoint { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [flow endpoint; {:?}; {:?}; {}{}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.reachability,
                            value.certainty,
                            value.status.label(),
                            if value.ambiguous { "; ambiguous" } else { "" },
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::FlowWitness { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [flow witness; {} step{}{}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.steps.len(),
                            if value.steps.len() == 1 { "" } else { "s" },
                            if value.truncated { "; truncated" } else { "" },
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::AbsentMemberWitness { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [absent member witness; {}; {} step{}{}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.witness_status.as_str(),
                            value.steps.len(),
                            if value.steps.len() == 1 { "" } else { "s" },
                            if value.truncated { "; truncated" } else { "" },
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::TaintFinding { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [taint finding; {} label{}; {} origin{}; {} witness{}{}] {}\n",
                            value.sink.path,
                            value.sink.range.start_line,
                            value.sink.range.start_column,
                            value.reached_labels.len(),
                            if value.reached_labels.len() == 1 { "" } else { "s" },
                            value.origins.len(),
                            if value.origins.len() == 1 { "" } else { "s" },
                            value.witnesses.len(),
                            if value.witnesses.len() == 1 { "" } else { "es" },
                            if value.ambiguous { "; ambiguous" } else { "" },
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::RustMarkerImpl { value } => {
                        out.push_str(&format!(
                            "{}:{} [Rust {} impl; parameter {:?}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.trait_kind,
                            value.parameter,
                            value.completeness,
                            value.id
                        ));
                    }
                    CodeQueryResultValue::RustPointerFinding { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [rust pointer {}; {}; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.relation,
                            value.origin_kind,
                            value.strength,
                            value.completeness,
                            value.id,
                        ));
                    }
                    CodeQueryResultValue::File { value } => {
                        out.push_str(&format!("{} [file; {}]\n", value.path, value.language));
                    }
                    CodeQueryResultValue::ReferenceSite { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [reference; {}; {}] -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.usage_kind,
                            value.proof,
                            value.target.fq_name
                        ));
                    }
                    CodeQueryResultValue::CallSite { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [call; {}; {}] {} -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.call_kind,
                            value.proof,
                            value.caller.fq_name,
                            value.callee.as_ref().map_or(
                                value.target_fq_name.as_deref().unwrap_or("<unresolved>"),
                                |callee| callee.fq_name.as_str()
                            )
                        ));
                    }
                    CodeQueryResultValue::ExpressionSite { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [call input; {}] `{}` -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.input_kind,
                            value.text,
                            value.callee_fq_name
                        ));
                    }
                    CodeQueryResultValue::JsxAttributeValue { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [jsx attribute value; {}; {}] `{}`\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.element_identity,
                            value.coverage,
                            value.text
                        ));
                    }
                    CodeQueryResultValue::ReceiverAnalysis { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [receiver analysis; {}; {}] `{}`\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.analysis_kind,
                            value.outcome,
                            value.text
                        ));
                        for detail in value.render_detail_lines() {
                            out.push_str(&format!("  {detail}\n"));
                        }
                    }
                    CodeQueryResultValue::MemberTargetAnalysis { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [member target analysis; {}; {}] targets={}; site={}\n",
                            value.path,
                            value.receiver_range.start_line,
                            value.receiver_range.start_column,
                            value.outcome,
                            value.coverage,
                            value.member_targets.len(),
                            value.site_id,
                        ));
                    }
                    CodeQueryResultValue::ReceiverOutcome { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [receiver outcome; {}; {}; {}] candidates={}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.analysis_kind,
                            value.outcome,
                            value.coverage,
                            value.candidate_count,
                            value.site_id
                        ));
                    }
                    CodeQueryResultValue::ReceiverEvidence { value } => {
                        out.push_str(&format!(
                            "[receiver evidence; {}; {}; {}] site={} id={}\n",
                            value.evidence_kind,
                            value.proof,
                            value.completeness,
                            value.site_id,
                            value.id
                        ));
                    }
                    CodeQueryResultValue::PointsToCandidate { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [points-to candidate; {}; {}; {}] site={} point={:?} candidate={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.proof,
                            value.completeness,
                            value.coverage,
                            value.site_id,
                            value.program_point_id,
                            value.candidate_index,
                        ));
                    }
                    CodeQueryResultValue::FieldWriteValue { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [field write value; {}; {}] `{}` -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.proof,
                            value.coverage,
                            value.text,
                            value.member_target.fq_name,
                        ));
                    }
                    CodeQueryResultValue::RuntimeKeyedReadValue { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [keyed read; {}; {}; {}] {}.{}[{}] `{}`\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.outcome,
                            value.proof,
                            value.completeness,
                            value.global,
                            value.container,
                            value.index.map_or_else(
                                || value.property.as_deref().unwrap_or("?"),
                                |_| "index"
                            ),
                            value.text,
                        ));
                    }
                    CodeQueryResultValue::DispatchOutcome { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [dispatch outcome; {}; {}] calls={}; targets={}{}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.outcome,
                            value.coverage,
                            value.call_site_count,
                            value.target_count,
                            if value.targets_truncated {
                                " (truncated)"
                            } else {
                                ""
                            },
                            value.site_id
                        ));
                    }
                    CodeQueryResultValue::DispatchTarget { value } => {
                        out.push_str(&format!(
                            "[dispatch target {}; {}; {}; {}; {}] {} -> {}; site={}\n",
                            value.ordinal,
                            value.dispatch,
                            value.proof,
                            value.completeness,
                            value.coverage,
                            value.boundary_kind.unwrap_or("candidate"),
                            value
                                .target_declaration
                                .as_ref()
                                .map_or(value.target_path.as_str(), |unit| unit.fq_name.as_str()),
                            value.site_id
                        ));
                    }
                    CodeQueryResultValue::MemberFamily { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [member family; {}; {}] {}overrides={}; implements={}; overridden_by={}; implemented_by={}{}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.outcome,
                            value.coverage,
                            value
                                .reason
                                .map(|reason| format!("{reason}; "))
                                .unwrap_or_default(),
                            value.overrides_count,
                            value.implements_count,
                            value.overridden_by_count,
                            value.implemented_by_count,
                            value
                                .family_id
                                .as_deref()
                                .map(|id| format!("; family={id}"))
                                .unwrap_or_default(),
                        ));
                    }
                    CodeQueryResultValue::MemberFamilyEdge { value } => {
                        out.push_str(&format!(
                            "[family edge {}; {}; {}; {}] {} -> {}; depth={}\n",
                            value.ordinal,
                            value.relation,
                            value.proof,
                            value.coverage,
                            value
                                .source
                                .as_ref()
                                .map_or(value.path.as_str(), |unit| unit.fq_name.as_str()),
                            value
                                .target
                                .as_ref()
                                .map_or(value.target_id.as_str(), |unit| unit.fq_name.as_str()),
                            value.hierarchy_depth,
                        ));
                    }
                    CodeQueryResultValue::PythonHierarchyFact { value } => {
                        out.push_str(&format!(
                            "[python {} {}; {}; {}] {}\n",
                            value.fact_kind,
                            value.outcome,
                            value.coverage,
                            value.reason.unwrap_or("no_reason"),
                            value.path,
                        ));
                    }
                    CodeQueryResultValue::CallShape { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [call shape; {}; {}] groups={}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.call_kind,
                            value.coverage,
                            value.group_count,
                            value.site_id
                        ));
                    }
                    CodeQueryResultValue::CallResult { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [call result #{}; {}; {}] value={}; call={}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.ordinal,
                            value.proof,
                            value.completeness,
                            value.value_id,
                            value.call_id,
                            value.site_id,
                        ));
                    }
                    CodeQueryResultValue::CallArgumentGroup { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [argument group {}; {}] arguments={}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.group_index,
                            value.kind,
                            value.argument_count,
                            value.site_id
                        ));
                    }
                    CodeQueryResultValue::CallArgument { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [argument {}{}{}] group={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.argument_index,
                            value
                                .name
                                .as_deref()
                                .map(|name| format!("; name={name}"))
                                .unwrap_or_default(),
                            if value.spread { "; spread" } else { "" },
                            value.group_id
                        ));
                    }
                    CodeQueryResultValue::CallBinding { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [call binding; {}; {}] {} -> {}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.binding_kind.unwrap_or("terminal"),
                            value.mapping,
                            value
                                .actual_name
                                .as_deref()
                                .map(|name| format!("actual `{name}`"))
                                .unwrap_or_else(|| value.actual_index.map_or_else(
                                    || "no actual".to_string(),
                                    |index| format!("actual {index}")
                                )),
                            value
                                .formal_name
                                .as_deref()
                                .map(|name| format!("formal `{name}`"))
                                .unwrap_or_else(|| value.formal_index.map_or_else(
                                    || format!(
                                        "no formal ({})",
                                        value.reason.unwrap_or(value.coverage)
                                    ),
                                    |index| format!("formal {index}")
                                )),
                            value.site_id,
                        ));
                    }
                    CodeQueryResultValue::CallEffect { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [call effect; {}; {}] {}{}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.derivation,
                            value.coverage,
                            value.effect_id.as_deref().unwrap_or("no declared effect"),
                            value
                                .certainty
                                .map(|certainty| format!(
                                    " ({certainty}, {})",
                                    value.timing.unwrap_or("unknown")
                                ))
                                .unwrap_or_else(|| value
                                    .reason
                                    .map(|reason| format!(" ({reason})"))
                                    .unwrap_or_default()),
                            value.site_id,
                        ));
                    }
                    CodeQueryResultValue::CallResultContract { value } => {
                        let contract = match (
                            value.result_ordinal,
                            value.condition_result_ordinal,
                            value.predicate,
                            value.result_success_predicate,
                        ) {
                            (Some(result), Some(condition), Some(predicate), _) => {
                                format!("result {result} requires result {condition} {predicate}")
                            }
                            (Some(result), None, None, Some(predicate)) => {
                                format!("result {result} is valid when {predicate}")
                            }
                            _ => value
                                .reason
                                .unwrap_or("no reviewed result contract")
                                .to_owned(),
                        };
                        out.push_str(&format!(
                            "{}:{}:{} [call result contract; {}] {}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.coverage,
                            contract,
                            value.site_id,
                        ));
                    }
                    CodeQueryResultValue::CallResultObligation { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [call result obligation; {}; {}] {}; site={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.result_use,
                            value.coverage,
                            value
                                .obligation_kind
                                .or(value.reason)
                                .unwrap_or("no reviewed obligation"),
                            value.site_id,
                        ));
                    }
                    CodeQueryResultValue::ResultSubjectUse { value } => {
                        let location = value.receiver_range.map_or_else(
                            || value.path.clone(),
                            |range| {
                                format!(
                                    "{}:{}:{}",
                                    value.path, range.start_line, range.start_column
                                )
                            },
                        );
                        out.push_str(&format!(
                            "{location} [result subject use; {}; {}; {}] origin={} receiver={}{}\n",
                            value.proof,
                            value.completeness,
                            value.outcome.label(),
                            value
                                .origin
                                .as_ref()
                                .map_or("unknown", |origin| origin.id.as_str()),
                            value.receiver_call_id.as_deref().unwrap_or("unknown"),
                            value
                                .reason
                                .map_or_else(String::new, |reason| format!("; {reason}")),
                        ));
                    }
                    CodeQueryResultValue::ResultContractUse { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [result contract use; {}; {}; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.use_kind,
                            value.applicability,
                            value.guard,
                            value.coverage,
                            match (value.member.as_deref(), value.parameter_ordinal) {
                                (Some(member), Some(ordinal)) => {
                                    format!("{member} parameter {ordinal}")
                                }
                                (Some(member), None) => member.to_owned(),
                                (None, Some(ordinal)) => format!("call parameter {ordinal}"),
                                (None, None) => "intrinsic operation".to_owned(),
                            },
                        ));
                    }
                    CodeQueryResultValue::ResultContractFailureUse { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [result contract failure use; {}; {}; {}; {}] operand={} edge={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.consumer,
                            value.failure_provenance,
                            value.proof,
                            value.coverage,
                            value.operand_value_id,
                            value.failure_edge_id.as_deref().unwrap_or("open"),
                        ));
                    }
                    CodeQueryResultValue::NilnessOperation { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [nilness operation; {}; {}; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.use_kind,
                            value.fact,
                            value.coverage,
                            value.certainty,
                            value.reason.unwrap_or(value.origin),
                        ));
                    }
                    CodeQueryResultValue::SwitchCoverage { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [switch coverage; {}; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.kind,
                            value.verdict,
                            value.proof,
                            value.reason.unwrap_or(value.selector_domain),
                        ));
                    }
                    CodeQueryResultValue::AssignmentRelation { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [assignment relation; {}; {}; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.relation_kind,
                            value.storage_kind,
                            value.verdict,
                            value.proof,
                            value.reason.unwrap_or(value.coverage),
                        ));
                    }
                    CodeQueryResultValue::ClassSetRow { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [class set; {}{}] {} <- {}\n",
                            value.file,
                            value.range.start_line,
                            value.range.start_column,
                            value.status,
                            if value.guard_only == Some(true) {
                                "; membership from guard only"
                            } else {
                                ""
                            },
                            value.member,
                            value.class.as_deref().unwrap_or(&value.origin),
                        ));
                    }
                    CodeQueryResultValue::AbsentMemberFinding { value } => {
                        let (tier, claim) = match &value.condition {
                            Some(condition) => (
                                format!("; conditional: {}", value.remainders.join(", ")),
                                condition.clone(),
                            ),
                            None => (
                                String::new(),
                                format!("{} has no member `{}`", value.class, value.member),
                            ),
                        };
                        out.push_str(&format!(
                            "{}:{}:{} [absent member{}] {} (from {}:{}:{}; caller {}; witness {} steps)\n",
                            value.file,
                            value.range.start_line,
                            value.range.start_column,
                            tier,
                            claim,
                            value.origin_file,
                            value.origin_range.start_line,
                            value.origin_range.start_column,
                            value.caller,
                            value.witness_steps,
                        ));
                    }
                    CodeQueryResultValue::DetachedTaskTransfer { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [detached task transfer; {}; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.role,
                            value.proof,
                            value.coverage,
                            value.reason.unwrap_or(value.timing),
                        ));
                    }
                    CodeQueryResultValue::ProcedureEffect { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [procedure effect; {}; {}] {} {}{}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.derivation,
                            value.coverage,
                            value.procedure_name,
                            value.effect_id.as_deref().unwrap_or("no declared effect"),
                            value
                                .witness_chain
                                .as_deref()
                                .map(|chain| format!("; witness={chain}"))
                                .unwrap_or_default(),
                        ));
                    }
                    CodeQueryResultValue::CallableSignature { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [callable signature {}; {}; {}] {} arity={} generics={}{}{}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.ordinal,
                            value.role,
                            value.coverage,
                            value.declaration.fq_name,
                            arity_label(value),
                            value.generic_arity,
                            value
                                .receiver_contract
                                .map(|contract| format!("; receiver={contract}"))
                                .unwrap_or_default(),
                            value
                                .return_type
                                .as_deref()
                                .map(|return_type| format!("; returns={return_type}"))
                                .unwrap_or_default(),
                        ));
                    }
                    CodeQueryResultValue::LiteralOccurrence { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [literal occurrence; {}; {}; {}={}; scope={}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.language,
                            value.coverage,
                            value.kind,
                            value.identity.as_deref().unwrap_or("unknown"),
                            value.scope_id,
                        ));
                    }
                    CodeQueryResultValue::CallableMetrics { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [callable metrics; {}; {}] {} nesting={} complexity={} span={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.language,
                            value.coverage,
                            value.declaration.fq_name,
                            value
                                .max_nesting
                                .map_or_else(|| "unknown".to_owned(), |metric| metric.to_string()),
                            value.cognitive_complexity.map_or_else(
                                || "unknown".to_owned(),
                                |metric| metric.to_string()
                            ),
                            value.owned_body_span_lines.map_or_else(
                                || "unknown".to_owned(),
                                |metric| metric.to_string()
                            ),
                        ));
                    }
                    CodeQueryResultValue::SignatureParameter { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [parameter {}] `{}`{}{}{}; signature={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.parameter_index,
                            value.label,
                            value
                                .declared_type
                                .as_deref()
                                .map(|declared| format!("; type={declared}"))
                                .unwrap_or_default(),
                            match value.optional {
                                Some(true) => "; optional",
                                Some(false) => "",
                                None => "; optionality unrecorded",
                            },
                            if value.repeated == Some(true) {
                                "; repeated"
                            } else {
                                ""
                            },
                            value.signature_id
                        ));
                    }
                    CodeQueryResultValue::DecoratedParameter { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [decorated parameter; {}; {}; {}] `{}` ordinal={}{}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.binding_status,
                            value.boundary,
                            value.completion,
                            value.decorator_name,
                            value.parameter_ordinal.map_or_else(
                                || "unknown".to_string(),
                                |ordinal| ordinal.to_string()
                            ),
                            value
                                .module
                                .as_deref()
                                .map(|module| format!("; module={module}"))
                                .unwrap_or_default(),
                        ));
                    }
                    CodeQueryResultValue::OverloadSelection { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [overload selection; {}] considered={} applicable={} inapplicable={} unknown={} site_ast={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.resolution,
                            value.considered_count,
                            value.applicable_count,
                            value.inapplicable_count,
                            value.unknown_count,
                            value.site_ast_id
                        ));
                    }
                    CodeQueryResultValue::CallableApplicability { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [callable applicability {}; {}]{}{}{} site_ast={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.ordinal,
                            value.verdict,
                            value
                                .reason
                                .map(|reason| format!("; {reason}"))
                                .unwrap_or_default(),
                            value
                                .tier
                                .map(|tier| format!("; tier {tier}"))
                                .unwrap_or_default(),
                            if value.selected { "; selected" } else { "" },
                            value.site_ast_id
                        ));
                    }
                    CodeQueryResultValue::MemberSelection { value } => {
                        out.push_str(&format!(
                            "[member selection; {}; {}; {}] `{}` selected={} candidates={} site_ast={}\n",
                            value.outcome,
                            value.trace_completeness,
                            value.coverage,
                            value.member,
                            value.selected_count,
                            value.candidate_count,
                            value.site_ast_id
                        ));
                    }
                    CodeQueryResultValue::Occurrence { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [occurrence; {}; {}; {}] `{}`",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.class,
                            value.role,
                            value.namespace,
                            value.raw_spelling
                        ));
                        if let Some(decoded) = &value.decoded_spelling {
                            out.push_str(&format!(" (decodes to `{decoded}`)"));
                        }
                        if let Some(enclosing) = &value.enclosing_symbol {
                            out.push_str(&format!(" in {enclosing}"));
                        }
                        out.push('\n');
                        for line in value.target.render_detail_lines() {
                            out.push_str(&format!("  {line}\n"));
                        }
                    }
                    CodeQueryResultValue::LexicalScope { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [lexical_scope #{}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.index,
                            value.kind.unwrap_or("file"),
                        ));
                        if let Some(parent) = value.parent_index {
                            out.push_str(&format!("  inside scope #{parent}\n"));
                        }
                    }
                    CodeQueryResultValue::Binding { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [binding; {}; {}] `{}`{}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.kind,
                            value.hoisting,
                            value.name,
                            if value.shadowed { " (shadowed)" } else { "" },
                        ));
                        out.push_str(&format!(
                            "  declared in scope #{}, active over bytes {}..{}\n",
                            value.declaring_scope_index,
                            value.activation_start_byte,
                            value.activation_end_byte
                        ));
                        if let Some(import) = &value.import {
                            out.push_str(&format!(
                                "  import {} -> {}{}\n",
                                import.local_name,
                                if import.target_segments.is_empty() {
                                    "<target not recorded by this adapter>".to_string()
                                } else {
                                    import.target_segments.join(".")
                                },
                                if import.wildcard { " (wildcard)" } else { "" }
                            ));
                        }
                    }
                    CodeQueryResultValue::GenerationSite { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [generation_site {}; {}] generates {} declaration(s)\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.kind,
                            value.input,
                            value.generated_count,
                        ));
                        for generated in &value.generated {
                            out.push_str(&format!(
                                "  -> {} (named at line {})\n",
                                generated.fq_name, generated.argument_range.start_line
                            ));
                        }
                    }
                    CodeQueryResultValue::Export { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [export {}] {}",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.form,
                            value.exported_name,
                        ));
                        if let Some(target) = &value.target_fq_name {
                            out.push_str(&format!(" -> {target}"));
                        }
                        out.push('\n');
                    }
                    CodeQueryResultValue::DeclarationState { value } => {
                        out.push_str(&format!(
                            "{} [declaration_state {}] {} ({})",
                            value.path, value.origin, value.fq_name, value.unit_kind,
                        ));
                        if value.declaration_only {
                            out.push_str(" declaration-only");
                        }
                        if value.config_gated {
                            out.push_str(" config-gated");
                        }
                        out.push('\n');
                    }
                    CodeQueryResultValue::ResolutionCandidate { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [resolution_candidate; {}; {}] {} `{}`\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.tier.unwrap_or("unattributed"),
                            value.outcome,
                            value.candidate.label(),
                            value.candidate.name(),
                        ));
                        if let Some(reason) = value.rejection_reason {
                            out.push_str(&format!("  rejected: {reason}\n"));
                        }
                        out.push_str(&format!(
                            "  boundary {}, trace {}\n",
                            value.boundary, value.trace_completeness
                        ));
                        if let (Some(owner), Some(depth), Some(tier), Some(applicability)) = (
                            value.owner.as_ref(),
                            value.hierarchy_depth,
                            value.dispatch_tier,
                            value.applicability,
                        ) {
                            out.push_str(&format!(
                                "  owner {} at depth {depth}, tier {tier}, {applicability}\n",
                                owner.fq_name,
                            ));
                        }
                    }
                    CodeQueryResultValue::CandidateHop { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [candidate_hop] hop {}: {} -> {} ({})\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.hop,
                            value
                                .from
                                .as_ref()
                                .map(|unit| unit.fq_name.as_str())
                                .unwrap_or("<unlocatable>"),
                            value
                                .to
                                .as_ref()
                                .map(|unit| unit.fq_name.as_str())
                                .unwrap_or("<unlocatable>"),
                            value.relation,
                        ));
                        out.push_str(&format!("  candidate {}\n", value.candidate_id));
                    }
                    CodeQueryResultValue::ReferenceEdge { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [reference_edge; {}; {}; {}] -> {} [{}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.provenance,
                            value.proof,
                            value.usage_kind,
                            value.target.fq_name,
                            value.target.kind,
                        ));
                        out.push_str(&format!(
                            "  facets known={:?}, undecided={:?}, site {}, relation {}, generation {}\n",
                            value.reference_facets.known,
                            value.reference_facets.undecided,
                            value.site_class,
                            value.owner_relation,
                            value.generation,
                        ));
                    }
                    CodeQueryResultValue::StateEvent { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [state_event; {}; {}{}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.event_class,
                            value.subject,
                            match &value.member {
                                Some(member) => format!(".{member}"),
                                None => String::new(),
                            },
                        ));
                        out.push_str(&format!(
                            "  point {}, value {}, {}, generation {}\n",
                            value.program_point, value.value, value.completeness, value.generation,
                        ));
                        if !value.uncovered_axes.is_empty() {
                            out.push_str(&format!(
                                "  uncovered axes: {}\n",
                                value.uncovered_axes.join(", ")
                            ));
                        }
                    }
                    CodeQueryResultValue::FieldWrite { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [field_write; {}; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.member_fq_name,
                            value.proof,
                            value.completeness,
                        ));
                        out.push_str(&format!(
                            "  in {}, point {}, strong update {}\n",
                            value.enclosing, value.program_point_id, value.strong_update,
                        ));
                    }
                    CodeQueryResultValue::FieldRead { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [field_read; {}; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.member_fq_name,
                            value.proof,
                            value.completeness,
                        ));
                        out.push_str(&format!(
                            "  in {}, point {}\n",
                            value.enclosing, value.program_point_id,
                        ));
                    }
                    CodeQueryResultValue::BindingInitializerCall { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [binding initializer call; {}; establishment={}] site_ast_id={}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.initializer_role,
                            value.establishment_event_id,
                            value.site_ast_id,
                        ));
                    }
                    CodeQueryResultValue::FlowRelation { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [flow_relation; {}; {}] {} -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.relation,
                            value.certainty,
                            value.source.event_class,
                            value.target.event_class,
                        ));
                        out.push_str(&format!(
                            "  source {}:{} point {}, target {}:{} point {}\n",
                            value.source.path,
                            value.source.range.start_line,
                            value.source.program_point,
                            value.target.path,
                            value.target.range.start_line,
                            value.target.program_point,
                        ));
                        out.push_str(&format!(
                            "  {}, generation {}\n",
                            value.completeness, value.generation
                        ));
                        if !value.uncovered_axes.is_empty() {
                            out.push_str(&format!(
                                "  uncovered axes: {}\n",
                                value.uncovered_axes.join(", ")
                            ));
                        }
                    }
                    CodeQueryResultValue::ControlRelation { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [control_relation; {}; {}; {}] {} -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.relation,
                            value.certainty,
                            value.exit_partition,
                            value.source.range.start_line,
                            value.target.range.start_line,
                        ));
                        if let Some(edge) = &value.controlling_edge_id {
                            out.push_str(&format!("  controlling edge {edge}\n"));
                        }
                        out.push_str(&format!(
                            "  {}, generation {}\n",
                            value.completeness, value.generation
                        ));
                        if !value.uncovered_relations.is_empty() {
                            out.push_str(&format!(
                                "  uncovered relations: {}\n",
                                value.uncovered_relations.join(", ")
                            ));
                        }
                    }
                    CodeQueryResultValue::BranchRelation { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [branch_relation; {}; {}] {} -> {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.relation,
                            value.verdict,
                            value.earlier_range.start_line,
                            value.later_range.start_line
                        ));
                        if let Some(reason) = value.reason {
                            out.push_str(&format!("  reason: {reason}\n"));
                        }
                    }
                    CodeQueryResultValue::ContractCase { value } => {
                        out.push_str(&format!(
                            "{} [contract_case; {}; {}; {}]\n",
                            super::guarded_paths::event_location(&value.exit),
                            value.kind.label(),
                            if value.complete {
                                "complete"
                            } else {
                                "partial"
                            },
                            value.feasibility.label()
                        ));
                        // The lines carry source text (a written value), so each is
                        // kept to one line the way the REPL keeps it.
                        for line in value.state_lines() {
                            out.push_str(&format!(
                                "  {}\n",
                                crate::structural::terminal_text::escape_single_line(&line)
                            ));
                        }
                    }
                    CodeQueryResultValue::ValueTransfer { value } => {
                        out.push_str(&format!(
                            "{} [value_transfer; {}; {}; {}; {}]\n",
                            value
                                .selected_port
                                .site
                                .as_ref()
                                .and_then(|site| site.range.map(|range| format!(
                                    "{}:{}:{}",
                                    site.file, range.start_line, range.start_column
                                )))
                                .unwrap_or_else(|| "<unknown location>".to_owned()),
                            value.direction.label(),
                            value.port.label(),
                            value.proof.label(),
                            if value.complete {
                                "complete"
                            } else {
                                "partial"
                            },
                        ));
                        // The lines carry source text, so each is kept to one line
                        // the way the REPL keeps it.
                        for line in value.text_lines() {
                            out.push_str(&format!(
                                "  {}\n",
                                crate::structural::terminal_text::escape_single_line(&line)
                            ));
                        }
                    }
                    CodeQueryResultValue::GuardedPath { value } => {
                        out.push_str(&format!(
                            "{} [guarded_path; {}; {}; {}; {}]\n",
                            super::guarded_paths::event_location(&value.event),
                            value.direction.label(),
                            value.event.kind.label(),
                            if value.complete {
                                "complete"
                            } else {
                                "partial"
                            },
                            value.feasibility.label(),
                        ));
                        super::render_guarded_path_details(&mut out, value, &|text| text.into());
                    }
                    CodeQueryResultValue::LoopRelation { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [loop_relation; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.loop_kind,
                            value.verdict,
                        ));
                        for reason in &value.reasons {
                            out.push_str(&format!("  reason: {reason:?}\n"));
                        }
                    }
                    CodeQueryResultValue::Directive { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [directive; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.scope,
                            value.directive
                        ));
                    }
                    CodeQueryResultValue::CppExpression { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [cpp_expression; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.kind,
                            value.completeness,
                        ));
                    }
                    CodeQueryResultValue::FailureHandlerState { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [failure_handler_state; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.verdict,
                            value.proof
                        ));
                        if let Some(reason) = value.reason {
                            out.push_str(&format!("  reason: {reason}\n"));
                        }
                    }
                    CodeQueryResultValue::StatementReachability { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [statement_reachability; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.statement_kind,
                            value.verdict,
                        ));
                        if let Some(region_first) = value.region_first {
                            out.push_str(&format!("  region_first: {region_first}\n"));
                        }
                        if let Some(reason) = &value.reason {
                            out.push_str(&format!("  reason: {reason}\n"));
                        }
                    }
                    CodeQueryResultValue::PendingCleanupFlow { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [pending_cleanup_flow; {}; {}; {}; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.cleanup_kind,
                            value.pending_kind,
                            value.verdict,
                            value.proof,
                            value.coverage,
                        ));
                        if let Some(reason) = &value.reason {
                            out.push_str(&format!("  reason: {reason}\n"));
                        }
                    }
                    CodeQueryResultValue::PythonRuleFact { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [python_rule_fact; {}; {}; {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.relation,
                            value.outcome,
                            value.completeness,
                        ));
                        if let Some(reason) = &value.reason {
                            out.push_str(&format!("  reason: {reason}\n"));
                        }
                    }
                    CodeQueryResultValue::LockHeld { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [lock held; {}, {}, {}]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.mode,
                            value.hold,
                            value.completeness
                        ));
                        out.push_str(&format!(
                            "  identity: {}\n",
                            value.lock.identity.display_identity()
                        ));
                    }
                    CodeQueryResultValue::Guard { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [guard; {}] point {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.predicate,
                            value.point.range.start_line,
                        ));
                        if let Some(constant) = value.constant {
                            out.push_str(&format!("  constant {constant}\n"));
                        }
                        // Naming the absent arm is the point of the row: after
                        // a constant fold, this is the only place the branch
                        // that cannot execute is still visible.
                        for (label, edge) in [
                            ("true", &value.true_edge_id),
                            ("false", &value.false_edge_id),
                        ] {
                            match edge {
                                Some(edge) => {
                                    out.push_str(&format!("  {label} edge {edge}\n"));
                                }
                                None => out.push_str(&format!("  no {label} edge\n")),
                            }
                        }
                        out.push_str(&format!("  {}, {}\n", value.proof, value.completeness));
                    }
                    CodeQueryResultValue::SourceSet { value } => {
                        out.push_str(&format!(
                            "{} [source_set; {}] {}\n",
                            value.build_file, value.completeness, value.name,
                        ));
                        if let Some(target) = &value.target_id {
                            out.push_str(&format!("  target {target}\n"));
                        }
                    }
                    CodeQueryResultValue::BuildTarget { value } => {
                        out.push_str(&format!(
                            "{} [build_target; {}] {}\n",
                            value.build_file, value.completeness, value.name,
                        ));
                        if let Some(project) = &value.build_project_id {
                            out.push_str(&format!("  build project {project}\n"));
                        }
                    }
                    CodeQueryResultValue::FileTargetOwnership { value } => {
                        out.push_str(&format!(
                            "{} [file_target_ownership] target {} project {} build {}\n",
                            value.path, value.target_id, value.build_project_id, value.build_file
                        ));
                    }
                    CodeQueryResultValue::BuildConfiguration { value } => {
                        out.push_str(&format!(
                            "{} [build_configuration; {}] {}{}/{} ({}/{})\n",
                            value.path,
                            value.file_status,
                            value
                                .target
                                .as_deref()
                                .map_or_else(String::new, |target| format!("{target} ")),
                            value.os.as_deref().unwrap_or("?"),
                            value.arch.as_deref().unwrap_or("?"),
                            value.os_source.unwrap_or("?"),
                            value.arch_source.unwrap_or("?"),
                        ));
                        if let Some(constraint) = &value.constraint {
                            out.push_str(&format!("  constraint {constraint}\n"));
                        }
                        let scope = |scope: &str, values: &Option<String>| match values {
                            Some(values) => format!("{scope} [{values}]"),
                            None => scope.to_owned(),
                        };
                        out.push_str(&format!(
                            "  os {}, arch {}\n",
                            scope(value.os_scope, &value.os_values),
                            scope(value.arch_scope, &value.arch_values),
                        ));
                    }
                    CodeQueryResultValue::TopologyEdge { value } => {
                        out.push_str(&format!(
                            "{} [topology_edge; {}; {}] {} -> {}\n",
                            value.build_file,
                            value.scope,
                            value.completeness,
                            value.from_name,
                            value.to_name,
                        ));
                    }
                    CodeQueryResultValue::RewritePath { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [rewrite_path; {}; {}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.domain,
                            value.outcome,
                            value.origin_specifier,
                        ));
                        out.push_str(&format!(
                            "  {} of {} steps, generation {}\n",
                            value.step_count, value.declared_bound, value.generation,
                        ));
                        for step in &value.steps {
                            out.push_str(&format!(
                                "  [{}] {} -> {} ({})\n",
                                step.state_key, step.input, step.output, step.rule,
                            ));
                        }
                        if let Some(fixed_point) = &value.fixed_point {
                            out.push_str(&format!("  fixed point: {fixed_point}\n"));
                        }
                        if !value.witness.is_empty() {
                            out.push_str(&format!(
                                "  cycle witness: {}\n",
                                value.witness.join(" -> ")
                            ));
                        }
                        if let Some(explored) = value.explored {
                            out.push_str(&format!(
                                "  explored {explored} steps before the bound\n"
                            ));
                        }
                        if !value.uncovered_domains.is_empty() {
                            out.push_str(&format!(
                                "  uncovered domains: {}\n",
                                value.uncovered_domains.join(", ")
                            ));
                        }
                    }
                    CodeQueryResultValue::QualifiedPath { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [qualified_path; {} segments]\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.segment_count,
                        ));
                    }
                    CodeQueryResultValue::PathSegment { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [path_segment #{}] `{}`{}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.ordinal,
                            value.text,
                            match value.generic_arity {
                                Some(arity) => format!(" <{arity} generic args>"),
                                None => String::new(),
                            },
                        ));
                        if let Some(namespace) = value.namespace {
                            out.push_str(&format!("  namespace {namespace}\n"));
                        }
                        if let Some(status) = value.resolution_status {
                            out.push_str(&format!(
                                "  resolves: {status}{}\n",
                                match value.target_count {
                                    Some(count) if count > 0 => format!(" ({count} target(s))"),
                                    _ => String::new(),
                                }
                            ));
                        }
                    }
                    CodeQueryResultValue::DependencyEvidence { value } => {
                        out.push_str(&format!(
                            "{}:{}..{} [{} {} {}] {}\n",
                            value.path,
                            value.start_byte,
                            value.end_byte,
                            value.ecosystem,
                            value.evidence_kind,
                            value.package,
                            value
                                .exact_version
                                .as_deref()
                                .or(value.version_requirement.as_deref())
                                .unwrap_or("unresolved")
                        ));
                    }
                    CodeQueryResultValue::ConfigurationFact { value } => {
                        out.push_str(&format!(
                            "{}:{}:{} [configuration; {} {}.{}] {}\n",
                            value.path,
                            value.range.start_line,
                            value.range.start_column,
                            value.format,
                            value.node_kind,
                            value.key.as_deref().unwrap_or("<document>"),
                            value.route,
                        ));
                    }
                    CodeQueryResultValue::CrossDomain { value } => {
                        out.push_str(&value.path);
                        if let Some(range) = value.range {
                            out.push_str(&format!(":{}:{}", range.start_line, range.start_column));
                        }
                        out.push_str(&format!(
                            " [cross_domain; {} {}",
                            value.operator, value.domain,
                        ));
                        if let Some(relation) = value.relation {
                            out.push_str(&format!(" {relation}"));
                        }
                        if let Some(binding) = value.binding {
                            out.push_str(&format!(" {binding}"));
                        }
                        out.push(']');
                        if let Some(key) = &value.key {
                            out.push_str(&format!(" key {key:?}"));
                        }
                        if let Some(configuration) = &value.configuration {
                            out.push_str(&format!(
                                " -> {}:{}:{} {}",
                                configuration.path,
                                configuration.range.start_line,
                                configuration.range.start_column,
                                configuration.route,
                            ));
                        }
                        out.push('\n');
                    }
                }
                if let Some(summary) = result.provenance_summary() {
                    out.push_str(&format!("  {summary}\n"));
                }
            }
        }
        if let Some(status) = self.depth_bound_status {
            out.push_str(status.answer_text());
            out.push('\n');
        }
        out
    }
}

/// Smallest shared prefix-plus-suffix size, in bytes, that makes a cluster of
/// near-identical diagnostics worth factoring. It is a size gate on whole
/// messages, never a parse of their contents.
const DIAGNOSTIC_CLUSTER_MIN_SHARED_BYTES: usize = 512;

fn diagnostic_line(diagnostic: super::DiagnosticRef<'_>) -> String {
    format!(
        "{}: {}\n",
        diagnostic.presentation_label(),
        diagnostic.message()
    )
}

/// Indices of diagnostics of one typed group, in the order they were passed
/// in, that share a byte-level prefix and/or suffix, with the lengths every
/// member shares kept current as members join.
struct DiagnosticCluster {
    members: Vec<usize>,
    /// Bytes every member shares with the first member's leading and trailing
    /// text, once a second member has joined. A single-member cluster
    /// constrains nothing yet, and the suffix never reaches into the prefix.
    bounds: Option<(usize, usize)>,
}

impl DiagnosticCluster {
    fn first(&self) -> usize {
        self.members[0]
    }

    fn new(index: usize) -> Self {
        Self {
            members: vec![index],
            bounds: None,
        }
    }

    /// The bounds this cluster would have with `message` added, when the
    /// factored text would still reach the gate. Measuring against the whole
    /// cluster rather than its first member alone keeps a later member from
    /// joining on a block earlier members do not share.
    fn bounds_with(&self, first: &str, message: &str) -> Option<(usize, usize)> {
        let (known_prefix, known_suffix) = self.bounds.unwrap_or((first.len(), first.len()));
        let prefix = known_prefix.min(common_prefix_len(first, message));
        let first_rest = &first[prefix..];
        let suffix = known_suffix.min(common_suffix_len(first_rest, &message[prefix..]));
        (prefix + suffix >= DIAGNOSTIC_CLUSTER_MIN_SHARED_BYTES).then_some((prefix, suffix))
    }

    fn join(&mut self, index: usize, bounds: (usize, usize)) {
        self.members.push(index);
        self.bounds = Some(bounds);
    }

    /// The shared prefix and suffix to print: the cluster's own bounds, with
    /// both cuts moved to the nearest ASCII whitespace or newline so a middle
    /// is a whole token or path rather than half of one, and only while the
    /// factored text stays above the gate. The suffix cut moves only where
    /// every member has that whitespace, so no member's block splits a token.
    fn shared_bounds(&self, diagnostics: &[super::DiagnosticRef<'_>]) -> SharedBounds {
        let messages: Vec<&str> = self
            .members
            .iter()
            .map(|member| diagnostics[*member].message())
            .collect();
        let first = messages[0];
        let (prefix, suffix) = self
            .bounds
            .expect("a cluster with members to factor has measured bounds");

        // The prefix is shared byte for byte, so the first member's whitespace
        // is every member's; the suffix cut sits outside the shared block and
        // has to hold in each member's own text.
        let readable_prefix = if prefix > 0 && first.as_bytes()[prefix - 1].is_ascii_whitespace() {
            prefix
        } else {
            first[..prefix]
                .rfind(|character: char| character.is_ascii_whitespace())
                .map_or(prefix, |at| at + 1)
        };
        let suffix_start = first.len() - suffix;
        let readable_suffix_start = if every_member_ends_a_token_before(&messages, suffix_start) {
            suffix_start
        } else {
            first[suffix_start..]
                .find(|character: char| character.is_ascii_whitespace())
                .map_or(suffix_start, |at| suffix_start + at + 1)
        };
        if readable_prefix + (first.len() - readable_suffix_start)
            >= DIAGNOSTIC_CLUSTER_MIN_SHARED_BYTES
        {
            SharedBounds {
                prefix: readable_prefix,
                suffix: first.len() - readable_suffix_start,
            }
        } else {
            SharedBounds { prefix, suffix }
        }
    }
}

/// Whether a suffix cut `start` bytes into the first message leaves every
/// member's own text ending on a token boundary: the byte just before the
/// shared suffix is ASCII whitespace in every member, at that member's own
/// suffix offset.
fn every_member_ends_a_token_before(messages: &[&str], start: usize) -> bool {
    let suffix = messages[0].len() - start;
    messages.iter().all(|message| {
        let at = message.len() - suffix;
        at > 0 && message.as_bytes()[at - 1].is_ascii_whitespace()
    })
}

struct SharedBounds {
    prefix: usize,
    suffix: usize,
}

/// Clusters of one group a new record is compared against, newest first.
/// Bounding the candidates keeps clustering at O(records x candidates x
/// message bytes) instead of scanning every earlier cluster of the group.
const DIAGNOSTIC_CLUSTER_CANDIDATES: usize = 4;

fn diagnostic_clusters(diagnostics: &[super::DiagnosticRef<'_>]) -> Vec<DiagnosticCluster> {
    let mut clusters: Vec<DiagnosticCluster> = Vec::new();
    // Group key to that group's cluster indices in creation order. The map is
    // only ever looked up, never iterated, so cluster order stays the order
    // records first appeared in.
    let mut by_group: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for (index, diagnostic) in diagnostics.iter().enumerate() {
        // Two diagnostics cluster only inside one typed presentation group,
        // keyed the way the diagnostic summary keys it.
        let (group, _) = super::diagnostic_presentation_key(*diagnostic);
        let key = serde_json::to_string(&group).expect("a diagnostic group serializes");
        let message = diagnostic.message();
        let recent = by_group.entry(key).or_default();
        let target = recent
            .iter()
            .rev()
            .take(DIAGNOSTIC_CLUSTER_CANDIDATES)
            .find_map(|position| {
                let cluster = &clusters[*position];
                cluster
                    .bounds_with(diagnostics[cluster.first()].message(), message)
                    .map(|bounds| (*position, bounds))
            });
        match target {
            Some((position, bounds)) => clusters[position].join(index, bounds),
            None => {
                clusters.push(DiagnosticCluster::new(index));
                recent.push(clusters.len() - 1);
            }
        }
    }
    clusters
}

fn render_diagnostic_cluster(
    cluster: &DiagnosticCluster,
    shared: SharedBounds,
    diagnostics: &[super::DiagnosticRef<'_>],
) -> String {
    let first = diagnostics[cluster.first()].message();
    let prefix = &first[..shared.prefix];
    let suffix = &first[first.len() - shared.suffix..];
    let labels: Vec<_> = cluster
        .members
        .iter()
        .map(|member| diagnostics[*member].presentation_label())
        .collect();
    let shared_label = labels
        .first()
        .filter(|label| labels.iter().all(|other| other == *label))
        .map(|label| format!(" ({label})"))
        .unwrap_or_default();
    let mut out = format!(
        "{} diagnostics{shared_label} share a {}-byte prefix and a {}-byte suffix; one block per diagnostic follows, and each block is that prefix, then that diagnostic's own text, then that suffix.\n",
        cluster.members.len(),
        shared.prefix,
        shared.suffix,
    );
    if shared.prefix > 0 {
        out.push_str(&format!(
            "shared prefix ({} bytes): {prefix}\n",
            shared.prefix
        ));
    }
    if shared.suffix > 0 {
        out.push_str(&format!(
            "shared suffix ({} bytes): {suffix}\n",
            shared.suffix
        ));
    }
    for member in &cluster.members {
        let diagnostic = diagnostics[*member];
        let message = diagnostic.message();
        let middle = &message[shared.prefix..message.len() - shared.suffix];
        debug_assert!(
            message.len() == prefix.len() + middle.len() + suffix.len()
                && message.starts_with(prefix)
                && message.ends_with(suffix),
            "a compacted diagnostic must reconstruct its own message"
        );
        // A middle can hold newlines, so a reader takes the block by its
        // declared byte count instead of by looking for the next label.
        out.push_str(&format!(
            "{} ({} bytes): {middle}\n",
            diagnostic.presentation_label(),
            middle.len()
        ));
    }
    out
}

/// Bytes both strings start with, shortened to a UTF-8 character boundary.
fn common_prefix_len(left: &str, right: &str) -> usize {
    let mut len = left
        .bytes()
        .zip(right.bytes())
        .take_while(|(left, right)| left == right)
        .count();
    while !left.is_char_boundary(len) {
        len -= 1;
    }
    len
}

/// Bytes both strings end with, at most `left.len()` and `right.len()` and
/// shortened to a UTF-8 character boundary.
fn common_suffix_len(left: &str, right: &str) -> usize {
    let mut len = 0;
    let limit = left.len().min(right.len());
    while len < limit
        && left.as_bytes()[left.len() - 1 - len] == right.as_bytes()[right.len() - 1 - len]
    {
        len += 1;
    }
    while !left.is_char_boundary(left.len() - len) {
        len -= 1;
    }
    len
}

impl CodeQueryOccurrenceTarget {
    /// Human-readable detail lines; an empty vector for `none` so a
    /// non-reference row renders as one line.
    pub fn render_detail_lines(&self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::Resolved { units } => units
                .iter()
                .map(|unit| format!("-> {} [{}] {}", unit.fq_name, unit.kind, unit.path))
                .collect(),
            Self::ModeledExternal { fq_name, kind, .. } => {
                vec![format!("-> {fq_name} [{kind:?}] (modeled external)")]
            }
            Self::Lexical { name, kind, range } => vec![format!(
                "-> lexical binder `{name}` [{kind}] at line {}",
                range.start_line
            )],
            Self::Unresolved { status } => vec![format!("-> unresolved ({status})")],
            Self::NotDerived => vec!["-> target not derived (not requested)".to_string()],
        }
    }
}

impl CodeQueryMatch {
    pub fn line_span_label(&self) -> String {
        if self.start_line == self.end_line {
            self.start_line.to_string()
        } else {
            format!("{}-{}", self.start_line, self.end_line)
        }
    }
}

fn line_span_label(start_line: usize, end_line: usize) -> String {
    if start_line == end_line {
        start_line.to_string()
    } else {
        format!("{start_line}-{end_line}")
    }
}

/// The arity a signature row states, rendered as a range when defaults make
/// one, with a trailing `+` for a repeating trailing parameter. An arity the
/// language never recorded renders as `unrecorded` rather than as `0`.
fn arity_label(value: &CodeQueryCallableSignature) -> String {
    let (Some(required), Some(total)) = (value.required_arity, value.total_arity) else {
        return "unrecorded".to_owned();
    };
    let range = if required == total {
        total.to_string()
    } else {
        format!("{required}..{total}")
    };
    if value.repeated {
        format!("{range}+")
    } else {
        range
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structural::results::{
        CodeQueryDiagnostic, CodeQueryDiagnosticCode, Incompleteness, incomplete_diagnostic,
    };

    const LABEL: &str = "incomplete [semantic_analysis_partial]";

    fn diagnostic(message: String) -> CodeQueryDiagnostic {
        incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            "workspace",
            brokk_bifrost_core::bounded_prose!("{message}"),
            vec![],
        )
    }

    fn render(diagnostics: &[CodeQueryDiagnostic]) -> String {
        CodeQueryResult::render_compacted_diagnostics(
            diagnostics
                .iter()
                .map(super::super::DiagnosticRef::Semantic),
        )
    }

    /// A rendered cluster parsed the way a reader has to parse it: from the
    /// header, then each block by the byte count it declares, including the
    /// separator newline. Looking for the next label would misread a middle
    /// that holds a line shaped like another member.
    struct ParsedCluster {
        prefix: String,
        suffix: String,
        middles: Vec<String>,
    }

    fn parse_cluster(text: &str) -> ParsedCluster {
        let header_at = text.find("share a ").expect("a cluster header");
        let start = text[..header_at].rfind('\n').map_or(0, |at| at + 1);
        let mut rest = &text[start..];
        rest = &rest[rest.find('\n').expect("a header line") + 1..];
        let mut cluster = ParsedCluster {
            prefix: String::new(),
            suffix: String::new(),
            middles: Vec::new(),
        };
        while let Some((kind, body)) = take_block(&mut rest) {
            match kind.as_str() {
                "shared prefix" => cluster.prefix = body,
                "shared suffix" => cluster.suffix = body,
                _ => cluster.middles.push(body),
            }
        }
        cluster
    }

    /// Consume one framed block: "<kind> (<n> bytes): " then exactly n bytes
    /// and the separator newline. A block whose first line declares no byte
    /// count is not part of a cluster.
    fn take_block(rest: &mut &str) -> Option<(String, String)> {
        let line_end = rest.find('\n')?;
        let head = &rest[..line_end];
        let count_at = head.find(" bytes): ")?;
        let open = head[..count_at].rfind(" (")?;
        let kind = head[..open].to_owned();
        let count: usize = head[open + 2..count_at].parse().expect("a byte count");
        let body_start = count_at + " bytes): ".len();
        let body_end = body_start + count;
        assert_eq!(
            rest.as_bytes()[body_end],
            b'\n',
            "a block ends with its separator newline"
        );
        let body = rest[body_start..body_end].to_owned();
        *rest = &rest[body_end + 1..];
        Some((kind, body))
    }

    /// The message a member of a factored cluster states: shared prefix, the
    /// member's own block text, then shared suffix.
    fn rebuild(cluster: &ParsedCluster, member: usize) -> String {
        format!(
            "{}{}{}",
            cluster.prefix, cluster.middles[member], cluster.suffix
        )
    }

    #[test]
    fn shared_blocks_stop_at_utf8_character_boundaries() {
        let head = "a".repeat(600);
        let tail = "z".repeat(600);
        // The messages differ inside a two-byte character, so their byte-level
        // common prefix ends in the middle of one.
        let first = format!("{head}\u{e9}{tail}");
        let second = format!("{head}\u{e8}{tail}");
        assert_eq!(common_prefix_len(&first, &second), head.len());
        let diagnostics = [diagnostic(first.clone()), diagnostic(second.clone())];
        let text = render(&diagnostics);
        let cluster = parse_cluster(&text);
        assert_eq!(cluster.prefix, head);
        assert_eq!(cluster.suffix, tail);
        assert_eq!(
            cluster.middles,
            vec!["\u{e9}".to_owned(), "\u{e8}".to_owned()]
        );
        assert_eq!(rebuild(&cluster, 0), first);
        assert_eq!(rebuild(&cluster, 1), second);
    }

    #[test]
    fn shared_suffix_stops_at_a_utf8_character_boundary() {
        let head = "a".repeat(600);
        // The messages end in two characters that share their last byte and
        // differ in their first, so their byte-level common suffix ends in
        // the middle of a character.
        let first = format!("{head}\u{100}");
        let second = format!("{head}\u{140}");
        assert_eq!(common_suffix_len(&first, &second), 0);
        let text = render(&[diagnostic(first.clone()), diagnostic(second.clone())]);
        let cluster = parse_cluster(&text);
        assert_eq!(cluster.prefix, head);
        assert_eq!(cluster.suffix, "");
        assert_eq!(
            cluster.middles,
            vec!["\u{100}".to_owned(), "\u{140}".to_owned()]
        );
        assert_eq!(rebuild(&cluster, 0), first);
        assert_eq!(rebuild(&cluster, 1), second);
    }

    #[test]
    fn cuts_keep_whole_tokens_when_the_shared_text_stays_above_the_gate() {
        let head = "incomplete_binding: ".repeat(40);
        let tail = " exhausted roots;".repeat(40);
        // The raw shared blocks stop inside two paths, so the cuts move to the
        // nearest whitespace and each middle stays a whole path.
        let first = format!("{head}src/foo/bar.rs{tail}");
        let second = format!("{head}src/foo/baz.rs{tail}");
        let text = render(&[diagnostic(first.clone()), diagnostic(second.clone())]);
        let cluster = parse_cluster(&text);
        // Both cuts sit just after whitespace, so no middle is half a path.
        assert!(cluster.prefix.ends_with(' '), "{}", cluster.prefix);
        assert!(
            cluster.suffix.starts_with("exhausted roots;"),
            "{}",
            cluster.suffix
        );
        assert_eq!(cluster.middles, vec!["src/foo/bar.rs ", "src/foo/baz.rs "]);
        assert_eq!(rebuild(&cluster, 0), first);
        assert_eq!(rebuild(&cluster, 1), second);
    }

    #[test]
    fn a_cut_moves_only_where_every_member_has_whitespace() {
        // The two messages differ only in the space inside "foo bar", so the
        // shared suffix reaches back over "bar". The first member has
        // whitespace right before that suffix and the second does not, so
        // taking the first member's boundary would leave the second member's
        // line as "foo" with its token cut in half.
        let evidence = " exhausted roots;".repeat(60);
        let head = "evidence ".repeat(20);
        let first = format!("{head}foo bar{evidence}");
        let second = format!("{head}foobar{evidence}");
        let text = render(&[diagnostic(first.clone()), diagnostic(second.clone())]);
        let cluster = parse_cluster(&text);
        // Both middles end on whitespace, so no block splits a token: the
        // suffix cut moved past "bar" into the shared evidence.
        assert_eq!(cluster.middles, vec!["foo bar ", "foobar "]);
        assert!(cluster.prefix.ends_with(' '), "{}", cluster.prefix);
        assert!(
            cluster.suffix.starts_with("exhausted roots;"),
            "{}",
            cluster.suffix
        );
        assert_eq!(rebuild(&cluster, 0), first);
        assert_eq!(rebuild(&cluster, 1), second);
    }

    #[test]
    fn a_member_block_is_read_by_its_declared_byte_count() {
        // A middle can be multibyte, hold a line shaped like another member's
        // header, and end with a newline. Only the declared byte count frames
        // it, so the reader still rebuilds the exact message.
        let head = "evidence ".repeat(80);
        let fake_header = format!("\n{LABEL}: not a member\n");
        let first_middle =
            format!("\u{e9}\u{4e2d}\u{1f600}{fake_header}more \u{00fc}\nending one\n");
        let second_middle = "two\nending two\n".to_owned();
        let first = format!("{head}{first_middle}");
        let second = format!("{head}{second_middle}");
        let text = render(&[diagnostic(first.clone()), diagnostic(second.clone())]);
        let cluster = parse_cluster(&text);
        assert_eq!(cluster.middles, vec![first_middle, second_middle]);
        assert_eq!(rebuild(&cluster, 0), first);
        assert_eq!(rebuild(&cluster, 1), second);
        // The fake header is plain text inside the first block, and the
        // declared count counts UTF-8 bytes rather than characters.
        assert!(cluster.middles[0].contains(&fake_header));
        assert!(cluster.middles[0].ends_with('\n'));
        let declared = cluster.middles[0].len();
        assert!(declared > cluster.middles[0].chars().count(), "{declared}");
    }

    #[test]
    fn a_record_matches_only_the_recent_clusters_of_its_group() {
        // Six messages of one group that share nothing with each other, so each
        // starts a cluster, then a seventh that shares its evidence with the
        // first one only.
        let messages: Vec<String> = (0..6)
            .map(|site| {
                format!(
                    "{} site {site}",
                    ((b'a' + site as u8) as char).to_string().repeat(700)
                )
            })
            .collect();
        let first_like = format!("{} site 6", "a".repeat(700));
        let mut all = messages.clone();
        all.push(first_like.clone());
        let diagnostics: Vec<_> = all.iter().cloned().map(diagnostic).collect();
        let refs: Vec<_> = diagnostics
            .iter()
            .map(super::super::DiagnosticRef::Semantic)
            .collect();

        let clusters = diagnostic_clusters(&refs);
        assert_eq!(clusters.len(), 7);
        // The seventh record is past the candidate bound, so it starts its own
        // cluster instead of joining the first one.
        assert_eq!(clusters[0].members, vec![0]);
        assert_eq!(clusters[6].members, vec![6]);
        let text = render(&diagnostics);
        assert!(text.contains(&format!("{LABEL}: {first_like}\n")), "{text}");
    }

    #[test]
    fn a_record_joins_only_while_the_whole_cluster_stays_above_the_gate() {
        // A and B share a long leading block and nothing at the end; A and C
        // share a long trailing block and nothing at the start. Measuring C
        // against A alone would admit it and drop the cluster's shared text
        // under the gate, costing A and B their compaction.
        let head = "head ".repeat(120);
        let tail = " tail".repeat(120);
        let other_tail = " rest".repeat(120);
        let a = format!("{head}first middle{tail}");
        let b = format!("{head}second middle{other_tail}");
        let c = format!("{}third middle{tail}", "else ".repeat(120));
        let diagnostics = [
            diagnostic(a.clone()),
            diagnostic(b.clone()),
            diagnostic(c.clone()),
        ];
        let refs: Vec<_> = diagnostics
            .iter()
            .map(super::super::DiagnosticRef::Semantic)
            .collect();
        let clusters = diagnostic_clusters(&refs);
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].members, vec![0, 1]);
        assert_eq!(clusters[1].members, vec![2]);

        let text = render(&diagnostics);
        // A and B are factored together and C renders in full.
        assert!(text.contains("2 diagnostics"), "{text}");
        let cluster = parse_cluster(&text);
        assert_eq!(cluster.middles.len(), 2);
        assert_eq!(rebuild(&cluster, 0), a);
        assert_eq!(rebuild(&cluster, 1), b);
        assert!(text.contains(&format!("{LABEL}: {c}\n")), "{text}");
    }

    #[test]
    fn a_message_that_is_a_prefix_of_another_shares_the_whole_prefix() {
        let shared = "x".repeat(600);
        let short = shared.clone();
        let long = format!("{shared}{}", "y".repeat(40));
        let text = render(&[diagnostic(short.clone()), diagnostic(long.clone())]);
        let cluster = parse_cluster(&text);
        assert_eq!(cluster.prefix, shared);
        assert_eq!(cluster.suffix, "");
        assert_eq!(cluster.middles, vec![String::new(), "y".repeat(40)]);
        assert_eq!(rebuild(&cluster, 0), short);
        assert_eq!(rebuild(&cluster, 1), long);
    }

    #[test]
    fn the_size_gate_decides_between_plain_and_shared_rendering() {
        for (shared, expect_shared) in [(511, false), (512, true)] {
            let head = "h".repeat(shared);
            let diagnostics = [
                diagnostic(format!("{head}first")),
                diagnostic(format!("{head}second")),
            ];
            let text = render(&diagnostics);
            assert_eq!(text.contains("share a "), expect_shared, "{text}");
            let plain = format!("{LABEL}: {head}first\n{LABEL}: {head}second\n");
            if !expect_shared {
                assert_eq!(text, plain);
            } else {
                assert!(text.len() < plain.len());
            }
        }
    }

    #[test]
    fn diagnostics_of_different_typed_groups_never_cluster() {
        let message = format!("{}site", "m".repeat(600));
        let mut other = diagnostic(message.clone());
        other.code = CodeQueryDiagnosticCode::BroadQuery;
        let text = render(&[diagnostic(message.clone()), other]);
        assert_eq!(
            text,
            format!("{LABEL}: {message}\nincomplete [broad_query]: {message}\n")
        );
    }

    #[test]
    fn plain_rendering_is_unchanged_for_unshared_diagnostics() {
        let diagnostics = [
            diagnostic("one".to_owned()),
            diagnostic("two".to_owned()),
            diagnostic("three".to_owned()),
        ];
        assert_eq!(
            render(&diagnostics),
            format!("{LABEL}: one\n{LABEL}: two\n{LABEL}: three\n")
        );
    }
}
