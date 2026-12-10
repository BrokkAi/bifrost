pub use brokk_bifrost_flow_lib::value_flow::provider::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::*;
    use crate::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
    use crate::inline_project::InlineTestProject;
    use std::sync::Arc;
    const BATCH_CALL_SOURCE: &str = concat!(
        "import { open } from \"third-party\";\n",
        "export function caller() { open(\"a\"); open(\"b\"); }\n",
    );

    fn with_batch_calls(
        body: impl FnOnce(&WorkspaceAnalyzer, Vec<CallSiteHandle>, ValueFlowCache),
    ) {
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file("batch.ts", BATCH_CALL_SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("batch.ts"),
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("fixture semantic materialization")
            .available_value()
            .cloned()
            .expect("fixture artifact");
        let caller = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("caller")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture caller");
        let calls = caller
            .semantics()
            .call_sites()
            .iter()
            .map(|call| {
                caller
                    .call_site_handle(call.id)
                    .expect("fixture call remains live")
            })
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 2, "fixture has two calls");
        body(&workspace, calls, ValueFlowCache::default());
    }

    fn fixture_procedure_parts(
        procedure: &crate::analyzer::semantic::ProcedureSemantics,
    ) -> crate::analyzer::semantic::ProcedureSemanticsParts {
        use crate::analyzer::semantic::ProcedureSemanticsParts;
        assert!(procedure.guard_facts().is_empty());
        assert!(procedure.switch_facts().is_empty());
        let mut parts = ProcedureSemanticsParts::new(
            procedure.id(),
            procedure.locator().clone(),
            procedure.kind(),
            procedure.source(),
            procedure.evidence(),
            procedure.properties(),
        );
        parts.lexical_parent = procedure.lexical_parent();
        parts.properties = procedure.properties();
        macro_rules! copy_rows {
            ($($field:ident),* $(,)?) => { $(parts.$field = procedure.$field().to_vec();)* };
        }
        copy_rows!(
            values,
            allocations,
            memory_locations,
            captures,
            call_sites,
            source_mappings,
            statement_entries,
            loop_sites,
            evidence_rows,
            gaps,
            blocks,
            points,
            drops,
            move_outs,
            scope_ends,
            pointer_origins,
            pointer_aliases,
            pointer_accesses,
            pointer_invalidations,
            incomplete_facts,
            receiver_type_facts
        );
        parts.control_edges = procedure.cfg().edges().to_vec();
        parts
    }

    #[test]
    fn executable_body_identity_survives_warm_keys_and_output_coordinates() {
        use crate::analyzer::semantic::{ProcedureInterpretation, SemanticArtifact};
        use crate::taint::output_product::OutputCallRow;
        with_batch_calls(|_, calls, _| {
            let original = calls[0].procedure();
            let parts = fixture_procedure_parts(original.semantics());
            let projected = Arc::new(
                SemanticArtifact::try_executable_projection(
                    original.artifact().clone(),
                    parts,
                    &mut SemanticBudget::default(),
                    &CancellationToken::default(),
                )
                .expect("validated one-body projection"),
            );
            let base = projected.procedure_handle(original.id()).unwrap();
            let executable = projected
                .executable_alternate_handle(original.id())
                .unwrap();
            assert_ne!(
                projected.materialization_id(),
                original.artifact().materialization_id()
            );
            assert!(Arc::ptr_eq(base.artifact(), executable.artifact()));
            assert_eq!(base.id(), executable.id());
            assert!(
                projected
                    .procedure(base.id())
                    .unwrap()
                    .candidate_macro_alternate()
                    .is_none()
            );
            assert!(projected.candidate_alternate_handle(base.id()).is_none());
            assert!(
                executable
                    .validate_durable_locator(&base.durable_key())
                    .is_err()
            );
            assert!(
                base.validate_durable_locator(&executable.durable_key())
                    .is_err()
            );
            assert_ne!(
                crate::flow_state::procedure_public_digest(&base),
                crate::flow_state::procedure_public_digest(&executable)
            );
            assert_eq!(
                crate::flow_state::procedure_public_digest(&base),
                crate::analyzer::semantic::SemanticProcedureReference::public_digest_for(
                    base.artifact().key(),
                    base.semantics().locator()
                )
            );
            let base_call = base.call_site_handle(calls[0].id()).unwrap();
            let mut rows = Vec::new();
            for interpretation in [
                ProcedureInterpretation::Base,
                ProcedureInterpretation::CandidateAlternate,
                ProcedureInterpretation::ExecutableAlternate,
            ] {
                let key = (
                    (base.artifact().key().clone(), base.id(), interpretation),
                    base_call.id(),
                );
                let row = OutputCallRow::encode(&key);
                let json = serde_json::to_value(&row).unwrap();
                let decoded: OutputCallRow = serde_json::from_value(json.clone()).unwrap();
                assert_eq!(decoded.decode().unwrap(), key);
                assert!(!rows.contains(&json));
                rows.push(json);
            }
            assert_eq!(rows.len(), 3);
        });
    }
}
