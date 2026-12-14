//! Controls for the one-file caller declaration lookup.
use super::*;
use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

#[test]
fn multiple_procedures_share_one_declaration_scan_and_stop_closed() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"lookup-control\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file("src/lib.rs", "fn first() {}\nfn second() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let file = project.file("src/lib.rs");
    let cancellation = CancellationToken::default();
    let mut semantic = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &file,
            &mut SemanticRequest::new(&mut semantic, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("artifact");
    let mut procedures = artifact
        .procedures()
        .iter()
        .filter_map(|procedure| {
            let name = procedure.locator().declaration().last_segment_name()?;
            if name != "first" && name != "second" {
                return None;
            }
            let span = procedure.locator().anchor().span();
            let handle = artifact.procedure_handle(procedure.id())?;
            Some((
                handle.durable_key(),
                (span.start_byte() as usize, span.end_byte() as usize),
            ))
        })
        .collect::<Vec<_>>();
    assert_eq!(procedures.len(), 2);
    procedures.sort_by_key(|(_, span)| *span);
    let memory = ExecutionMemoryBudget::unlimited();
    let single_budget = SemanticExecutionBudget::for_fixpoint(usize::MAX);
    let single = CallerDeclarationLookup::build(
        &workspace,
        file.clone(),
        &procedures[..1],
        &memory,
        &single_budget,
        &cancellation,
    )
    .unwrap_or_else(|stop| panic!("single lookup: {stop:?}"));
    assert!(single.unique(procedures[0].1).is_some());
    let multi_budget = SemanticExecutionBudget::for_fixpoint(usize::MAX);
    let multi = CallerDeclarationLookup::build(
        &workspace,
        file.clone(),
        &procedures,
        &memory,
        &multi_budget,
        &cancellation,
    )
    .unwrap_or_else(|stop| panic!("multiple lookup: {stop:?}"));
    for (_, span) in &procedures {
        assert!(
            multi.unique(*span).is_some(),
            "missing declaration at {span:?}"
        );
    }
    assert!(
        multi.unique((usize::MAX, usize::MAX)).is_none(),
        "unrequested span is not a declaration"
    );
    assert_eq!(
        multi_budget.work().traversal_steps,
        single_budget.work().traversal_steps + 1,
        "second requested procedure adds one admission, not a second file scan"
    );
    let stopped = SemanticExecutionBudget::for_fixpoint(0);
    assert!(matches!(
        CallerDeclarationLookup::build(
            &workspace,
            file.clone(),
            &procedures,
            &memory,
            &stopped,
            &cancellation
        ),
        Err(CallerDeclarationLookupStop::Budget)
    ));
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    assert!(matches!(
        CallerDeclarationLookup::build(
            &workspace,
            file,
            &procedures,
            &memory,
            &SemanticExecutionBudget::for_fixpoint(usize::MAX),
            &cancelled
        ),
        Err(CallerDeclarationLookupStop::Cancelled)
    ));
}

#[test]
fn distinct_declarations_at_the_same_range_are_ambiguous() {
    use brokk_bifrost_core::analyzer::model::CodeUnitType;
    let file = ProjectFile::new(
        brokk_bifrost_core::test_support::absolute_test_root("fixture"),
        "same.rs",
    );
    let first = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "first");
    let second = CodeUnit::new(file, CodeUnitType::Function, "", "second");
    let memory = ExecutionMemoryBudget::unlimited();
    let mut reservation = memory.try_reserve(0).unwrap();
    let mut entry = CallerDeclarationMatch::Missing;
    record_caller_declaration_match(&mut entry, &first, &mut reservation).unwrap();
    record_caller_declaration_match(&mut entry, &first, &mut reservation).unwrap();
    assert!(
        matches!(entry, CallerDeclarationMatch::Unique(_)),
        "repeated identical row stays unique"
    );
    record_caller_declaration_match(&mut entry, &second, &mut reservation).unwrap();
    assert!(
        matches!(entry, CallerDeclarationMatch::Ambiguous),
        "distinct same-span declarations are not a proof"
    );
    let zero = ExecutionMemoryBudget::new(0, None);
    let mut denied = zero.try_reserve(0).unwrap();
    let mut empty = CallerDeclarationMatch::Missing;
    assert!(matches!(
        record_caller_declaration_match(&mut empty, &first, &mut denied),
        Err(CallerDeclarationLookupStop::Budget)
    ));
    assert!(matches!(empty, CallerDeclarationMatch::Missing));
}

#[test]
fn isolation_rejects_all_partial_target_and_selection_outcomes() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        SemanticBudgetDimension, SemanticBudgetExceeded, SemanticCapability, SemanticWork,
    };
    let work = SemanticWork::default();
    let complete = SemanticOutcome::Complete { value: 7, work };
    assert_eq!(isolation_complete_value(&complete), Some(&7));
    let partial = [
        SemanticOutcome::Ambiguous {
            candidates: 7,
            work,
        },
        SemanticOutcome::Unknown {
            partial: Some(7),
            work,
        },
        SemanticOutcome::Unsupported {
            capability: SemanticCapability::Calls,
            partial: Some(7),
            work,
        },
        SemanticOutcome::Unproven { partial: 7, work },
        SemanticOutcome::ExceededBudget {
            partial: Some(7),
            exceeded: SemanticBudgetExceeded::new(SemanticBudgetDimension::Procedures, 1, 2),
            work,
        },
        SemanticOutcome::Cancelled {
            partial: Some(7),
            work,
        },
    ];
    for outcome in partial {
        assert!(
            isolation_complete_value(&outcome).is_none(),
            "available partial is not a complete isolation proof: {outcome:?}"
        );
    }
}

#[test]
fn prepared_isolation_rejects_a_real_incoming_candidate() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"caller-veto\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file("src/lib.rs", "fn target() {}\nfn other() { target(); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("src/lib.rs");
    let cancellation = CancellationToken::default();
    let mut semantic = SemanticBudget::default();
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let artifact = workspace
        .materialize_program_semantics(
            &file,
            &mut SemanticRequest::new(&mut semantic, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("artifact");
    let procedure = artifact
        .procedures()
        .iter()
        .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("target"))
        .expect("target");
    let span = procedure.locator().anchor().span();
    let key = artifact
        .procedure_handle(procedure.id())
        .unwrap()
        .durable_key();
    let memory = ExecutionMemoryBudget::unlimited();
    let execution = SemanticExecutionBudget::for_fixpoint(usize::MAX);
    let lookup = CallerDeclarationLookup::build(
        &workspace,
        file,
        &[(
            key.clone(),
            (span.start_byte() as usize, span.end_byte() as usize),
        )],
        &memory,
        &execution,
        &cancellation,
    )
    .unwrap_or_else(|stop| panic!("lookup: {stop:?}"));
    let target = lookup
        .unique((span.start_byte() as usize, span.end_byte() as usize))
        .expect("unique target");
    let scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &cancellation);
    let incoming = CallRelationService::incoming_bounded(
        workspace.analyzer(),
        scope.token(),
        &target,
        CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: usize::MAX,
            max_source_bytes: usize::MAX,
            max_candidates: 64,
        },
        Some(&cancellation),
    );
    assert!(
        !incoming.sites.is_empty(),
        "fixture must produce a real reverse candidate: {incoming:?}"
    );
    let provider =
        WorkspaceValueFlowProvider::new(&workspace, crate::value_flow::ValueFlowCache::default());
    let discovery = WorkspaceCompositionDiscovery::new(&workspace, provider);
    let excluded = RefCell::new(Vec::new());
    let mut semantic = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut semantic, &cancellation);
    let result = callers_with_prepared_declarations(
        &discovery,
        |_, _| panic!("prepared isolation must not refute candidate by dispatch"),
        &key,
        64,
        &execution,
        &excluded,
        &lookup,
        &mut request,
    )
    .expect("caller inventory");
    assert!(
        !result.completeness.is_complete(),
        "a real incoming candidate cannot prove isolation: {result:?}"
    );
}
