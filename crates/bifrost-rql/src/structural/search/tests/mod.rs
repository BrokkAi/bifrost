use super::results::CodeQueryRowScalarRef;
use super::*;
use crate::analyzer::AnalyzerConfig;
use crate::analyzer::AnalyzerDelegate;
use crate::analyzer::CodeUnitType;
use crate::analyzer::JavaAnalyzer;
use crate::analyzer::JavascriptAnalyzer;
use crate::analyzer::KotlinAnalyzer;
use crate::analyzer::MultiAnalyzer;
use crate::analyzer::RustAnalyzer;
use crate::analyzer::ScalaAnalyzer;
use crate::analyzer::TestProject;
use crate::analyzer::TypescriptAnalyzer;
use crate::analyzer::WorkspaceAnalyzer;
use crate::analyzer::usages::reference_site::ResolvedReferenceSite;
use brokk_bifrost_go_analysis::analyzer::GoAnalyzer;

use crate::structural::CodeQuery;
use brokk_bifrost_csharp_analysis::CSharpAnalyzer;
use brokk_bifrost_php_analysis::PhpAnalyzer;
use serde_json::json;
use std::cell::Cell;
use std::path::PathBuf;

#[path = "../../../../../../test-support/inline_project.rs"]
pub(super) mod inline_project;
use inline_project::InlineTestProject;

/// Ensure the persisted semantic IR a direct-query fixture reads.
///
/// A2's guard assertions fail loudly when a test bypasses the executor's choke
/// point, so every fixture that builds a semantic context, CFG relation, or
/// flow plan itself prepares the IR first.
pub(crate) fn ensure_test_semantic_ir(workspace: &WorkspaceAnalyzer) {
    let languages = workspace
        .analyzer()
        .languages()
        .into_iter()
        .collect::<Vec<_>>();
    let cancellation = CancellationToken::default();
    match workspace.ensure_resolution_for_languages(&languages, &cancellation, &cancellation) {
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => {}
        other => panic!("fixture resolution was not ready: {other:?}"),
    }
    match workspace.ensure_semantic_ir_for_languages(&languages, &cancellation, &cancellation) {
        Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)) => {}
        other => panic!("fixture semantic IR was not ready: {other:?}"),
    }
    // Semantic publication advances the writer epoch; low-level Rust readers
    // in these fixtures need a current declaration-placement witness.
    if languages.contains(&Language::Rust) {
        prepare_rust_resolution_for_test(workspace);
    }
}

/// Ensure lazy Rust resolution a direct low-level fixture reads.
pub(crate) fn prepare_rust_resolution_for_test(workspace: &WorkspaceAnalyzer) {
    let token = CancellationToken::new();
    let outcome = workspace
        .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
        .unwrap();
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

fn language_analyzer(language: Language, project: TestProject) -> Box<dyn IAnalyzer> {
    match language {
        Language::Cpp => Box::new(CppAnalyzer::from_project(project)),
        Language::CSharp => Box::new(CSharpAnalyzer::from_project(project)),
        Language::Go => Box::new(GoAnalyzer::from_project(project)),
        Language::Java => Box::new(JavaAnalyzer::from_project(project)),
        Language::JavaScript => Box::new(JavascriptAnalyzer::from_project(project)),
        Language::Kotlin => Box::new(KotlinAnalyzer::from_project(project)),
        Language::Php => Box::new(PhpAnalyzer::from_project(project)),
        Language::Python => Box::new(PythonAnalyzer::from_project(project)),
        Language::Ruby => Box::new(RubyAnalyzer::from_project(project)),
        Language::Rust => Box::new(RustAnalyzer::from_project(project)),
        Language::Scala => Box::new(ScalaAnalyzer::from_project(project)),
        Language::TypeScript => Box::new(TypescriptAnalyzer::from_project(project)),
        other => panic!("no structural differential fixture for {other:?}"),
    }
}

mod anchor_native_producer;
mod assignment_evidence;
mod branch_evidence;
mod call_site_correlations;
mod comments;
mod conditional_owned_calls;
mod configuration;
mod contracts;
mod decorated_unit_provenance;
mod details;
mod directives;
mod environment_sessions;
mod execution;
mod execution_boundaries;
mod execution_contracts;
mod index_access;
mod join;
mod js_rule_coverage;
mod kind_role_capabilities;
mod materialization_coordinates;
mod provenance_identity;
mod public_response;
mod python_builtin_identity_scale;
mod python_call_callee;
mod python_call_shape_callees;
mod python_comment_blocks;
mod python_comparison;
mod python_declaration_parse_scale;
mod python_imports;
mod python_iterator_properties;
mod python_method_receiver;
mod python_pythagorean;
mod python_raises;
mod python_scope_coverage;
mod python_tuple_carrier;
mod python_variable_index_scale;
mod python_workspace_authorities;
mod recovered_inventory_store;
mod recovered_syntax;
mod relation_coverage;
mod row_identities;
mod rust_consulted_import_gaps;
mod rust_external_boundaries;
mod rust_imports;
mod rust_macro_literal_leaf;
mod rust_task_and_callback;
mod seed_coverage;
mod selected_edges;
mod selector_candidate_scoping;
mod semantic_exhausted_roots;
mod semantic_inventory_limits;
mod session_and_trace_identities;
mod set_explanation;
mod structural_identity_filters;
mod unit_output_bounds;
mod unit_partition_properties;
mod unit_union_bounds;
mod units;

use brokk_bifrost_ruby_analysis::RubyAnalyzer;

use brokk_bifrost_cpp_analysis::analyzer::CppAnalyzer;

use brokk_bifrost_python_analysis::PythonAnalyzer;

mod callable_overload_facts;

mod python_definition_flags;
mod python_receiver_evaluation;
mod rune_rendering;
mod semantic_policy_contracts;

/// These fixtures demand a semantic diagnostic, not a presentation refusal.
fn semantic_diagnostic(diagnostic: DiagnosticRef<'_>) -> &CodeQueryDiagnostic {
    match diagnostic {
        DiagnosticRef::Semantic(value) => value,
        DiagnosticRef::Presentation(refusal) => {
            panic!("expected semantic diagnostic, received {refusal:?}")
        }
    }
}

#[test]
fn rust_structural_query_refuses_unprepared_read_only_view() {
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname='readonly_rql'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub struct Marker;\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let token = CancellationToken::new();
    let pinned = workspace.pin_current_view(&token).unwrap();
    let query = CodeQuery::from_source("(language rust (class))").unwrap();
    let response = execute_workspace_request(
        pinned.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    assert!(result.results.is_empty());
    assert!(
        result.diagnostics.iter().any(|diagnostic| diagnostic.code()
            == CodeQueryDiagnosticCode::SemanticProviderFailed
            && diagnostic.message().contains("resolution is not prepared")),
        "{:?}",
        result.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21548: direct Rust analyzer reported complete npm evidence without a publisher"
)]
fn dependency_evidence_requires_a_publisher_on_direct_analyzers() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname=\"app\"\nversion=\"0.1.0\"\n[dependencies]\ntauri=\"1\"\n")
        .file("Cargo.lock", "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"tauri\"]\n[[package]]\nname = \"tauri\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
        .file("src/main.rs", "fn main() {}")
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let query = |source| execute(&analyzer, &CodeQuery::from_source(source).unwrap());
    let cargo = query("(dependency-evidence :ecosystem cargo :package tauri :kind locked)");
    assert!(
        !cargo.truncated && cargo.diagnostics.is_empty(),
        "{cargo:#?}"
    );
    assert!(!cargo.results.is_empty(), "{cargo:#?}");

    let npm = query("(dependency-evidence :ecosystem npm)");
    assert!(npm.truncated, "{npm:#?}");
    assert!(
        npm.diagnostics
            .iter()
            .any(|d| d.message().contains("dependency evidence Missing")
                && d.message().contains("no workspace delegate for npm")),
        "{npm:#?}"
    );
}
