use super::*;
use crate::analyzer::semantic_model::{
    CatalogOptions, CompilerOptions, SemanticModelActivationEvidence,
    SemanticModelActivationRequest, SemanticModelCallApplication, SemanticModelCallableDisposition,
    SemanticModelCallableKey, SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome,
    SemanticPackCatalog, SessionPackSource, SessionPackSourceKind, SourceFormat,
    acquire_active_semantic_models_with_read, compile_source,
};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use semver::Version;

use crate::analyzer::semantic_model::{
    FamilyOpen,
    catalog::{CatalogError, statements},
};
use crate::analyzer::store::model_catalog::{
    CatalogParam, CatalogReadError, CatalogRowError, CatalogRowReader, OwnedCatalogRows,
    catalog_row_error,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct FailedQuestion {
    statement: &'static str,
    open: FamilyOpen,
    calls: AtomicUsize,
    questions: std::sync::Mutex<Vec<String>>,
}
impl CatalogRowReader for FailedQuestion {
    fn row_error(&self, operation: &'static str, error: CatalogRowError) -> CatalogReadError {
        catalog_row_error(operation, error).into()
    }
    fn owned_rows(
        &self,
        statement: &str,
        _: &[(&str, CatalogParam<'_>)],
        _: &CancellationToken,
    ) -> Result<OwnedCatalogRows, CatalogReadError> {
        self.questions.lock().unwrap().push(statement.to_owned());
        if statement.contains(self.statement.trim_end().trim_end_matches(';')) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            return Err(CatalogError::FamilyOpen(self.open).into());
        }
        Ok(OwnedCatalogRows {
            columns: Vec::new(),
            rows: Vec::new(),
        })
    }
}

fn activate_rust_pack(
    workspace: &WorkspaceAnalyzer,
    source: &str,
    source_id: &str,
) -> SemanticModelInput {
    let pack = compile_source(
        SourceFormat::Json,
        source.as_bytes(),
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("Rust test model compiles: {diagnostics:#?}"));
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .expect("ephemeral semantic-pack catalog");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: source_id.to_owned(),
            },
        )
        .expect("register Rust test model");
    let (activation, activation_read) = acquire_active_semantic_models_with_read(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version"),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "rust".to_owned(),
                ecosystem: "cargo".to_owned(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        },
        &CancellationToken::default(),
    );
    let activation_read = SemanticModelInput::Activation(activation_read);
    match activation {
        SemanticModelRuntimeOutcome::Ready { .. } => activation_read,
        other => panic!("Rust test model activates: {other:#?}"),
    }
}

fn execute_rust_query(workspace: &WorkspaceAnalyzer, query: CodeQuery) -> CodeQueryResult {
    execute_workspace(
        workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13950: semantic-model overlay row limit set truncated without naming its cause"
)]
fn semantic_model_overlay_row_limit_names_configured_cap() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"overlay_limit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub fn example() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let activation = activate_rust_pack(
        &workspace,
        r#"{
          "schema_version": 2,
          "pack_id": "test.overlay-limit",
          "version": "0.1.0",
          "producer": { "name": "fixture", "version": "1.0.0" },
          "language": "rust",
          "ecosystem": "cargo",
          "compatibility": { "bifrost": ">=0.8.0, <1.0.0", "toolchains": [] },
          "provenance": { "source": "test fixture", "revision": "fixture" },
          "license": "Apache-2.0",
          "completeness": "complete",
          "safety": { "generated_code_only": false, "review_required": false },
          "shards": [{
            "id": "types", "activation": [{}],
            "payload": { "kind": "declaration_facts", "types": [{
              "id": "model-alpha", "name": "model.Alpha", "type_kind": "struct",
              "visibility": "public",
              "locator": { "kind": "artifact", "path": "model/src/lib.rs", "symbol": "model.Alpha" }
            }, {
              "id": "model-beta", "name": "model.Beta", "type_kind": "struct",
              "visibility": "public",
              "locator": { "kind": "artifact", "path": "model/src/lib.rs", "symbol": "model.Beta" }
            }], "members": [{
              "id": "alpha-method", "owner": "model-alpha", "name": "a_method",
              "member_kind": "method", "visibility": "public", "is_static": true,
              "signature": { "parameters": [] },
              "locator": { "kind": "artifact", "path": "model/src/lib.rs", "symbol": "model.Alpha.a_method" }
            }, {
              "id": "alpha-field", "owner": "model-alpha", "name": "z_field",
              "member_kind": "field", "visibility": "public",
              "locator": { "kind": "artifact", "path": "model/src/lib.rs", "symbol": "model.Alpha.z_field" }
            }], "relations": [] }
          }]
        }"#,
        "test:overlay-limit",
    );
    let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        activation,
    );
    let query = |limit| {
        CodeQuery::from_json(&json!({
            "languages": ["rust"], "match": {"kind": "class"},
            "steps": [{"op": "enclosing_decl"}], "limit": limit
        }))
        .unwrap()
    };
    let complete = execute_rust_query(&workspace, query(2));
    assert_eq!(complete.results.len(), 2, "{complete:#?}");
    assert!(!complete.truncated, "{complete:#?}");
    let members = CodeQuery::from_json(&json!({
        "languages": ["rust"], "match": {"kind": "class", "name": "model.Alpha"},
        "steps": [{"op": "enclosing_decl"}, {"op": "members"}], "limit": 1
    }))
    .unwrap();
    let members = execute_rust_query(&workspace, members);
    assert_eq!(members.results.len(), 1, "{members:#?}");
    assert!(!members.truncated, "{members:#?}");
    assert!(
        !members
            .diagnostics
            .iter()
            .any(|d| d.code() == CodeQueryDiagnosticCode::ResultLimitReached)
    );
    assert_eq!(members.completion(), CodeQueryCompletion::Complete);
    let limited = execute_rust_query(&workspace, query(1));
    assert_eq!(limited.results.len(), 1, "{limited:#?}");
    assert!(limited.truncated, "{limited:#?}");
    let diagnostics: Vec<_> = limited
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::ResultLimitReached)
        .collect();
    assert_eq!(diagnostics.len(), 1, "{limited:#?}");
    assert!(
        diagnostics[0]
            .message()
            .contains("model declarations are appended in qualified-name order")
    );
    assert!(!diagnostics[0].message().contains("project-relative path"));
    assert_eq!(
        diagnostics[0].incompleteness(),
        brokk_bifrost_rql::Incompleteness::ConfiguredCap
    );
    assert!(matches!(
        limited.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
}

// Trimmed engine fixture only; never registered outside these tests.
const TASK_SPAWN_TEST_MODEL: &str = r#"{
          "schema_version": 2,
          "pack_id": "test.rust-tokio-spawn",
          "version": "0.1.0",
          "producer": { "name": "fixture", "version": "1.0.0" },
          "language": "rust",
          "ecosystem": "cargo",
          "compatibility": { "bifrost": ">=0.8.0, <1.0.0", "toolchains": [] },
          "provenance": { "source": "test fixture", "revision": "fixture" },
          "license": "Apache-2.0",
          "completeness": "complete",
          "safety": { "generated_code_only": false, "review_required": false },
          "shards": [{
            "id": "tokio-api",
            "activation": [{}],
            "payload": {
              "kind": "declaration_facts",
              "types": [{
                "id": "tokio",
                "name": "tokio",
                "type_kind": "module",
                "visibility": "public",
                "locator": {
                  "kind": "artifact",
                  "path": "tokio/src/lib.rs",
                  "symbol": "tokio"
                }
              }, {
                "id": "std",
                "name": "std",
                "type_kind": "module",
                "visibility": "public",
                "locator": {
                  "kind": "artifact",
                  "path": "library/std/src/lib.rs",
                  "symbol": "std"
                }
              }, {
                "id": "std-thread",
                "name": "std.thread",
                "type_kind": "module",
                "visibility": "public",
                "locator": {
                  "kind": "artifact",
                  "path": "library/std/src/thread/mod.rs",
                  "symbol": "std.thread"
                }
              }],
              "members": [{
                "id": "tokio.spawn.callable",
                "owner": "tokio",
                "name": "spawn",
                "member_kind": "function",
                "visibility": "public",
                "is_static": true,
                "callable_family_complete": true,
                "signature": {
                  "type_parameters": ["F"],
                  "parameters": [{
                    "name": "future",
                    "type": { "kind": "type_parameter", "name": "F" }
                  }]
                },
                "locator": {
                  "kind": "artifact",
                  "path": "tokio/src/task/spawn.rs",
                  "symbol": "tokio::spawn"
                }
              }, {
                "id": "std.thread.spawn.callable",
                "owner": "std-thread",
                "name": "spawn",
                "member_kind": "function",
                "visibility": "public",
                "is_static": true,
                "callable_family_complete": true,
                "signature": {
                  "type_parameters": ["F"],
                  "parameters": [{
                    "name": "callable",
                    "type": { "kind": "type_parameter", "name": "F" }
                  }]
                },
                "locator": {
                  "kind": "artifact",
                  "path": "library/std/src/thread/mod.rs",
                  "symbol": "std.thread.spawn"
                }
              }],
              "relations": []
            }
          }, {
            "id": "tokio-spawn",
            "activation": [{}],
            "payload": { "kind": "procedure_summaries", "summaries": [{
              "id": "tokio-spawn-task",
              "target": {
                "path": "tokio/src/task/spawn.rs",
                "symbol": "tokio.spawn",
                "has_receiver": false,
                "parameter_count": 1
              },
              "completeness": "complete",
              "transfers": [],
              "concurrency_effects": [{
                "kind": "task_spawn",
                "callable": { "kind": "parameter", "ordinal": 0 }
              }]
            }, {
              "id": "std-thread-spawn-task",
              "target": {
                "path": "library/std/src/thread/mod.rs",
                "symbol": "std.thread.spawn",
                "has_receiver": false,
                "parameter_count": 1
              },
              "completeness": "complete",
              "transfers": [],
              "concurrency_effects": [{
                "kind": "task_spawn",
                "callable": { "kind": "parameter", "ordinal": 0 }
              }]
            }] }
          }]
        }"#;

#[test]
fn rust_call_selector_includes_resolved_tokio_spawn() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"tokio_call_selector\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn launch() { tokio::spawn(async {}); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": {
            "kind": "call",
            "receiver": { "name": "tokio" },
            "callee": { "name": "spawn" }
        },
        "result_detail": "full"
    }))
    .expect("M01 Tokio subject selector");

    let result = execute_rust_query(&workspace, query);
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(
        result.results.len(),
        1,
        "the call selector must retain the Tokio task subject: {result:#?}"
    );
    assert!(
        matches!(
            &result.results[0].value,
            CodeQueryResultValue::StructuralMatch { value }
                if value.kind == "concurrent_spawn" && value.text.contains("tokio::spawn")
        ),
        "the selected subject remains explicitly identified as a concurrent spawn: {result:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12460: an unretained external dependency hid a local Drop absence"
)]
fn task_spawn_transfers_capture_and_preserves_open_object_set() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"task_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ntokio = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            r#"pub struct Sender;
impl Sender { fn send(&self) {} }
fn channel() -> (Sender, ()) { (Sender, ()) }

pub fn resolved_sender_worker() {
    let (sender, _receiver) = channel();
    std::thread::spawn(move || sender.send());
}

pub fn tokio_sender_worker() {
    let (sender, _receiver) = channel();
    tokio::spawn(async move { sender.send(); });
}

pub fn unresolved_tokio_spawn_blocking_worker() {
    let (sender, _receiver) = channel();
    ::tokio::task::spawn_blocking(move || sender.send());
}

pub fn process_control() {
    let _child = std::process::Command::new("worker").spawn();
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let activation_read =
        activate_rust_pack(&workspace, TASK_SPAWN_TEST_MODEL, "test:rust-tokio-spawn");
    let snapshot = activation_read.snapshot().expect("activated Rust model");
    let spawn_model = snapshot.active_models().procedure_summaries_for_member(
        crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "rust", "tokio", "spawn", false, 1,
        ),
    );
    assert_eq!(spawn_model.records.len(), 1, "{spawn_model:#?}");
    let std_spawn_model = snapshot.active_models().procedure_summaries_for_member(
        crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "rust",
            "std.thread",
            "spawn",
            false,
            1,
        ),
    );
    assert_eq!(std_spawn_model.records.len(), 1, "{std_spawn_model:#?}");
    assert!(
        spawn_model.records[0]
            .record
            .concurrency_effects
            .iter()
            .any(|effect| matches!(
                effect,
                crate::analyzer::semantic_model::CompiledConcurrencyEffect::TaskSpawn { .. }
            ))
    );
    let overlay = snapshot
        .semantic_model_overlay()
        .expect("model activation publishes a declaration overlay");
    let tokio_root = overlay.symbols_named("tokio");
    assert_eq!(tokio_root.records.len(), 1, "{tokio_root:#?}");
    let spawn_callable = overlay.callable_for_application(
        SemanticModelCallableKey::new("rust", "tokio", "spawn", false, 1),
        &SemanticModelCallApplication::positional(1),
    );
    assert_eq!(
        spawn_callable.disposition,
        SemanticModelCallableDisposition::Unique,
        "{spawn_callable:#?}"
    );
    let std_spawn_callable = overlay.callable_for_application(
        SemanticModelCallableKey::new("rust", "std.thread", "spawn", false, 1),
        &SemanticModelCallApplication::positional(1),
    );
    assert_eq!(
        std_spawn_callable.disposition,
        SemanticModelCallableDisposition::Unique,
        "{std_spawn_callable:#?}"
    );
    let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        activation_read,
    );
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "function", "name": "resolved_sender_worker" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "detached_task_transfers" }
        ],
        "result_detail": "full"
    }))
    .expect("detached task transfer query");
    let result = execute_rust_query(&workspace, query);
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert!(
        result.results.iter().any(|item| matches!(
            &item.value,
        CodeQueryResultValue::DetachedTaskTransfer { value }
                if value.role == "capture" && value.timing == "different_task"
        )),
        "the resolver-proven task receives its exact moved sender capture: {result:#?}"
    );

    let tokio_query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "function", "name": "tokio_sender_worker" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "detached_task_transfers" }
        ]
    }))
    .expect("Tokio detached task transfer query");
    let tokio = execute_rust_query(&workspace, tokio_query);
    assert_eq!(
        tokio.completion(),
        CodeQueryCompletion::Complete,
        "{tokio:#?}"
    );
    assert!(
        tokio.results.iter().any(|item| matches!(
            &item.value,
            CodeQueryResultValue::DetachedTaskTransfer { value }
                if value.role == "capture"
                    && value.timing == "different_task"
                    && value.proof == "unknown"
                    && value.coverage == "open"
                    && value.reason == Some("object_set_open")
                    && value.object_id.is_none()
        )),
        "the resolved Tokio TaskSpawn contract retains its captured value and open object-set boundary: {tokio:#?}"
    );

    let unresolved_tokio_query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "function", "name": "unresolved_tokio_spawn_blocking_worker" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "detached_task_transfers" }
        ]
    }))
    .expect("unmodeled Tokio detached task query");
    let unresolved_tokio = execute_rust_query(&workspace, unresolved_tokio_query);
    assert!(
        matches!(
            unresolved_tokio.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "an unmodeled Tokio spawn target remains incomplete: {unresolved_tokio:#?}"
    );
    assert!(unresolved_tokio.results.is_empty(), "{unresolved_tokio:#?}");
    assert!(
        unresolved_tokio.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::SemanticAnalysisPartial
        }),
        "the unmodeled Tokio target retains a typed gap: {unresolved_tokio:#?}"
    );

    let process_query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "function", "name": "process_control" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "detached_task_transfers" }
        ]
    }))
    .expect("process control transfer query");
    let process = execute_rust_query(&workspace, process_query);
    assert!(
        process.results.is_empty(),
        "Command::spawn stays outside the task-transfer model: {process:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "73e64410abdd: authored procedure callees ignored depth and falsely reported not_reached"
)]
fn procedure_callees_follow_only_invoked_callback_formals() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"callback_edges\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            r#"struct Owner;
impl Owner { fn close(&self, _id: u64) {} }
struct Span { id: u64, owner: Owner }

fn invoke<F: FnOnce(&Owner)>(callback: F) { callback(&Owner); }
fn store<F>(callback: F) { let _stored = callback; }

pub fn root(span: &Span) {
    invoke(|ambient| ambient.close(span.id));
    store(|| span.owner.close(span.id));
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(callees :depth 3 (procedure-of (language rust (function :name \"root\"))))",
    )
    .expect("authored procedure-scoped callback traversal query");

    let result = execute_rust_query(&workspace, query);
    assert_eq!(result.depth_bound_status, Some(DepthBoundStatus::Unknown));
    let closures = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Procedure { value } if value.procedure_kind == "closure" => {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        closures.len(),
        1,
        "only the invoked callback is a callee: {result:#?}"
    );
}

#[test]
fn procedure_effects_keep_anonymous_closure_scope() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"m111_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            r#"pub mod helpers;

pub fn configure_bad() {
    let mut command = Command;
    command.pre_exec(|| helpers::unsafe_child_operation());
}

pub fn configure_good() {
    helpers::unsafe_child_operation();
    let mut command = Command;
    command.pre_exec(|| helpers::signal_safe_call());
}

struct Command;
impl CommandExt for Command {}
trait CommandExt {
    fn pre_exec<F>(&mut self, _callback: F) {}
}
"#,
        )
        .file(
            "src/helpers.rs",
            "pub fn unsafe_child_operation() {}\npub fn signal_safe_call() {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let activation_read = activate_rust_pack(
        &workspace,
        r#"{
          "schema_version": 2,
          "pack_id": "test.rust-async-signal",
          "version": "0.1.0",
          "producer": { "name": "fixture", "version": "1.0.0" },
          "language": "rust",
          "ecosystem": "cargo",
          "compatibility": { "bifrost": ">=0.8.0, <1.0.0", "toolchains": [] },
          "provenance": { "source": "test fixture", "revision": "fixture" },
          "license": "Apache-2.0",
          "completeness": "complete",
          "safety": { "generated_code_only": false, "review_required": false },
          "shards": [{
            "id": "helper-effects",
            "activation": [{}],
            "payload": { "kind": "procedure_summaries", "summaries": [{
              "id": "unsafe-child-operation",
              "target": {
                "path": "src/helpers.rs",
                "symbol": "m111_probe.helpers.unsafe_child_operation",
                "has_receiver": false,
                "parameter_count": 0
              },
              "completeness": "complete",
              "transfers": [],
              "declared_effects": [{
                "id": "bifrost.async_signal_unsafe",
                "timing": "immediate",
                "certainty": "definite"
              }]
            }] }
          }]
        }"#,
        "test:rust-async-signal",
    );
    let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        activation_read,
    );

    let run = |callee: &str| {
        let query = CodeQuery::from_json(&json!({
            "languages": ["rust"],
            "match": {
                "kind": "call",
                "callee": { "name": callee }
            },
            "inside": {
                "kind": "call",
                "callee": { "name": "pre_exec" }
            },
            "steps": [
                { "op": "procedure_of" },
                { "op": "procedure_effects" }
            ],
            "result_detail": "full"
        }))
        .expect("closure-scoped procedure effect query");
        execute_rust_query(&workspace, query)
    };
    let bad = run("unsafe_child_operation");
    assert_eq!(bad.completion(), CodeQueryCompletion::Complete, "{bad:#?}");
    assert!(
        bad.results.iter().any(|item| matches!(
            &item.value,
            CodeQueryResultValue::ProcedureEffect { value }
                if value.effect_id.as_deref() == Some("bifrost.async_signal_unsafe")
                    && value.derivation == "declared"
        )),
        "the bad callback retains its declared unsafe effect: {bad:#?}"
    );

    let good = run("signal_safe_call");
    assert_eq!(
        good.completion(),
        CodeQueryCompletion::Complete,
        "{good:#?}"
    );
    assert!(
        good.results.iter().all(|item| !matches!(
            &item.value,
            CodeQueryResultValue::ProcedureEffect { value }
                if value.effect_id.as_deref() == Some("bifrost.async_signal_unsafe")
        )),
        "the unsafe helper before the callback stays outside its exact procedure: {good:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13611: Open summary reads allowed modeled detached task transfers"
)]
fn detached_task_transfers_refuse_open_models_and_recover() {
    use crate::analyzer::semantic_model::{
        ProcedureSummaryMemberKey, SemanticModelMatchDisposition,
    };
    use crate::structural::search::results::{DiagnosticExecutionCause, Incompleteness};

    let project = InlineTestProject::new()
        .file("Cargo.toml", "[package]\nname = \"open_task_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ntokio = \"1\"\n")
        .file("src/lib.rs", r#"pub struct Sender;
impl Sender { fn send(&self) {} }
pub fn worker(sender: Sender, other: Sender) {
    std::thread::spawn(move || sender.send());
    tokio::spawn(async move { other.send(); });
}
"#)
        // Rust spawn APIs are modeled ordinary calls; Go's exact `go` syntax
        // supplies an independent real intrinsic detached-transfer control.
        .file("go.mod", "module example.com/intrinsic\n\ngo 1.24\n")
        .file("worker.go", "package intrinsic\nfunc worker() { value := 1; go func(x int) {}(value) }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let snapshot = activate_rust_pack(&workspace, TASK_SPAWN_TEST_MODEL, "test:open-task-spawn")
        .snapshot()
        .unwrap()
        .clone();
    // Keep exact declarations and std's positive model control, but remove
    // Tokio's summary. Its Open empty read must not prove no transfer. The
    // Rust producer's std-only identity fallback rejects an open std census,
    // which is a separate provider boundary rather than this RQL consumer.
    let mut missing_tokio: serde_json::Value = serde_json::from_str(TASK_SPAWN_TEST_MODEL).unwrap();
    missing_tokio["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap()
        .retain(|summary| summary["id"] != "tokio-spawn-task");
    let empty = activate_rust_pack(
        &workspace,
        &missing_tokio.to_string(),
        "test:open-empty-task-spawn",
    )
    .snapshot()
    .unwrap()
    .clone();
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust", "go"],
        "match": {"kind": "function", "name": "worker"},
        "steps": [{"op": "procedure_of"}, {"op": "detached_task_transfers"}],
        "result_detail": "full"
    }))
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let run = |selected| {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(selected),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        execute_workspace(&workspace, &flow, &query)
    };
    let closed = run(snapshot.clone());
    assert_eq!(
        closed.completion(),
        CodeQueryCompletion::Complete,
        "{closed:#?}"
    );
    let transfer_ids = |result: &CodeQueryResult| {
        result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::DetachedTaskTransfer { value } => {
                    Some((value.language, value.id.clone()))
                }
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let closed_ids = transfer_ids(&closed);
    let (captures, intrinsic): (std::collections::BTreeSet<_>, std::collections::BTreeSet<_>) =
        closed_ids
            .iter()
            .cloned()
            .partition(|(language, _)| *language == "rust");
    assert!(
        !captures.is_empty(),
        "reviewed models add moved captures: {closed:#?}"
    );
    assert!(
        !intrinsic.is_empty(),
        "real Go calls retain intrinsic transfers: {closed:#?}"
    );

    for (selected, open, retained) in [
        (
            snapshot.clone(),
            FamilyOpen::jvm("test summary read failed"),
            true,
        ),
        (
            empty.clone(),
            FamilyOpen::jvm("test empty summary read failed"),
            false,
        ),
        (snapshot.clone(), FamilyOpen::jvm_cancelled(), true),
    ] {
        let reader = Arc::new(FailedQuestion {
            statement: statements::SUMMARY_MEMBER,
            open,
            calls: AtomicUsize::new(0),
            questions: std::sync::Mutex::new(Vec::new()),
        });
        let failing = selected.test_with_question_reader(reader.clone());
        let candidates =
            failing
                .active_models()
                .procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
                    "rust", "tokio", "spawn", false, 1,
                ));
        assert!(
            matches!(
                candidates.disposition,
                SemanticModelMatchDisposition::Open(_)
            ),
            "failed reads={}, questions={:?}; {candidates:#?}",
            reader.calls.load(Ordering::Relaxed),
            reader.questions.lock().unwrap()
        );
        assert_eq!(!candidates.records.is_empty(), retained, "{candidates:#?}");
        let result = run(failing);
        if open.is_cancellation() {
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Cancelled,
                "{result:#?}"
            );
        } else {
            assert!(
                matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
                "{result:#?}"
            );
        }
        assert_eq!(
            transfer_ids(&result),
            intrinsic,
            "Open refuses Rust model rows and preserves intrinsic Go transfers: {result:#?}"
        );
        let cause = if open.is_cancellation() {
            DiagnosticExecutionCause::Cancelled
        } else {
            DiagnosticExecutionCause::Provider
        };
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.code()
                    == if open.is_cancellation() {
                        CodeQueryDiagnosticCode::Cancelled
                    } else {
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    }
                    && diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete
                    && diagnostic.incompleteness() == Incompleteness::Operational(cause)
            }),
            "the existing consumer must preserve typed operational incompleteness: {result:#?}"
        );
        assert!(
            reader.calls.load(Ordering::Relaxed) > 1,
            "both the boundary probe and real consumer must execute the failing question"
        );
        // Same workspace and flow cache; a fresh healthy request cannot reuse
        // an Open answer or retain the prior request's diagnostic.
        let recovered = run(snapshot.clone());
        assert_eq!(
            recovered.completion(),
            CodeQueryCompletion::Complete,
            "{recovered:#?}"
        );
        assert_eq!(transfer_ids(&recovered), closed_ids, "{recovered:#?}");
        assert!(
            !recovered.diagnostics.iter().any(|diagnostic| {
                matches!(diagnostic.incompleteness(), Incompleteness::Operational(_))
            }),
            "{recovered:#?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17890: external selectors silently excluded modeled overload families"
)]
fn external_callee_selector_attests_overload_families() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"family_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nsevenz_rust2 = \"0.1\"\n")
        .file("src/lib.rs", "use sevenz_rust2::decompress_file as extract; fn local(x: i32) {} pub fn run() { extract(1, 2); local(1); std::mem::drop(1); }\n")
        .build();
    for (complete, model_complete) in [(true, true), (false, true), (false, false)] {
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let member = |id: &str| {
            json!({
                "id": id, "owner": "mem", "name": "decompress_file", "member_kind": "function",
                "visibility": "public", "is_static": true, "callable_family_complete": model_complete,
                "signature": {"parameters": [{"name": "path", "type": {"kind": "named", "name": "str"}}, {"name": "dest", "type": {"kind": "named", "name": "str"}}]},
                "locator": {"kind": "artifact", "path": "sevenz/src/lib.rs", "symbol": "sevenz_rust2.decompress_file"}
            })
        };
        let model = json!({
            "schema_version": 2, "pack_id": "test.drop-family", "version": "0.1.0",
            "producer": {"name": "fixture", "version": "1.0.0"}, "language": "rust", "ecosystem": "cargo",
            "compatibility": {"bifrost": ">=0.8.0, <1.0.0", "toolchains": []},
            "provenance": {"source": "test fixture", "revision": "fixture"}, "license": "Apache-2.0",
            "completeness": if model_complete {"complete"} else {"partial"},
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "family", "activation": [{}], "payload": {"kind": "declaration_facts",
                "types": [{"id": "mem", "name": "sevenz_rust2", "type_kind": "module", "visibility": "public",
                    "locator": {"kind": "artifact", "path": "sevenz/src/lib.rs", "symbol": "sevenz_rust2"}}],
                "members": [member("drop.one"), member("drop.two")], "relations": []}}]
        });
        let activation = activate_rust_pack(&workspace, &model.to_string(), "test:drop-family");
        let snapshot = activation.snapshot().unwrap();
        let overlay = snapshot.semantic_model_overlay().unwrap();
        let records = overlay.symbols_named_for("decompress_file", "rust").records;
        let record = records
            .iter()
            .find(|record| record.id == "drop.one")
            .unwrap();
        let family = if complete {
            overlay.callable_family_id_for_symbol(record)
        } else {
            overlay.callable_possible_family_id_for_symbol(record)
        }
        .expect("family identity");
        let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            activation,
        );
        let query = CodeQuery::from_sexp(r#"(exact-external-callee :resolves-to "sevenz_rust2.decompress_file" (call-shape (language rust (call :callee (name "extract")))))"#).unwrap();
        let mut wire = query.to_canonical_json();
        let key = if complete {
            "active_semantic_model"
        } else {
            "possible_semantic_model"
        };
        wire["steps"].as_array_mut().unwrap().last_mut().unwrap()["resolves_to"] =
            json!({(key): family, "callable_name": "decompress_file"});
        let query = CodeQuery::from_json(&wire).unwrap();
        let result = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
        .result;
        assert_eq!(
            result.results.len(),
            usize::from(model_complete),
            "complete={complete}, model_complete={model_complete}: {result:#?}"
        );
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{result:#?}"
        );
        if !complete && model_complete {
            // A possible family must not taint a call proven to target a
            // workspace function or a different exact external function.
            for callee in ["local", "drop"] {
                let source = format!(
                    r#"(exact-external-callee :resolves-to "sevenz_rust2.decompress_file" (call-shape (language rust (call :callee (name "{callee}")))))"#
                );
                let query = CodeQuery::from_sexp(&source).unwrap();
                let mut other_wire = query.to_canonical_json();
                other_wire["steps"]
                    .as_array_mut()
                    .unwrap()
                    .last_mut()
                    .unwrap()["resolves_to"] =
                    wire["steps"].as_array().unwrap().last().unwrap()["resolves_to"].clone();
                let query = CodeQuery::from_json(&other_wire).unwrap();
                let other = execute_code_query_detailed_eager_index_workspace(
                    &workspace,
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    &query,
                    CodeQueryExecutionLimits::default(),
                    None,
                )
                .result;
                assert!(other.results.is_empty(), "{callee}: {other:#?}");
                assert!(
                    matches!(other.completion(), CodeQueryCompletion::Complete),
                    "{callee}: {other:#?}"
                );
            }
        }
        if complete {
            wire["steps"].as_array_mut().unwrap().last_mut().unwrap()["resolves_to"] = json!({"active_semantic_model": "missing-family", "callable_name": "decompress_file"});
            let missing = CodeQuery::from_json(&wire).unwrap();
            let missing = execute_code_query_detailed_eager_index_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &missing,
                CodeQueryExecutionLimits::default(),
                None,
            )
            .result;
            assert!(missing.results.is_empty());
            assert!(
                !matches!(missing.completion(), CodeQueryCompletion::Complete),
                "{missing:#?}"
            );
        }
    }

    // A module sharing a function's qualified spelling is not a callable.
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut model: serde_json::Value = serde_json::from_str(TASK_SPAWN_TEST_MODEL).unwrap();
    model["shards"][0]["payload"]["types"].as_array_mut().unwrap().push(json!({
        "id": "non-callable-shadow", "name": "tokio.spawn", "type_kind": "module", "visibility": "public",
        "locator": {"kind": "artifact", "path": "tokio/src/shadow.rs", "symbol": "tokio.spawn"}
    }));
    let activation = activate_rust_pack(&workspace, &model.to_string(), "test:non-callable-shadow");
    let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        activation,
    );
    let overlay_read = workspace.analyzer().semantic_model_overlay_read();
    let overlay = overlay_read.published().expect("active model overlay");
    assert_eq!(
        overlay
            .symbols_with_id_for("non-callable-shadow", "rust")
            .records
            .len(),
        1
    );
    assert!(
        overlay
            .symbols_named_for("tokio.spawn", "rust")
            .records
            .iter()
            .any(|symbol| symbol.id == "tokio.spawn.callable")
    );
    let target = crate::query::CallIdentity::Stable("non-callable-shadow".into());
    let names = super::super::call_shape::exact_external_callee_target_names(
        workspace.analyzer(),
        &target,
        Language::Rust,
        None,
    );
    assert!(
        names.is_empty(),
        "a module cannot supply a callable name: {names:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22121: task spawn formal bindings used written argument ordinals"
)]
fn task_spawn_formal_mapping_uses_actual_slots() {
    use crate::analyzer::semantic::{ArgumentDomain, CallArgumentExpansion};
    use crate::analyzer::semantic_model::CompiledSummaryInput;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"formal_slots\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "fn sink(_: i32, _: i32, _: i32, _: i32) {} fn example() { sink(1, 2, 3, 4); }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    ensure_test_semantic_ir(&workspace);
    let mut context =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let outcome = context
        .materialized_outcome(&project.file("src/lib.rs"))
        .unwrap();
    let artifact = outcome.available_value().unwrap();
    let proc = artifact
        .procedures()
        .iter()
        .find(|p| {
            p.locator()
                .declaration()
                .segments()
                .last()
                .and_then(|part| part.name())
                == Some("example")
        })
        .unwrap();
    let handle = artifact.procedure_handle(proc.id()).unwrap();
    let site = &proc.call_sites()[0];
    let bind =
        |site: &crate::analyzer::semantic::SemanticCallSite, ordinal, mapping: Option<&[u32]>| {
            super::super::locks::resolve_modeled_summary_input(
                &handle,
                site,
                false,
                &CompiledSummaryInput::Parameter {
                    ordinal,
                    path: None,
                },
                mapping,
            )
            .map(|pair| pair.0)
        };
    assert_eq!(bind(site, 0, Some(&[1, 0])), Some(site.arguments[1].value));
    assert_eq!(bind(site, 1, Some(&[1, 0])), Some(site.arguments[0].value));
    assert_eq!(bind(site, 1, Some(&[1])), Some(site.arguments[0].value));
    assert_eq!(bind(site, 0, Some(&[1])), None);
    assert_eq!(
        bind(site, 2, Some(&[0, 1, 1, 2])),
        Some(site.arguments[3].value)
    );
    assert_eq!(bind(site, 1, Some(&[0, 1, 1, 2])), None);
    assert_eq!(bind(site, 1, Some(&[0, 1, 1])), None);
    let mut named = site.clone();
    named.arguments[0].keyword = Some("x".into());
    assert_eq!(bind(&named, 0, None), None);
    named.arguments[0].keyword = None;
    named.arguments[0].expansion = CallArgumentExpansion::Spread(ArgumentDomain::Positional);
    assert_eq!(bind(&named, 0, None), None);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22121: structured task spawn formals were bound by written ordinal"
)]
fn task_spawn_structured_formal_real_rust() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"spawn_formal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn launch() { let x = String::new(); std::thread::spawn(move || drop(x)); }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut model: serde_json::Value = serde_json::from_str(TASK_SPAWN_TEST_MODEL).unwrap();
    model["schema_version"] = json!(11);
    model["compatibility"]
        .as_object_mut()
        .unwrap()
        .remove("bifrost");
    model["shards"][1]["payload"]["summaries"][1]["target"]["formals"] =
        json!([{ "name": "callable" }]);
    let activation = activate_rust_pack(&workspace, &model.to_string(), "test:spawn-formal");
    let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        activation,
    );
    let query = CodeQuery::from_json(&json!({"languages":["rust"],"match":{"kind":"function","name":"launch"},"steps":[{"op":"procedure_of"},{"op":"detached_task_transfers"}]})).unwrap();
    let result = execute_rust_query(&workspace, query);
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert!(result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::DetachedTaskTransfer { value } if value.role == "capture")), "{result:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22121: receiver-bearing task inputs skipped UFCS receiver shifting"
)]
fn task_spawn_formal_mapping_handles_ufcs_receiver() {
    use crate::analyzer::semantic_model::CompiledSummaryInput;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"ufcs_slots\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "struct T; impl T { fn spawn(&self, _: i32) {} } fn launch(t: &T) { T::spawn(t, 5); }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    ensure_test_semantic_ir(&workspace);
    let mut context =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let outcome = context
        .materialized_outcome(&project.file("src/lib.rs"))
        .unwrap();
    let artifact = outcome.available_value().unwrap();
    let proc = artifact
        .procedures()
        .iter()
        .find(|p| {
            p.locator()
                .declaration()
                .segments()
                .last()
                .and_then(|part| part.name())
                == Some("launch")
        })
        .unwrap();
    let handle = artifact.procedure_handle(proc.id()).unwrap();
    let site = &proc.call_sites()[0];
    let bind = |input: CompiledSummaryInput| {
        super::super::locks::resolve_modeled_summary_input(&handle, site, true, &input, Some(&[0]))
            .map(|pair| pair.0)
    };
    assert_eq!(
        bind(CompiledSummaryInput::Receiver { path: None }),
        Some(site.arguments[0].value)
    );
    assert_eq!(
        bind(CompiledSummaryInput::Parameter {
            ordinal: 0,
            path: None
        }),
        Some(site.arguments[1].value)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22121: missing receiver conventions must not consume an ordinary argument"
)]
fn task_spawn_formal_mapping_without_receiver_convention_is_unbound() {
    use crate::analyzer::semantic_model::CompiledSummaryInput;
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def launch():\n    sink(1)\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    ensure_test_semantic_ir(&workspace);
    let mut context =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let outcome = context
        .materialized_outcome(&project.file("main.py"))
        .unwrap();
    let artifact = outcome.available_value().unwrap();
    let proc = artifact
        .procedures()
        .iter()
        .find(|p| {
            p.locator()
                .declaration()
                .segments()
                .last()
                .and_then(|part| part.name())
                == Some("launch")
        })
        .unwrap();
    let handle = artifact.procedure_handle(proc.id()).unwrap();
    let site = &proc.call_sites()[0];
    assert_eq!(
        super::super::locks::resolve_modeled_summary_input(
            &handle,
            site,
            true,
            &CompiledSummaryInput::Parameter {
                ordinal: 0,
                path: None
            },
            Some(&[0])
        ),
        None
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22121: target-aware task summaries must preserve their argument mapping"
)]
fn task_spawn_target_match_replays_keyword_mapping() {
    use crate::analyzer::semantic::{ArgumentDomain, CallArgumentExpansion, SemanticLanguage};
    use crate::analyzer::semantic_model::{CompiledSummaryInput, ProcedureSummaryApplicability};
    use crate::analyzer::store::active_models::UnmaterializedExternalTarget;
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "main.py",
            "def launch(worker):\n    spawn(worker, worker, worker, worker)\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let source = json!({
        "schema_version": 14, "pack_id": "test.task-mapping", "version": "0.1.0",
        "producer": {"name":"fixture","version":"1.0.0"}, "language":"python", "ecosystem":"python",
        "compatibility": {"toolchains": []}, "provenance": {"source":"test", "revision":"fixture"},
        "license":"Apache-2.0", "completeness":"complete", "safety":{"generated_code_only":false,"review_required":false},
        "shards":[{"id":"summaries","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":[{
            "id":"spawn","target":{"path":"fixture.py","symbol":"example.spawn","has_receiver":false,"parameter_count":2,"formals":[{"name":"a","optional":true},{"name":"worker"}]},
            "completeness":"complete","transfers":[],"concurrency_effects":[{"kind":"task_spawn","callable":{"kind":"parameter","ordinal":1}}]
        }]}}]
    });
    let pack = compile_source(
        SourceFormat::Json,
        source.to_string().as_bytes(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:task-mapping".into(),
            },
        )
        .unwrap();
    let evidence = SemanticModelActivationEvidence {
        authored_block: None,
        language: "python".into(),
        ecosystem: "python".into(),
        package: None,
        module: None,
        toolchain: None,
        target: None,
        configuration: None,
        production_input_digest: None,
        verified_raw_artifacts: Vec::new(),
    };
    let (activation, read) = acquire_active_semantic_models_with_read(workspace.analyzer(), &catalog, None, &SemanticModelActivationRequest {
        release_selection: Default::default(), host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(), approximate_standard_libraries:Vec::new(), bifrost_version:Version::parse(env!("CARGO_PKG_VERSION")).unwrap(), evidence:vec![evidence.clone()], controls:Vec::new(), limits:SemanticModelRuntimeLimits::default()
    }, &CancellationToken::default());
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "{activation:#?}"
    );
    let active = SemanticModelInput::Activation(read);
    ensure_test_semantic_ir(&workspace);
    let mut context =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let outcome = context
        .materialized_outcome(&project.file("main.py"))
        .unwrap();
    let artifact = outcome.available_value().unwrap();
    let proc = artifact
        .procedures()
        .iter()
        .find(|p| {
            p.locator()
                .declaration()
                .segments()
                .last()
                .and_then(|part| part.name())
                == Some("launch")
        })
        .unwrap();
    let handle = artifact.procedure_handle(proc.id()).unwrap();
    let mut site = proc.call_sites()[0].clone();
    let full_site = site.clone();
    site.arguments = site.arguments[..1].to_vec().into_boxed_slice();
    site.arguments[0].keyword = Some("worker".into());
    site.arguments[0].expansion = CallArgumentExpansion::Direct(ArgumentDomain::Keyword);
    let target = UnmaterializedExternalTarget::new_modeled(
        "example",
        "spawn",
        SemanticLanguage::Standard(Language::Python),
        1,
        false,
    )
    .unwrap()
    .with_python_formal_shape_for_test(evidence.clone(), 2, 0)
    .with_call_arguments(&site.arguments);
    let matched = active
        .snapshot()
        .unwrap()
        .active_models()
        .procedure_summaries_for_external_target(&target);
    assert_eq!(
        matched.applicability,
        ProcedureSummaryApplicability::Complete,
        "{matched:#?}"
    );
    let selected = matched.records.first().expect("selected task summary");
    assert_eq!(selected.actual_to_formal.as_deref(), Some([1].as_slice()));
    assert_eq!(
        super::super::locks::resolve_modeled_summary_input(
            &handle,
            &site,
            false,
            &CompiledSummaryInput::Parameter {
                ordinal: 1,
                path: None
            },
            selected.actual_to_formal.as_deref()
        )
        .map(|v| v.0),
        Some(site.arguments[0].value)
    );
    let mut reordered = full_site.clone();
    reordered.arguments = reordered.arguments[..2].to_vec().into_boxed_slice();
    reordered.arguments[0].keyword = Some("worker".into());
    reordered.arguments[1].keyword = Some("a".into());
    for arg in &mut reordered.arguments {
        arg.expansion = CallArgumentExpansion::Direct(ArgumentDomain::Keyword);
    }
    let target = UnmaterializedExternalTarget::new_modeled(
        "example",
        "spawn",
        SemanticLanguage::Standard(Language::Python),
        2,
        false,
    )
    .unwrap()
    .with_python_formal_shape_for_test(evidence.clone(), 2, 0)
    .with_call_arguments(&reordered.arguments);
    let rejected = active
        .snapshot()
        .unwrap()
        .active_models()
        .procedure_summaries_for_external_target(&target);
    assert_ne!(
        rejected.applicability,
        ProcedureSummaryApplicability::Complete,
        "{rejected:#?}"
    );
    assert!(rejected.records.is_empty(), "{rejected:#?}");
}
