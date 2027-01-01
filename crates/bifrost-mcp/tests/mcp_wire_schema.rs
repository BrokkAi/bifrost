//! Official MCP wire-schema conformance for the real stdio server.
//!
//! MCP wire-schema conformance (#2319). Each test spawns the real Bifrost MCP
//! stdio binary, records every JSON-RPC message
//! that crosses the pipe in both directions, and validates the whole
//! transcript against the official MCP spec JSON schema checked in under
//! `tests/conformance/schemas/` for the revision that session negotiated.
//!
//! The routing algorithm is the official conformance runner's, derived from
//! the schema's own definition map rather than a hand-maintained method list:
//! a message carrying a `method` is judged by the definition whose
//! `properties.method.const` matches, a response by `<Stem>Result` for the
//! method of the request it answers, an error by the definition whose
//! `properties.error.allOf` pins its code. Client-sent messages are validated
//! too: this test authors them, so a violation there is a bug in this test.

// `tests/common/mod.rs` is shared with the hand-authored suite and re-exports
// more than this binary uses.
#[allow(unused_imports)]
mod common;

use brokk_bifrost_analysis::Language;
use brokk_bifrost_mcp::benchmark_api::MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV;
use common::InlineTestProject;
use common::mcp_server::FUNCTIONAL_TEST_MCP_REQUEST_BUDGET_SECS;
use common::mcp_wire::DrainedStderr;
use jsonschema::Validator;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The stateful revision: negotiated by an `initialize` handshake.
const LEGACY_REVISION: &str = "2025-11-25";
/// The stateless revision: `server/discover` plus per-request `_meta`.
const STATELESS_REVISION: &str = common::mcp_server::STATELESS_REVISION;
const AGENTS_GUIDANCE_URI: &str = "bifrost://agent-guidance/agents.md";

#[test]
fn query_code_results_explain_and_profile_match_their_advertised_schema() {
    let workspace = InlineTestProject::new()
        .file("app.py", "def example():\n    return 1\n")
        .build();
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "core|extended");
    session.initialize(1, json!({}));
    let tools =
        session.round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}}));
    let tools = tools["result"]["tools"].as_array().unwrap();
    let query = tools
        .iter()
        .find(|tool| tool["name"] == "query_code")
        .unwrap();
    let schema = jsonschema::draft202012::new(&query["outputSchema"]).unwrap();
    let continuation = tools
        .iter()
        .find(|tool| tool["name"] == "query_code_diagnostics")
        .unwrap();
    assert!(continuation["outputSchema"].is_object());
    for (index, mode) in ["results", "explain", "profile"].into_iter().enumerate() {
        let mut arguments = json!({"match":{"kind":"callable", "name":"example"}});
        if mode != "results" {
            arguments["execution_mode"] = json!(mode);
        }
        let response = session.round_trip(json!({"jsonrpc":"2.0", "id": index + 3, "method":"tools/call", "params":{"name":"query_code", "arguments":arguments}}));
        let structured = &response["result"]["structuredContent"];
        let violations: Vec<_> = schema
            .iter_errors(structured)
            .map(|e| e.to_string())
            .collect();
        assert!(
            violations.is_empty(),
            "{mode}: {violations:?}; response {response}"
        );
        if mode == "explain" {
            assert!(structured.get("diagnostic_inventory").is_none());
        } else {
            let result = if mode == "profile" {
                assert_eq!(structured["format"], "bifrost_code_query_profile/v3");
                &structured["result"]
            } else {
                structured
            };
            assert_eq!(result["diagnostic_inventory"]["status"], "complete");
            assert!(result["diagnostic_summary"].is_array());
            assert!(result["answer_completion"]["type"].is_string());
        }
    }
    session.finish();
}

#[test]
fn complexity_results_complete_and_degraded_match_their_advertised_schema() {
    let workspace = InlineTestProject::new()
        .file(
            "src/lib.rs",
            "pub fn busy(a: bool, b: bool) -> i32 {\n    if a && b { 1 } else if a { 2 } else { 3 }\n}\n\npub fn flat() -> i32 {\n    1\n}\n",
        )
        .file("notes.txt", "not code\n")
        .build();
    let mut session = WireSession::rooted(LEGACY_REVISION, workspace.root());
    session.initialize(1, json!({}));
    let tools =
        session.round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}}));
    let tools = tools["result"]["tools"].as_array().unwrap();
    let mut id = 3;
    for name in [
        "compute_cognitive_complexity",
        "compute_cyclomatic_complexity",
    ] {
        let output = &tools.iter().find(|tool| tool["name"] == name).unwrap()["outputSchema"];
        assert!(output.is_object(), "{name}");
        for field in ["functions", "summary", "page", "scope", "complete"] {
            assert!(
                output["properties"].get(field).is_some(),
                "{name} {field}: {output}"
            );
        }
        assert!(
            output["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field == "complete"),
            "{name}: complete is always serialized: {output}"
        );
        let schema = jsonschema::draft202012::new(output).unwrap();
        let mut call = |arguments: Value| {
            id += 1;
            let response = session.round_trip(json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{"name":name, "arguments":arguments}}));
            assert_eq!(response["result"]["isError"], false, "{name}: {response}");
            let structured = response["result"]["structuredContent"].clone();
            let violations: Vec<_> = schema
                .iter_errors(&structured)
                .map(|e| e.to_string())
                .collect();
            assert!(
                violations.is_empty(),
                "{name}: {violations:?}; {structured}"
            );
            structured
        };

        // Complete, with rows, a summary and a further page.
        let complete = call(json!({"include_all": true, "limit": 1}));
        assert_eq!(complete["complete"], true, "{name}: {complete}");
        assert_eq!(complete["functions"].as_array().unwrap().len(), 1);
        assert_eq!(complete["summary"]["functions_analyzed"], 2, "{complete}");
        assert_eq!(complete["page"]["next_offset"], 1, "{complete}");

        // Degraded: a selector that names nothing, and a named file that is
        // not code.
        let degraded = call(json!({
            "file_paths": ["src/lib.rs", "missing.rs", "notes.txt"],
            "include_all": true
        }));
        assert_eq!(degraded["complete"], false, "{name}: {degraded}");
        assert_eq!(
            degraded["incomplete_reason"], "source_unavailable",
            "{degraded}"
        );
        assert_eq!(
            degraded["scope"]["unmatched_paths"],
            json!(["missing.rs"]),
            "{degraded}"
        );
        assert_eq!(
            degraded["skipped_files"],
            json!([{"path": "notes.txt", "reason": "unsupported_language"}]),
            "{degraded}"
        );
        assert_eq!(degraded["functions"].as_array().unwrap().len(), 2);
    }
    session.finish();
}

#[test]
fn query_code_contract_case_state_facts_match_their_schema_and_text() {
    let source = "pub struct Report { pub done: bool, pub ok: bool }\n\
        pub struct Tracker { pub uncertain: bool, pub note: &'static str }\n\
        impl Tracker {\n\
            pub fn check(&mut self, report: &Report) -> bool {\n\
                if report.done { return report.ok; }\n\
                self.uncertain = {\n\
                    true\n\
                };\n\
                self.note = \"a\u{2028}b\";\n\
                true\n\
            }\n\
        }\n\
        pub struct Wide { pub f0: bool, pub f1: bool, pub f2: bool, pub f3: bool, pub f4: bool, pub f5: bool, pub f6: bool, pub f7: bool, pub f8: bool, pub f9: bool, pub f10: bool, pub f11: bool, pub f12: bool, pub f13: bool, pub f14: bool, pub f15: bool, pub f16: bool, pub f17: bool, pub f18: bool, pub f19: bool, pub f20: bool, pub f21: bool, pub f22: bool, pub f23: bool, pub f24: bool, pub f25: bool, pub f26: bool, pub f27: bool, pub f28: bool, pub f29: bool, pub f30: bool, pub f31: bool, pub f32: bool }\n\
        impl Wide {\n\
            pub fn write_wide(&mut self) -> bool { self.f0 = true; self.f1 = true; self.f2 = true; self.f3 = true; self.f4 = true; self.f5 = true; self.f6 = true; self.f7 = true; self.f8 = true; self.f9 = true; self.f10 = true; self.f11 = true; self.f12 = true; self.f13 = true; self.f14 = true; self.f15 = true; self.f16 = true; self.f17 = true; self.f18 = true; self.f19 = true; self.f20 = true; self.f21 = true; self.f22 = true; self.f23 = true; self.f24 = true; self.f25 = true; self.f26 = true; self.f27 = true; self.f28 = true; self.f29 = true; self.f30 = true; self.f31 = true; self.f32 = true; true }\n\
        }\n";
    let workspace = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"mcp_contract\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "core|extended");
    session.initialize(1, json!({}));
    let tools =
        session.round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}}));
    let query = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "query_code")
        .unwrap();
    let schema = jsonschema::draft202012::new(&query["outputSchema"]).unwrap();
    let response = session.round_trip(json!({"jsonrpc":"2.0", "id":3, "method":"tools/call", "params":{"name":"query_code", "arguments":{
        "match":{"kind":"method", "name":"check"},
        "steps":[{"op":"procedure_of"}, {"op":"contract_cases", "kind":"all", "depth":0}]
    }}}));
    assert_eq!(response["result"]["isError"], false, "{response}");
    let structured = &response["result"]["structuredContent"];
    let violations: Vec<_> = schema
        .iter_errors(structured)
        .map(|e| e.to_string())
        .collect();
    assert!(violations.is_empty(), "{violations:?}; response {response}");
    let rows = structured["results"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{response}");
    let case = |label: &str| {
        rows.iter()
            .find(|row| row["outcome"]["written"] == label)
            .unwrap_or_else(|| panic!("{label}: {response}"))
    };
    // The outcome operand `report.ok` is a dependency; the branch condition is
    // a guard, not a dependency.
    let returned = case("report.ok");
    assert_eq!(returned["writes"], json!([]), "{response}");
    assert_eq!(
        returned["dependencies"],
        json!([{
            "role": "outcome",
            "place": {"port": {"kind": "formal", "index": 0}, "path": ["ok"]},
            "site": returned["dependencies"][0]["site"],
            "via": 0
        }]),
        "{response}"
    );
    let written = case("true");
    assert_eq!(written["dependencies"], json!([]), "{response}");
    assert_eq!(written["writes"][0]["occurrence"], "must", "{response}");
    assert_eq!(written["writes"][0]["operator"], "=", "{response}");
    assert_eq!(
        written["writes"][0]["place"],
        json!({"port": {"kind": "receiver"}, "path": ["uncertain"]}),
        "{response}"
    );
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("reads: param0.ok"), "{text}");
    // The written value spans lines; the text keeps its line breaks escaped on
    // one line, and the structured value keeps them.
    assert!(text.contains("writes: self.uncertain = {\\n"), "{text}");
    // The Unicode line separator is escaped too, so it cannot break the line.
    assert!(!text.contains('\u{2028}'), "{text}");
    assert!(text.contains("\\u{2028}"), "{text}");
    assert!(
        text.lines().all(|line| line.trim() != "true"),
        "a written value leaked a raw line break: {text}"
    );
    assert!(
        written["writes"][0]["value"]
            .as_str()
            .unwrap()
            .contains('\n'),
        "{response}"
    );
    // Neither list is cut, so no flag is on the wire.
    assert!(
        returned.get("dependencies_truncated").is_none(),
        "{response}"
    );
    assert!(written.get("writes_truncated").is_none(), "{response}");
    assert!(!text.contains("(+more)"), "{text}");
    // A 33rd distinct write is flagged, validated against the schema, and shown.
    let wide = session.round_trip(json!({"jsonrpc":"2.0", "id":4, "method":"tools/call", "params":{"name":"query_code", "arguments":{
        "match":{"kind":"method", "name":"write_wide"},
        "steps":[{"op":"procedure_of"}, {"op":"contract_cases", "kind":"all", "depth":0}]
    }}}));
    let structured = &wide["result"]["structuredContent"];
    let violations: Vec<_> = schema
        .iter_errors(structured)
        .map(|e| e.to_string())
        .collect();
    assert!(violations.is_empty(), "{violations:?}; response {wide}");
    let truncated = &structured["results"][0];
    assert_eq!(truncated["writes_truncated"], true, "{wide}");
    assert_eq!(truncated["writes"].as_array().unwrap().len(), 32, "{wide}");
    assert!(
        wide["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("(+more)"),
        "{wide}"
    );
    session.finish();
}

#[test]
fn query_code_compact_and_full_provenance_on_wire() {
    let workspace = InlineTestProject::new()
        .file("app.py", "def example():\n    return 1\n")
        .file("full.json", r#"{"match":{"kind":"callable","name":"example"},"steps":[{"op":"enclosing_decl"}],"result_detail":"full"}"#)
        .build();
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "core|extended");
    session.initialize(1, json!({}));
    for (id, mode, profile) in [
        (2, "compact", false),
        (3, "full", false),
        (4, "compact", true),
        (5, "full", true),
    ] {
        let mut args = json!({"match":{"kind":"callable", "name":"example"}, "steps":[{"op":"enclosing_decl"}]});
        if mode == "full" {
            args["result_detail"] = json!("full");
        }
        if profile {
            args["execution_mode"] = json!("profile");
        }
        let response = session.round_trip(json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{"name":"query_code", "arguments":args}}));
        assert_eq!(response["result"]["isError"], false, "{response}");
        let structured = &response["result"]["structuredContent"];
        let result = if profile {
            &structured["result"]
        } else {
            structured
        };
        let rows = result["results"].as_array().unwrap();
        assert!(!rows.is_empty(), "{response}");
        if mode == "full" {
            assert!(
                rows.iter()
                    .any(|row| row["provenance"].as_array().is_some_and(|p| !p.is_empty())),
                "{response}"
            );
        } else {
            assert!(rows.iter().all(|row| row.get("provenance").is_none()));
            assert!(
                response["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("provenance: 1 path"),
                "{response}"
            );
        }
    }
    // Join pairs nest whole result items; compact strips their operands too.
    let operand =
        json!({"match":{"kind":"callable", "name":"example"}, "steps":[{"op":"enclosing_decl"}]});
    for (id, full) in [(7, false), (8, true)] {
        let mut args =
            json!({"join":{"kind":"inner", "on":["id", "id"], "left":operand, "right":operand}});
        if full {
            args["result_detail"] = json!("full");
        }
        let response = session.round_trip(json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{"name":"query_code", "arguments":args}}));
        assert_eq!(response["result"]["isError"], false, "{response}");
        let rows = response["result"]["structuredContent"]["results"]
            .as_array()
            .unwrap();
        assert!(!rows.is_empty(), "{response}");
        for row in rows {
            assert_eq!(row["result_type"], "pair", "{response}");
            for side in ["left", "right"] {
                let provenance = row[side].get("provenance");
                if full {
                    assert!(
                        provenance
                            .and_then(Value::as_array)
                            .is_some_and(|p| !p.is_empty()),
                        "{response}"
                    );
                } else {
                    assert!(provenance.is_none(), "{response}");
                }
            }
        }
    }
    let response = session.round_trip(json!({"jsonrpc":"2.0", "id":6, "method":"tools/call", "params":{"name":"query_code", "arguments":{"query_file":"full.json"}}}));
    let rows = response["result"]["structuredContent"]["results"]
        .as_array()
        .unwrap();
    assert!(
        rows.iter()
            .any(|row| row["provenance"].as_array().is_some_and(|p| !p.is_empty())),
        "{response}"
    );
    session.finish();
}

#[test]
fn query_code_compact_preserves_provenance_truncation() {
    let calls = "    target();\n".repeat(20);
    let source = format!("pub fn target() {{}}\npub fn caller() {{\n{calls}}}\n");
    let workspace = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"mcp_provenance\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "core|extended");
    session.initialize(1, json!({}));
    for (id, full) in [(2, false), (3, true)] {
        let mut args = json!({"match":{"kind":"callable", "name":"target"}, "where":["src/lib.rs"], "languages":["rust"], "steps":[{"op":"enclosing_decl"}, {"op":"call_sites_to"}, {"op":"enclosing_decl"}]});
        if full {
            args["result_detail"] = json!("full");
        }
        let response = session.round_trip(json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{"name":"query_code", "arguments":args}}));
        let rows = response["result"]["structuredContent"]["results"]
            .as_array()
            .unwrap();
        assert!(!rows.is_empty(), "{response}");
        let truncated = rows
            .iter()
            .find(|row| row["provenance_truncated"] == true)
            .expect("fixture must exceed the provenance path limit");
        if full {
            assert!(!truncated["provenance"].as_array().unwrap().is_empty());
        } else {
            assert!(truncated.get("provenance").is_none());
        }
    }
    session.finish();
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13950: every diagnostic cursor page must conform to its advertised stdio schema"
)]
fn query_code_diagnostic_pages_match_advertised_wire_schemas() {
    // The Rust selected-reverse fixture in native_call_projection uses this
    // nested macro shape to produce one typed open-site diagnostic per line.
    // A little over one production page is enough to exercise continuation.
    let mut source =
        String::from("pub fn target() {}\npub fn caller() { target(); }\npub fn generated() {\n");
    for _ in 0..20 {
        source.push_str(
            "    wrapper::run! { x => include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\")) }\n",
        );
    }
    source.push_str("}\n");
    let workspace = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"mcp_diagnostic_pages\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "core|extended");
    session.initialize(1, json!({}));
    let listed =
        session.round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let schema_for = |name: &str| {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
        jsonschema::draft202012::new(&tool["outputSchema"]).unwrap()
    };
    let query_schema = schema_for("query_code");
    let page_schema = schema_for("query_code_diagnostics");
    let response = session.round_trip(json!({
        "jsonrpc":"2.0", "id":3, "method":"tools/call",
        "params":{"name":"query_code", "arguments":{
            "match":{"kind":"callable", "name":"target"},
            "where":["src/lib.rs"], "languages":["rust"],
            "steps":[{"op":"enclosing_decl"}, {"op":"call_sites_to"}],
            "result_detail":"full"
        }}
    }));
    assert_eq!(response["result"]["isError"], false, "{response}");
    let first = &response["result"]["structuredContent"];
    assert!(
        !first["results"].as_array().unwrap().is_empty(),
        "{response}"
    );
    let errors: Vec<_> = query_schema
        .iter_errors(first)
        .map(|error| error.to_string())
        .collect();
    assert!(errors.is_empty(), "query schema: {errors:?}; {response}");
    let total = first["diagnostic_inventory"]["total_records"]
        .as_u64()
        .unwrap() as usize;
    assert!(
        total > 15,
        "fixture must exceed the production page size: {response}"
    );
    assert_eq!(first["diagnostic_inventory"]["status"], "more");
    assert_eq!(first["diagnostics"].as_array().unwrap().len(), 15);
    assert!(!first["diagnostic_summary"].as_array().unwrap().is_empty());
    let completion = first["answer_completion"].clone();
    let mut seen = HashSet::new();
    let mut recovered = 0usize;
    let mut page = first.clone();
    let mut id = 4;
    let mut cursors = HashSet::new();
    loop {
        assert_eq!(page["diagnostic_inventory"]["total_records"], total);
        assert_eq!(page["answer_completion"], completion);
        for diagnostic in page["diagnostics"].as_array().unwrap() {
            assert!(
                seen.insert(diagnostic.to_string()),
                "duplicate diagnostic: {diagnostic}"
            );
            recovered += 1;
        }
        assert_eq!(
            page["diagnostic_page"]["remaining"].as_u64().unwrap() as usize,
            total - recovered
        );
        match page["diagnostic_inventory"]["status"].as_str().unwrap() {
            "complete" => {
                assert!(page["diagnostic_page"]["next_cursor"].is_null());
                break;
            }
            "more" => {
                let cursor = page["diagnostic_page"]["next_cursor"]
                    .as_str()
                    .expect("more diagnostics require a cursor")
                    .to_owned();
                assert!(cursors.insert(cursor.clone()), "cursor loop");
                let response = session
                    .round_trip(json!({"jsonrpc":"2.0", "id":id, "method":"tools/call",
                    "params":{"name":"query_code_diagnostics", "arguments":{"cursor":cursor}}}));
                assert_eq!(response["result"]["isError"], false, "{response}");
                page = response["result"]["structuredContent"].clone();
                let errors: Vec<_> = page_schema
                    .iter_errors(&page)
                    .map(|error| error.to_string())
                    .collect();
                assert!(
                    errors.is_empty(),
                    "continuation schema: {errors:?}; {response}"
                );
                assert!(page.get("results").is_none());
                id += 1;
            }
            status => panic!("unexpected inventory status {status}"),
        }
    }
    assert_eq!(recovered, total);
    assert_eq!(seen.len(), total);
    assert!(!cursors.is_empty());
    session.finish();
}

// This crate's published suite owns its fixtures. Reaching into the private
// root `tests/fixtures/` tree would make the projected public tree fail to
// compile, so the dynamic-eval sample is checked in beside these tests.
const MCP_POLICY_APP: &str = include_str!("fixtures/policy-cli/app.py");
const MCP_DYNAMIC_EVAL_POLICY: &str = include_str!("fixtures/policy-cli/dynamic-eval.rqlp");

/// A stateful `2025-11-25` session over the server's whole advertised surface:
/// handshake, tool discovery, the resource pair, a successful call, a
/// protocol-level error, and a progress-reporting call.
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn legacy_2025_11_25_stateful_session_emits_schema_valid_wire() {
    let workspace = InlineTestProject::new()
        .file("Alpha.java", "class Alpha { void run() {} }\n")
        .file(
            "Beta.java",
            "class Beta { void call(Alpha alpha) { alpha.run(); } }\n",
        )
        .build();
    let mut session = WireSession::rooted(LEGACY_REVISION, workspace.root());
    let initialize = session.initialize(1, json!({}));
    assert_eq!(
        initialize["result"]["protocolVersion"], LEGACY_REVISION,
        "{initialize}"
    );

    let tools = session.round_trip(json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}
    }));
    assert!(
        tools["result"]["tools"]
            .as_array()
            .is_some_and(|tools| !tools.is_empty()),
        "{tools}"
    );

    let readiness = session.round_trip(json!({
        "jsonrpc": "2.0", "id": "readiness", "method": "tools/call",
        "params": {"name": "get_active_workspace", "arguments": {}}
    }));
    let probe = &readiness["result"]["structuredContent"];
    assert!(probe["analyzer_ready"].is_boolean(), "{readiness}");
    assert!(probe["retiring_workspaces"].is_array(), "{readiness}");
    assert!(
        probe["workspace_build"]["generation"].is_u64(),
        "{readiness}"
    );
    assert!(
        matches!(
            probe["workspace_build"]["status"].as_str(),
            Some("running" | "completed" | "failed")
        ),
        "{readiness}"
    );

    let resources = session.round_trip(json!({
        "jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}
    }));
    assert_eq!(
        resources["result"]["resources"][0]["uri"], AGENTS_GUIDANCE_URI,
        "{resources}"
    );
    let resource = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": { "uri": AGENTS_GUIDANCE_URI }
    }));
    assert!(
        resource["result"]["contents"][0]["text"].is_string(),
        "{resource}"
    );

    let call = session.round_trip(search_symbols_call(5, "Alpha"));
    assert_eq!(call["result"]["isError"], false, "{call}");

    // Arguments the tool schema rejects are a protocol-level error response,
    // not a tool result, so this covers the error arm of the wire.
    let invalid = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": { "name": "search_symbols", "arguments": {} }
    }));
    assert_eq!(invalid["error"]["code"], -32602, "{invalid}");

    // A progressToken puts server-initiated notifications on the wire ahead of
    // the response, which is the only interleaving this transport permits.
    session.send(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "search_symbols",
            "arguments": { "patterns": ["Beta"] },
            "_meta": { "progressToken": "wire-schema-progress" }
        }
    }));
    let (response, progress) = session.read_response_collecting_progress(7);
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert!(
        !progress.is_empty(),
        "a progressToken must produce progress notifications: {response}"
    );

    session.finish();
}

/// A rootless `2025-11-25` session where the server asks the client for its
/// workspace: the transcript therefore contains a server-initiated request and
/// a client-sent response, both judged by the same schema.
#[test]
fn legacy_roots_binding_session_emits_schema_valid_wire() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    fs::write(
        plugin_dir.path().join("PluginOnly.java"),
        "class PluginOnly {}\n",
    )
    .expect("write plugin fixture");
    let workspace = InlineTestProject::new()
        .file("RootsWorkspace.java", "class RootsWorkspace {}\n")
        .build();

    let mut session = WireSession::rootless(LEGACY_REVISION, plugin_dir.path());
    session.initialize(1, json!({ "roots": { "listChanged": true } }));
    let bound = session.call_answering_roots(
        search_symbols_call(2, "RootsWorkspace"),
        json!({ "roots": [{ "uri": directory_uri(workspace.root()), "name": "workspace" }] }),
    );
    assert_eq!(bound["result"]["isError"], false, "{bound}");
    assert!(bound.to_string().contains("RootsWorkspace"), "{bound}");

    session.finish();
}

/// Discovery before any handshake, then stateless calls that negotiate through
/// their own `_meta`: the `2026-07-28` lifecycle end to end, including a
/// request the server refuses.
#[test]
fn discovery_2026_07_28_and_stateless_calls_emit_schema_valid_wire() {
    let workspace = InlineTestProject::new()
        .file("Stateless.java", "class Stateless {}\n")
        .build();
    let mut session = WireSession::rooted(STATELESS_REVISION, workspace.root());

    let discover = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": { "_meta": common::mcp_server::stateless_meta() }
    }));
    assert!(
        discover["result"]["supportedVersions"]
            .as_array()
            .is_some_and(|versions| versions.iter().any(|version| version == STATELESS_REVISION)),
        "{discover}"
    );

    let tools = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": { "_meta": common::mcp_server::stateless_meta() }
    }));
    assert_eq!(tools["result"]["resultType"], "complete", "{tools}");

    let call = session.round_trip(common::stateless_search_symbols_call(3, "Stateless"));
    assert_eq!(call["result"]["resultType"], "complete", "{call}");
    assert_eq!(call["result"]["isError"], false, "{call}");

    // Every stateless request is negotiated on its own, so a version the
    // server does not speak is refused per request rather than per session.
    let mut unsupported = common::stateless_search_symbols_call(4, "Stateless");
    unsupported["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2099-01-01");
    let refused = session.round_trip(unsupported);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Unsupported protocol version")),
        "{refused}"
    );

    session.finish();
}

/// The MRTR roots binding flow on `2026-07-28`: an unbound stateless call is
/// answered with an `input_required` result carrying a `roots/list` input
/// request, and the retry that answers it completes.
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn mrtr_roots_2026_07_28_session_emits_schema_valid_wire() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    fs::write(
        plugin_dir.path().join("PluginOnly.java"),
        "class PluginOnly {}\n",
    )
    .expect("write plugin fixture");
    let workspace = InlineTestProject::new()
        .file("MrtrWorkspace.java", "class MrtrWorkspace {}\n")
        .build();

    let mut session = WireSession::rootless(STATELESS_REVISION, plugin_dir.path());
    session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": { "_meta": common::mcp_server::stateless_meta() }
    }));

    let activation = session.round_trip(common::stateless_search_symbols_call(2, "MrtrWorkspace"));
    assert_eq!(
        activation["result"]["resultType"], "input_required",
        "{activation}"
    );
    assert_eq!(
        activation["result"]["inputRequests"]["roots"]["method"], "roots/list",
        "{activation}"
    );
    let request_state = activation["result"]["requestState"]
        .as_str()
        .unwrap_or_else(|| panic!("an activation must carry a requestState: {activation}"));

    let mut retry = common::stateless_search_symbols_call(3, "MrtrWorkspace");
    retry["params"]["requestState"] = json!(request_state);
    retry["params"]["inputResponses"] =
        json!({ "roots": { "roots": [{ "uri": directory_uri(workspace.root()) }] } });
    let bound = session.round_trip(retry);
    assert_eq!(bound["result"]["resultType"], "complete", "{bound}");
    assert_eq!(bound["result"]["isError"], false, "{bound}");
    assert!(bound.to_string().contains("MrtrWorkspace"), "{bound}");

    session.finish();
}

/// The cache hints `2026-07-28` added -- `resultType`, `ttlMs`, `cacheScope`
/// -- are required members of that revision's list and read results, so a
/// session that carries them is exactly a session the schema accepts.
#[test]
fn cache_hints_2026_07_28_session_emits_schema_valid_wire() {
    let workspace = InlineTestProject::new()
        .file("Cacheable.java", "class Cacheable {}\n")
        .build();
    let mut session = WireSession::rooted(STATELESS_REVISION, workspace.root());
    session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": { "_meta": common::mcp_server::stateless_meta() }
    }));

    let tools = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": { "_meta": common::mcp_server::stateless_meta() }
    }));
    assert_eq!(tools["result"]["ttlMs"], 300_000, "{tools}");
    assert_eq!(tools["result"]["cacheScope"], "private", "{tools}");

    let resources = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/list",
        "params": { "_meta": common::mcp_server::stateless_meta() }
    }));
    assert_eq!(
        resources["result"]["resources"][0]["uri"], AGENTS_GUIDANCE_URI,
        "{resources}"
    );

    let resource = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": { "uri": AGENTS_GUIDANCE_URI, "_meta": common::mcp_server::stateless_meta() }
    }));
    assert_eq!(resource["result"]["ttlMs"], 3_600_000, "{resource}");
    assert_eq!(resource["result"]["cacheScope"], "public", "{resource}");

    for (id, method) in [(5, "prompts/list"), (6, "resources/templates/list")] {
        let unsupported = session.round_trip(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }));
        assert_eq!(unsupported["error"]["code"], -32601, "{unsupported}");
    }

    session.finish();
}

/// The Tasks extension (SEP-2663) lifecycle, recorded and judged against the
/// same schema as everything else.
///
/// Bifrost hands out task handles only to a `2026-07-28` client that declared
/// the extension, and the pinned `2026-07-28` snapshot describes no part of
/// that extension: it has no `tasks/*` methods and no `CreateTaskResult`, so
/// the task handle answering the initiating `tools/call` is judged as a
/// `CallToolResult`, which requires the `content` a handle does not carry. The
/// `tasks/get` traffic itself is describable, because the generic request and
/// response definitions accept it.
///
/// The gap is pinned here rather than skipped: exactly one recorded message may
/// be undescribable, and it must be that result. Everything else in the session
/// -- including every `tasks/get` exchange -- must validate, so new
/// schema-invalid traffic fails this test.
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#4488: a cold stateless task request overflowed the Windows main stack"
)]
fn tasks_2026_07_28_session_wire_is_schema_valid_outside_the_extension() {
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", MCP_POLICY_APP)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .build();
    let mut session = WireSession::rooted(STATELESS_REVISION, workspace.root());

    // Keep run_policy first: a warm-up hides the Windows bootstrap stack defect.
    let created = session.round_trip(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "run_policy",
            "arguments": {
                "policy_files": ["policies/dynamic-eval.rqlp"],
                "sources": ["src/app.py"],
                "inline_suppression_prefix": "review",
                "evaluation_date": "2026-07-27",
                "fail_on": "warning"
            },
            "_meta": common::mcp_server::stateless_tasks_meta()
        }
    }));
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let task_id = created["result"]["taskId"]
        .as_str()
        .unwrap_or_else(|| panic!("a task handle must carry a taskId: {created}"))
        .to_string();

    // The terminal poll carries the tool result, which is how the extension
    // delivers it here: `tasks/result` is not served (it answers -32601), so
    // there is no separate payload fetch to record.
    let terminal = session.poll_task_until_terminal(&task_id, 10);
    assert_eq!(terminal["result"]["status"], "completed", "{terminal}");
    assert_eq!(terminal["result"]["result"]["isError"], false, "{terminal}");

    let violations = session.violations();
    for violation in &violations {
        assert!(
            violation.contains("(result of 'tools/call')"),
            "only the task-augmented tools/call result is undescribable by the \
             base {STATELESS_REVISION} schema; found another violation:\n{}",
            violations.join("\n")
        );
    }
    assert_eq!(
        violations.len(),
        1,
        "the extension gap is one message wide:\n{}",
        violations.join("\n")
    );
}

#[test]
fn the_wire_schema_gate_rejects_malformed_messages() {
    let mut schemas = RevisionSchemas::load(LEGACY_REVISION);

    let empty_initialize = schemas.violations_for(
        &json!({ "jsonrpc": "2.0", "id": 1, "result": {} }),
        Some("initialize"),
    );
    assert!(
        empty_initialize
            .iter()
            .any(|violation| violation.contains("InitializeResult")),
        "{empty_initialize:?}"
    );

    let wrong_jsonrpc = schemas.violations_for(
        &json!({ "jsonrpc": "1.0", "method": "notifications/initialized" }),
        None,
    );
    assert!(
        wrong_jsonrpc
            .iter()
            .any(|violation| violation.contains("InitializedNotification")),
        "{wrong_jsonrpc:?}"
    );

    assert_eq!(
        schemas.violations_for(&json!({ "jsonrpc": "2.0", "id": 1 }), None),
        vec!["JSONRPCMessage: not a valid JSON-RPC request, notification, or response".to_string()]
    );
    assert!(
        schemas
            .violations_for(
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
                None
            )
            .is_empty()
    );
}

#[test]
fn update_paths_fence_emits_schema_valid_wire() {
    let workspace = InlineTestProject::new()
        .file("Fence.java", "class Fence {}\n")
        .build();
    let mut session = WireSession::rooted(LEGACY_REVISION, workspace.root());
    session.initialize(1, json!({}));
    let listed =
        session.round_trip(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
    assert!(
        listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "update_paths")
    );
    fs::write(
        workspace.root().join("Fence.java"),
        "class Fence { void changed() {} }\n",
    )
    .unwrap();
    let result = session.round_trip(json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"update_paths","arguments":{"paths":["Fence.java"]}}}));
    assert_eq!(result["result"]["isError"], false, "{result}");
    assert_eq!(
        result["result"]["structuredContent"],
        json!({"applied_paths": ["Fence.java"]}),
        "{result}"
    );
    session.finish();
}

/// `bifrost --mcp lsp` lists exactly one tool, `lsp`, with the input schema of
/// Claude Code 2.1.330's built-in LSP tool, and answers with text only (#16113).
#[test]
fn lsp_toolset_lists_exactly_the_lsp_tool_and_answers_text_only() {
    let workspace = InlineTestProject::new()
        .file("Alpha.java", "class Alpha { void run() {} }\n")
        .file(
            "Beta.java",
            "class Beta { void call(Alpha alpha) { alpha.run(); } }\n",
        )
        .build();
    let mut session = WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "lsp");
    session.initialize(1, json!({}));

    let tools = session.round_trip(json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}
    }));
    let listed = tools["result"]["tools"].as_array().expect("tools array");
    assert_eq!(listed.len(), 1, "{tools}");
    let lsp = &listed[0];
    assert_eq!(lsp["name"], "lsp", "{tools}");
    assert_eq!(
        lsp["inputSchema"],
        json!({
            "type": "object",
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": [
                        "goToDefinition", "findReferences", "hover", "documentSymbol",
                        "workspaceSymbol", "goToImplementation", "prepareCallHierarchy",
                        "incomingCalls", "outgoingCalls"
                    ],
                    "description": "The LSP operation to perform"
                },
                "filePath": {
                    "type": "string",
                    "description": "The absolute or relative path to the file"
                },
                "line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "The line number (1-based, as shown in editors)"
                },
                "character": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "The character offset (1-based, as shown in editors)"
                },
                "query": {
                    "type": "string",
                    "description": "The symbol name or partial name to search for (workspaceSymbol only). Most language servers return no results for an empty query, so always provide it when using workspaceSymbol."
                }
            },
            "required": ["operation", "filePath", "line", "character"]
        }),
        "{lsp}"
    );
    assert!(lsp.get("outputSchema").is_none(), "{lsp}");

    let call = |id: i64, arguments: Value| {
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "lsp", "arguments": arguments}
        })
    };
    let answered = session.round_trip(call(
        3,
        json!({"operation": "goToDefinition", "filePath": "Beta.java", "line": 1, "character": 45}),
    ));
    assert_eq!(answered["result"]["isError"], false, "{answered}");
    assert!(
        answered["result"].get("structuredContent").is_none(),
        "{answered}"
    );
    assert_eq!(
        answered["result"]["content"],
        json!([{"type": "text", "text": "Defined in Alpha.java:1:20"}]),
        "{answered}"
    );

    let missing = session.round_trip(call(
        4,
        json!({"operation": "hover", "filePath": "Missing.java", "line": 1, "character": 1}),
    ));
    assert_eq!(missing["result"]["isError"], true, "{missing}");
    assert_eq!(
        missing["result"]["content"][0]["text"], "File does not exist: Missing.java",
        "{missing}"
    );

    session.finish();
}

fn search_symbols_call(id: i64, pattern: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": "search_symbols", "arguments": { "patterns": [pattern] } }
    })
}

fn directory_uri(root: &Path) -> String {
    url::Url::from_directory_path(root)
        .expect("workspace directory URI")
        .to_string()
}

#[derive(Clone, Copy)]
enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    fn label(self) -> &'static str {
        match self {
            Direction::ClientToServer => "client -> server",
            Direction::ServerToClient => "server -> client",
        }
    }
}

/// One recorded message plus the method of the request it answers, which is
/// what selects the per-method result definition.
struct Recorded {
    direction: Direction,
    message: Value,
    request_method: Option<String>,
}

/// A live server process whose whole wire traffic is recorded as it happens.
struct WireSession {
    revision: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    reader: BufReader<ChildStdout>,
    stderr: DrainedStderr,
    messages: Vec<Recorded>,
    /// Outstanding requests, keyed by sender and JSON-RPC id: a response is
    /// matched against the request that came from the other direction.
    outstanding: HashMap<String, String>,
    _ignore_home: common::ignore_home::IsolatedChildIgnoreHome,
}

impl WireSession {
    /// A server given its workspace on the command line.
    fn rooted(revision: &'static str, root: &Path) -> Self {
        Self::rooted_with_toolset(revision, root, "searchtools")
    }

    fn rooted_with_toolset(revision: &'static str, root: &Path, toolset: &str) -> Self {
        let mut command = Command::new(common::mcp_server::mcp_server_binary());
        command.arg("--root").arg(root).arg("--mcp").arg(toolset);
        Self::spawn(revision, command)
    }

    /// A server with no workspace of its own, which must obtain one from the
    /// client. Its working directory is deliberately not a workspace.
    fn rootless(revision: &'static str, cwd: &Path) -> Self {
        let mut command = Command::new(common::mcp_server::mcp_server_binary());
        command
            .arg("--mcp")
            .arg("workspace|symbol")
            .current_dir(cwd);
        Self::spawn(revision, command)
    }

    fn spawn(revision: &'static str, mut command: Command) -> Self {
        let ignore_home = common::ignore_home::IsolatedChildIgnoreHome::new();
        ignore_home.apply(&mut command);
        // Tests must not depend on host JDK discovery (#14290), as in
        // `common::mcp_server::mcp_server_command`.
        command.env("JAVA_HOME", "");
        // Functional calls retry typed initial preparation in round_trip;
        // this budget bounds their subsequent analyzer execution.
        command.env(
            MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV,
            FUNCTIONAL_TEST_MCP_REQUEST_BUDGET_SECS.to_string(),
        );
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn bifrost");
        let stdin = child.stdin.take().expect("stdin");
        let reader = BufReader::new(child.stdout.take().expect("stdout"));
        let stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
        Self {
            revision,
            child,
            stdin: Some(stdin),
            reader,
            stderr,
            messages: Vec::new(),
            outstanding: HashMap::new(),
            _ignore_home: ignore_home,
        }
    }

    fn send(&mut self, message: Value) {
        let stdin = self.stdin.as_mut().expect("session stdin");
        writeln!(stdin, "{message}").expect("write message");
        stdin.flush().expect("flush message");
        self.record(Direction::ClientToServer, message);
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let bytes = self.reader.read_line(&mut line).expect("read message");
        if bytes == 0 {
            let mut diagnostics = String::new();
            self.stderr
                .read_to_string(&mut diagnostics)
                .expect("read server stderr");
            panic!("server closed before responding; stderr:\n{diagnostics}");
        }
        let message: Value = serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("server emitted invalid JSON: {error}\nline: {line}"));
        self.record(Direction::ServerToClient, message.clone());
        message
    }

    fn round_trip(&mut self, message: Value) -> Value {
        let watchdog = Instant::now() + Duration::from_secs(120);
        loop {
            self.send(message.clone());
            let response = self.recv();
            if response["result"]["_meta"]["io.bifrost/incomplete"]["completion"]["reasons"]
                != json!(["workspace_not_ready"])
            {
                return response;
            }
            assert!(
                Instant::now() < watchdog,
                "workspace never ready: {response}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn record(&mut self, direction: Direction, message: Value) {
        let from_client = matches!(direction, Direction::ClientToServer);
        let request_method = match (message.get("method"), message.get("id")) {
            (Some(Value::String(method)), Some(id)) => {
                self.outstanding
                    .insert(request_key(from_client, id), method.clone());
                None
            }
            (Some(_), _) => None,
            (None, Some(id)) => self
                .outstanding
                .get(&request_key(!from_client, id))
                .cloned(),
            (None, None) => None,
        };
        self.messages.push(Recorded {
            direction,
            message,
            request_method,
        });
    }

    fn initialize(&mut self, id: i64, capabilities: Value) -> Value {
        let initialize = self.round_trip(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": self.revision,
                "capabilities": capabilities,
                "clientInfo": { "name": "bifrost-wire-schema", "version": "1" }
            }
        }));
        self.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        initialize
    }

    /// Send a call and answer the `roots/list` request it provokes. A call made
    /// while already bound provokes no request, so this peeks at the method
    /// rather than assuming an exchange happens.
    fn call_answering_roots(&mut self, request: Value, roots_result: Value) -> Value {
        self.send(request.clone());
        let message = self.recv();
        if message["method"] != "roots/list" {
            return message;
        }
        self.send(json!({ "jsonrpc": "2.0", "id": message["id"], "result": roots_result }));
        let response = self.recv();
        if response["result"]["_meta"]["io.bifrost/incomplete"]["completion"]["reasons"]
            == json!(["workspace_not_ready"])
        {
            self.round_trip(request)
        } else {
            response
        }
    }

    /// Read until the response for `id` arrives, returning the
    /// `notifications/progress` messages seen on the way. Nothing but progress
    /// may precede the response.
    fn read_response_collecting_progress(&mut self, id: i64) -> (Value, Vec<Value>) {
        let mut progress = Vec::new();
        loop {
            let message = self.recv();
            if message["id"] == json!(id) {
                return (message, progress);
            }
            assert_eq!(
                message["method"], "notifications/progress",
                "unexpected message while waiting for response {id}: {message}"
            );
            progress.push(message);
        }
    }

    /// Poll `tasks/get` until the task settles, returning the terminal
    /// response. Polls faster than the advertised interval because this is a
    /// test, not a considerate client.
    fn poll_task_until_terminal(&mut self, task_id: &str, first_id: i64) -> Value {
        let give_up_at = Instant::now() + Duration::from_secs(120);
        let mut id = first_id;
        loop {
            let response = self.round_trip(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tasks/get",
                "params": { "taskId": task_id, "_meta": common::mcp_server::stateless_tasks_meta() }
            }));
            let status = response["result"]["status"]
                .as_str()
                .unwrap_or_else(|| panic!("tasks/get must report a status: {response}"));
            if matches!(status, "completed" | "failed" | "cancelled") {
                return response;
            }
            assert!(
                Instant::now() < give_up_at,
                "task never settled: {response}"
            );
            id += 1;
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// End the session and report every recorded message the official schema
    /// for the negotiated revision rejects.
    fn violations(mut self) -> Vec<String> {
        drop(self.stdin.take().expect("session stdin"));
        let status = self.child.wait().expect("wait bifrost");
        assert!(status.success(), "bifrost exited unsuccessfully: {status}");
        assert!(
            !self.messages.is_empty(),
            "a session must record wire traffic"
        );

        let mut schemas = RevisionSchemas::load(self.revision);
        let mut violations = Vec::new();
        for recorded in &self.messages {
            let errors =
                schemas.violations_for(&recorded.message, recorded.request_method.as_deref());
            if !errors.is_empty() {
                violations.push(format!(
                    "[{}] {}\n  message: {}",
                    recorded.direction.label(),
                    errors.join("; "),
                    serde_json::to_string_pretty(&recorded.message)
                        .expect("serialize recorded message")
                ));
            }
        }
        violations
    }

    fn finish(self) {
        let revision = self.revision;
        let recorded = self.messages.len();
        let violations = self.violations();
        assert!(
            violations.is_empty(),
            "{} of {recorded} recorded messages violate the official MCP {revision} schema:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

fn request_key(from_client: bool, id: &Value) -> String {
    format!("{from_client}:{id}")
}

/// The official spec schema for one revision, plus the method, result, and
/// error definition maps derived from it.
struct RevisionSchemas {
    /// The whole schema document, used as the compilation base so that every
    /// internal `$ref` resolves without an external resolver.
    root: Value,
    defs_key: &'static str,
    def_names: HashSet<String>,
    method_defs: HashMap<String, String>,
    result_defs: HashMap<String, String>,
    error_defs: HashMap<i64, String>,
    validators: HashMap<String, Validator>,
}

impl RevisionSchemas {
    fn load(revision: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("conformance")
            .join("schemas")
            .join(format!("mcp-schema-{revision}.json"));
        let bytes =
            fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let mut root: Value =
            serde_json::from_slice(&bytes).expect("official MCP schema is valid JSON");
        let defs_key = if root.get("$defs").is_some() {
            "$defs"
        } else {
            "definitions"
        };

        // The official runner patches these three from "integer" to "number"
        // before compiling these two revisions, whose `NumberSchema` declares
        // integer bounds the spec's own examples violate. Replicated exactly so
        // Bifrost is judged by the same schema the upstream gate applies.
        if matches!(revision, "2025-11-25" | "2025-06-18") {
            for field in ["minimum", "maximum", "default"] {
                let pointer = format!("/{defs_key}/NumberSchema/properties/{field}/type");
                if let Some(kind) = root.pointer_mut(&pointer)
                    && kind == "integer"
                {
                    *kind = json!("number");
                }
            }
        }

        // The union definitions (`ClientRequest`, `ServerMessage`, ...) repeat
        // the constants of the concrete definitions they alternate over, so the
        // runner excludes them from the maps and so does this.
        const UNION_DEFS: [&str; 8] = [
            "ClientRequest",
            "ClientNotification",
            "ClientResult",
            "ClientMessage",
            "ServerRequest",
            "ServerNotification",
            "ServerResult",
            "ServerMessage",
        ];
        let defs = root[defs_key]
            .as_object()
            .expect("the schema declares a definitions map")
            .clone();
        let mut method_defs = HashMap::new();
        let mut result_defs = HashMap::new();
        let mut error_defs = HashMap::new();
        for (name, def) in &defs {
            if UNION_DEFS.contains(&name.as_str()) {
                continue;
            }
            if let Some(Value::String(method)) = def.pointer("/properties/method/const") {
                method_defs.insert(method.clone(), name.clone());
                if let Some(stem) = name.strip_suffix("Request") {
                    let result = format!("{stem}Result");
                    if defs.contains_key(&result) {
                        result_defs.insert(method.clone(), result);
                    }
                }
            }
            for arm in def
                .pointer("/properties/error/allOf")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(code) = arm
                    .pointer("/properties/code/const")
                    .and_then(Value::as_i64)
                {
                    error_defs.insert(code, name.clone());
                }
            }
        }

        Self {
            root,
            defs_key,
            def_names: defs.keys().cloned().collect(),
            method_defs,
            result_defs,
            error_defs,
            validators: HashMap::new(),
        }
    }

    /// Route one message the way the official runner does and return every
    /// schema error it produces. An empty result means the message is valid.
    fn violations_for(&mut self, message: &Value, request_method: Option<&str>) -> Vec<String> {
        let Some(object) = message.as_object() else {
            return vec![
                "JSONRPCMessage: not a valid JSON-RPC request, notification, or response"
                    .to_string(),
            ];
        };

        if let Some(Value::String(method)) = object.get("method") {
            let def = self.method_defs.get(method).cloned().unwrap_or_else(|| {
                if object.contains_key("id") {
                    "JSONRPCRequest".to_string()
                } else {
                    "JSONRPCNotification".to_string()
                }
            });
            return self.errors_for(&def, message);
        }

        if let Some(error) = object.get("error").filter(|error| !error.is_null()) {
            let def = error
                .get("code")
                .and_then(Value::as_i64)
                .and_then(|code| self.error_defs.get(&code).cloned())
                .unwrap_or_else(|| self.first_def(&["JSONRPCErrorResponse", "JSONRPCError"]));
            return self.errors_for(&def, message);
        }

        if let Some(result) = object.get("result") {
            // An MRTR intermediate is discriminated by the result itself, not
            // by the method of the request it answers.
            let result_def = if result.get("resultType") == Some(&json!("input_required"))
                && self.def_names.contains("InputRequiredResult")
            {
                Some("InputRequiredResult".to_string())
            } else {
                request_method.and_then(|method| self.result_defs.get(method).cloned())
            };
            if let Some(def) = result_def {
                let method = request_method.unwrap_or("an unmatched request");
                let errors = self
                    .errors_for(&def, result)
                    .into_iter()
                    .map(|error| format!("{error} (result of '{method}')"))
                    .collect::<Vec<_>>();
                if !errors.is_empty() {
                    return errors;
                }
            }
            let def = self.first_def(&["JSONRPCResultResponse", "JSONRPCResponse"]);
            return self.errors_for(&def, message);
        }

        vec!["JSONRPCMessage: not a valid JSON-RPC request, notification, or response".to_string()]
    }

    fn first_def(&self, candidates: &[&str]) -> String {
        candidates
            .iter()
            .find(|name| self.def_names.contains(**name))
            .unwrap_or_else(|| candidates.last().expect("a candidate definition"))
            .to_string()
    }

    fn errors_for(&mut self, def: &str, instance: &Value) -> Vec<String> {
        assert!(
            self.def_names.contains(def),
            "the {def} definition must exist in the schema being applied"
        );
        let Self {
            root,
            defs_key,
            validators,
            ..
        } = self;
        let validator = validators.entry(def.to_string()).or_insert_with(|| {
            let mut schema = root.clone();
            schema
                .as_object_mut()
                .expect("the schema root is an object")
                .insert("$ref".to_string(), json!(format!("#/{defs_key}/{def}")));
            jsonschema::validator_for(&schema)
                .unwrap_or_else(|error| panic!("compile the {def} definition: {error}"))
        });
        validator
            .iter_errors(instance)
            .map(|error| {
                let path = error.instance_path().to_string();
                let location = if path.is_empty() {
                    String::new()
                } else {
                    format!(" at {path}")
                };
                format!("{def}{location}: {error}")
            })
            .collect()
    }
}

#[test]
fn file_graph_is_advertised_in_extended_and_searchtools_but_not_slopcop() {
    let workspace = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"file_graph_wire\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub mod child;\npub use child::value;\n")
        .file("src/child.rs", "pub fn value() -> u32 { 1 }\n")
        .file("src/isolate.rs", "pub fn alone() -> u32 { 2 }\n")
        .build();

    let listed_names = |toolset: &str| {
        let mut session =
            WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), toolset);
        session.initialize(1, json!({}));
        let listed = session
            .round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}}));
        let tools = listed["result"]["tools"].clone();
        session.finish();
        tools
    };

    // Extended advertises `file_graph` with an output schema; a whole-workspace
    // call validates against it and returns the canonical graph.
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "extended");
    session.initialize(1, json!({}));
    let listed =
        session.round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let descriptor = tools
        .iter()
        .find(|tool| tool["name"] == "file_graph")
        .expect("extended must advertise file_graph");
    assert!(descriptor["outputSchema"].is_object(), "{descriptor}");
    assert_eq!(
        descriptor["inputSchema"]["additionalProperties"], false,
        "{descriptor}"
    );
    assert_eq!(
        descriptor["inputSchema"]["properties"],
        json!({"paths": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}, "description": "Use exact workspace-relative keys from `files` or directory names. Absolute paths are rejected. A trailing slash selects only files under that directory and `.` selects all. Returns the selected files and their outgoing edges; an unmatched selector makes the result incomplete."}}),
        "{descriptor}"
    );
    let schema = jsonschema::draft202012::new(&descriptor["outputSchema"]).unwrap();
    let response = session.round_trip(json!({"jsonrpc":"2.0", "id":3, "method":"tools/call", "params":{"name":"file_graph", "arguments":{}}}));
    assert_eq!(response["result"]["isError"], false, "{response}");
    let structured = &response["result"]["structuredContent"];
    let violations: Vec<_> = schema
        .iter_errors(structured)
        .map(|error| error.to_string())
        .collect();
    assert!(violations.is_empty(), "{violations:?}; response {response}");
    assert_eq!(
        structured["files"],
        json!(["src/child.rs", "src/isolate.rs", "src/lib.rs"]),
        "{response}"
    );
    assert_eq!(
        structured["edges"],
        json!([{"from": "src/lib.rs", "to": "src/child.rs"}]),
        "{response}"
    );
    assert_eq!(structured["complete"], true, "{response}");

    // Host path normalization refuses absolute keys as a tool error, like
    // every other path-argument refusal.
    let absolute = session.round_trip(json!({"jsonrpc":"2.0", "id":20, "method":"tools/call", "params":{"name":"file_graph", "arguments":{"paths":[workspace.root().join("src/lib.rs")]}}}));
    assert_eq!(absolute["result"]["isError"], true, "{absolute}");
    assert!(
        absolute
            .to_string()
            .contains("workspace-relative keys from `files`"),
        "{absolute}"
    );
    for (id, arguments) in [
        json!({"paths": []}),
        json!({"paths": null}),
        json!({"paths": [""]}),
        json!({"paths": [false]}),
        json!({"unknown": true}),
    ]
    .into_iter()
    .enumerate()
    {
        let response = session.round_trip(json!({"jsonrpc":"2.0", "id":id+4, "method":"tools/call", "params":{"name":"file_graph", "arguments":arguments}}));
        assert_eq!(response["error"]["code"], -32602, "{response}");
    }
    session.finish();

    let searchtools_tools = listed_names("searchtools");
    assert!(
        searchtools_tools
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "file_graph"),
        "searchtools must advertise file_graph"
    );
    let slopcop_tools = listed_names("slopcop");
    assert!(
        !slopcop_tools
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "file_graph"),
        "slopcop must not advertise file_graph"
    );
}

#[cfg(unix)]
#[test]
fn file_graph_unix_backslash_literal_in_whole_workspace_on_wire() {
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("C:main.py", "import left_target\n")
        .file("a\\b.py", "import left_target\n")
        .file("a/b.py", "def healthy(): pass\n")
        .file("a\\/b.py", "def refused(): pass\n")
        .file("left_target.py", "def left(): pass\n")
        .build();
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "extended");
    session.initialize(1, json!({}));
    let response = session.round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{"name":"file_graph", "arguments":{}}}));
    let result = &response["result"]["structuredContent"];
    let scoped = session.round_trip(json!({"jsonrpc":"2.0", "id":3, "method":"tools/call", "params":{"name":"file_graph", "arguments":{"paths":["C:main.py"]}}}));
    let projection = &scoped["result"]["structuredContent"];
    assert_eq!(projection["files"], json!(["C:main.py"]), "{scoped}");
    assert_eq!(
        projection["edges"],
        json!([{"from":"C:main.py","to":"left_target.py"}]),
        "{scoped}"
    );
    // #20816 refuses non-exact paths, keeping the healthy file visible.
    assert!(
        !result["files"]
            .as_array()
            .unwrap()
            .contains(&json!("a\\b.py")),
        "{response}"
    );
    assert!(
        result["files"]
            .as_array()
            .unwrap()
            .contains(&json!("left_target.py")),
        "{response}"
    );
    assert!(
        result["files"]
            .as_array()
            .unwrap()
            .contains(&json!("a/b.py")),
        "{response}"
    );
    assert_eq!(result["complete"], false, "{response}");
    session.finish();
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22430: multi-result flow selection must agree with its advertised MCP wire schema"
)]
fn flow_query_result_index_wire_schema_and_execution() {
    let source = "package m\nfunc split(a int, b error) (int, error) { return a, b }\nfunc useVal(a int) {}\nfunc useErr(b error) {}\nfunc run(a int, b error) { val, err := split(a, b); useVal(val); useErr(err) }\n";
    let workspace = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/m\n\ngo 1.22\n")
        .file("main.go", source)
        .build();
    let mut session =
        WireSession::rooted_with_toolset(LEGACY_REVISION, workspace.root(), "core|extended");
    session.initialize(1, json!({}));
    let list =
        session.round_trip(json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}}));
    let descriptor = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "flow_query")
        .expect("flow_query advertised");
    for side in ["from", "to"] {
        let result_index =
            &descriptor["inputSchema"]["properties"][side]["items"]["properties"]["result_index"];
        assert_eq!(result_index["type"], "integer", "{descriptor}");
        assert_eq!(result_index["minimum"], 0, "{descriptor}");
    }
    // round_trip retries workspace_not_ready while recording every wire message.
    let from = source.rfind("split(a, b)").unwrap();
    for (id, index, destination, expected) in [
        (3, Some(0), "useVal(val)", "reached"),
        (4, Some(1), "useVal(val)", "not_reached"),
        (5, Some(1), "useErr(err)", "reached"),
        (6, None, "useVal(val)", "ambiguous_operands"),
    ] {
        let mut point = json!({"path":"main.go", "byte_offset":from, "role":"call"});
        if let Some(index) = index {
            point["result_index"] = json!(index);
        }
        let args = json!({"question":"value_flow", "from":[point], "to":[{"path":"main.go", "byte_offset":source.rfind(destination).unwrap(), "role":"argument", "argument_index":0}]});
        let response = session.round_trip(json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{"name":"flow_query", "arguments":args}}));
        assert_eq!(response["result"]["isError"], false, "{response}");
        let content = &response["result"]["structuredContent"];
        if index.is_none() {
            assert_eq!(content["reason"]["kind"], expected, "{response}");
            assert_eq!(content["reason"]["candidates"], 2, "{response}");
        } else {
            assert_eq!(content["results"][0]["answer"], expected, "{response}");
        }
    }
    session.finish();
}
