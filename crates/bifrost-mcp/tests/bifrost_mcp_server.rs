// `tests/common/mod.rs` is shared with the corpus and wire-schema suites and
// re-exports more than this binary uses.
#[allow(unused_imports)]
mod common;

use brokk_bifrost_analysis::Language;
use brokk_bifrost_analysis::path_normalization::NormalizePath;
use brokk_bifrost_mcp::benchmark_api::MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV;
use brokk_bifrost_policy::{PolicyEvaluationOptions, PolicyFailOn, evaluate_policy_files};
use brokk_bifrost_test_macros::hardwon;
use common::InlineTestProject;
use common::mcp_server::FUNCTIONAL_TEST_MCP_REQUEST_BUDGET_SECS;
use common::mcp_wire::{DrainedStderr, read_line, round_trip_when_ready as round_trip, write_line};
use common::mcp_wire::{discover_tasks_server, poll_task_until_terminal};
use git2::{IndexAddOption, Repository, Signature};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::PathBuf;
use std::process::{ChildStderr, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

// This crate's published suite owns its fixtures. Reaching into the private
// root `tests/fixtures/` tree would make the projected public tree fail to
// compile, so the dynamic-eval sample is checked in beside these tests.
const JSON_SCHEMA_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

const MCP_POLICY_APP: &str = include_str!("fixtures/policy-cli/app.py");
const MCP_DYNAMIC_EVAL_POLICY: &str = include_str!("fixtures/policy-cli/dynamic-eval.rqlp");

const PACK_ACTIVATION_JAVA: &str = r#"import java.util.ArrayList;
import java.util.Collections;

class Main {
  void sort(ArrayList<String> values) {
    Collections.sort(values);
  }
}
"#;

const PACK_ACTIVATION_POLICY: &str = r#"(policy
  :schema-version 1
  :id "probe.mcp.external-indexed"
  :name "MCP external references use a structured route"
  :message "the stdlib reference did not resolve through its indexed pack"
  :severity warning
  :analysis (analysis
    :type assertion
    :subject (rql (identifier :text/regex "^Collections$" :capture "target"))
    :asserts [(assert-resolution :id retain-candidate :at "target" :role receiver_position
                :expect-tier external_root :at-least true)
              (assert-boundary :id indexed-boundary :at "target" :role receiver_position
                :forbid-fallback-past external_declared_unindexed)]))
"#;

const PACK_ACTIVATION_JDK: &str = r#"{
  "schema_version": 2,
  "pack_id": "fixture.jdk",
  "version": "21.0.2",
  "producer": { "name": "bifrost-fixture", "version": "1.0.0" },
  "language": "java",
  "ecosystem": "jdk",
  "compatibility": {
    "bifrost": ">=0.8.0, <1.0.0",
    "toolchains": [{ "name": "jdk", "requirement": "=21.0.2" }]
  },
  "provenance": { "source": "checked-in MCP contract fixture", "revision": "fixture-v1" },
  "license": "GPL-2.0-only WITH Classpath-exception-2.0",
  "completeness": "complete",
  "safety": { "generated_code_only": false, "review_required": false },
  "shards": [{
    "id": "jdk.array-list",
    "activation": [{
      "toolchain": { "name": "jdk", "version": "=21.0.2" },
      "targets": ["jvm"]
    }],
    "payload": {
      "kind": "declaration_facts",
      "types": [{
        "id": "jdk.java-util-arraylist",
        "name": "java.util.ArrayList",
        "type_kind": "class",
        "visibility": "public",
        "type_parameters": ["E"],
        "hierarchy": [],
        "aliases": [],
        "extension_surfaces": [],
        "locator": {
          "kind": "artifact",
          "path": "java.base/java/util/ArrayList.java",
          "symbol": "java.util.ArrayList"
        }
      }, {
        "id": "jdk.java-util-collections",
        "name": "java.util.Collections",
        "type_kind": "class",
        "visibility": "public",
        "type_parameters": [],
        "hierarchy": [],
        "aliases": [],
        "extension_surfaces": [],
        "locator": {
          "kind": "artifact",
          "path": "java.base/java/util/Collections.java",
          "symbol": "java.util.Collections"
        }
      }],
      "members": [{
        "id": "jdk.java-util-collections.sort",
        "owner": "jdk.java-util-collections",
        "name": "sort",
        "member_kind": "method",
        "visibility": "public",
        "is_static": true,
        "locator": {
          "kind": "artifact",
          "path": "java.base/java/util/Collections.java",
          "symbol": "java.util.Collections.sort"
        }
      }],
      "relations": []
    }
  }]
}"#;

fn install_pack_activation_fixture(root: &std::path::Path) {
    brokk_bifrost_analysis::test_support::build_pre_shipped_semantic_pack_catalog(
        &root.join(".bifrost/packs-catalog"),
        PACK_ACTIVATION_JDK,
        "test:fixture.jdk@21.0.2",
    );
}

fn fake_jdk_home(root: &std::path::Path, version: &str) -> PathBuf {
    brokk_bifrost_analysis::test_support::write_jdk_release_with_implementor(
        &root.join(format!("jdk-{version}")),
        version,
        "Bifrost fixture",
    )
}

fn run_pack_activation_policy(
    project: &common::BuiltInlineTestProject,
    java_home: &std::path::Path,
) -> (Value, Value, Value) {
    let mut command = mcp_server_command(project.root(), "searchtools", &[]);
    command.env("JAVA_HOME", java_home);
    run_pack_activation_policy_with(command)
}

fn run_pack_activation_policy_with(
    mut command: common::ignore_home::IsolatedCommand,
) -> (Value, Value, Value) {
    let mut child = command.spawn().expect("spawn pack activation MCP server");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let candidates = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1867,
            "method": "tools/call",
            "params": {
                "name": "query_code",
                "arguments": {
                    "languages": ["java"],
                    "occurrences": { "role": ["receiver_position"] },
                    "steps": [{ "op": "candidates_of", "outcome": ["selected"] }]
                }
            }
        }),
    );
    // Readiness observed between the query and the policy call, so it says
    // what the query itself awaited: nothing here settled the warm first.
    let workspace_status = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1869,
            "method": "tools/call",
            "params": {
                "name": "get_active_workspace",
                "arguments": {}
            }
        }),
    );
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1868,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": ["policies/external-indexed.rqlp"],
                    "evaluation_date": "2026-08-25",
                    "fail_on": "warning"
                }
            }
        }),
    );
    drop(stdin);
    assert!(child.wait().expect("wait MCP server").success());
    assert_eq!(candidates["result"]["isError"], false, "{candidates:#}");
    assert_eq!(response["result"]["isError"], false, "{response:#}");
    (
        candidates["result"]["structuredContent"].clone(),
        workspace_status["result"]["structuredContent"].clone(),
        response["result"]["structuredContent"].clone(),
    )
}

fn pack_activation_project(ecosystems: &str, install_pack: bool) -> common::BuiltInlineTestProject {
    let project = InlineTestProject::new()
        .file("src/Main.java", PACK_ACTIVATION_JAVA)
        .file(
            "policies/external-indexed.rqlp",
            PACK_ACTIVATION_POLICY,
        )
        .file(
            ".bifrost/packs.json",
            format!(
                r#"{{ "schema_version": 1, "catalog": ".bifrost/packs-catalog", "ecosystems": {ecosystems} }}"#
            ),
        )
        .build();
    if install_pack {
        install_pack_activation_fixture(project.root());
    }
    project
}

/// A server whose only way to a JDK is a `java` launcher on its PATH. The fake
/// home is `jdk_home`; `java_home` is what the server sees in JAVA_HOME
/// (`None` removes it).
fn server_with_java_on_path(
    root: &std::path::Path,
    jdk_home: &std::path::Path,
    java_home: Option<&str>,
) -> common::ignore_home::IsolatedCommand {
    let launcher_dir = jdk_home.join("bin");
    fs::create_dir_all(&launcher_dir).expect("fake JDK bin directory");
    let launcher = launcher_dir.join(if cfg!(windows) { "java.exe" } else { "java" });
    fs::write(&launcher, b"launcher").expect("fake java launcher");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755))
            .expect("make the fake launcher executable");
    }
    let path = std::env::join_paths(std::iter::once(launcher_dir).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .expect("PATH with the fake launcher first");
    let mut command = mcp_server_command(root, "searchtools", &[]);
    command.env("PATH", path);
    match java_home {
        Some(value) => command.env("JAVA_HOME", value),
        None => command.env_remove("JAVA_HOME"),
    };
    command
}

#[test]
#[hardwon("#13266: a JDK reachable only as java on PATH left the JVM packs unavailable")]
fn mcp_bound_policy_finds_the_jdk_from_java_on_path_only_when_java_home_is_unset() {
    let homes = TempDir::new().expect("fake JDK home root");
    let jdk21 = fake_jdk_home(homes.path(), "21.0.2");

    let unset = pack_activation_project(r#"["jvm"]"#, true);
    let command = server_with_java_on_path(unset.root(), &jdk21, None);
    let (_, _, unset_run) = run_pack_activation_policy_with(command);
    assert_eq!(unset_run["exit_status"], 0, "{unset_run:#}");
    assert_eq!(
        unset_run["report"]["runs"][0]["completion"]["type"], "complete",
        "{unset_run:#}"
    );
    assert_eq!(
        unset_run["report"]["packs"]["complete"], true,
        "{unset_run:#}"
    );

    // A set but empty JAVA_HOME is the opt-out: PATH is not consulted.
    let empty = pack_activation_project(r#"["jvm"]"#, true);
    let command = server_with_java_on_path(empty.root(), &jdk21, Some(""));
    let (_, _, empty_run) = run_pack_activation_policy_with(command);
    // The missing JDK is Bifrost's own inconclusive verdict, advisory (#8111).
    assert_eq!(empty_run["exit_status"], 0, "{empty_run:#}");
    assert_eq!(
        empty_run["report"]["runs"][0]["completion"]["type"], "inconclusive",
        "{empty_run:#}"
    );
    assert!(
        empty_run["report"]["packs"]["decisions"]
            .as_array()
            .expect("empty JAVA_HOME decisions")
            .iter()
            .any(|decision| decision["pack"] == "jdk.home.unavailable"),
        "{empty_run:#}"
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn mcp_bound_policy_reports_exact_pack_activation_and_honest_near_misses() {
    let homes = TempDir::new().expect("fake JDK home root");
    let jdk21 = fake_jdk_home(homes.path(), "21.0.2");
    let compatible = pack_activation_project(r#"["jvm"]"#, true);
    let (compatible_candidates, compatible_readiness, compatible_run) =
        run_pack_activation_policy(&compatible, &jdk21);
    assert_eq!(compatible_run["exit_status"], 0, "{compatible_run:#}");
    assert_eq!(
        compatible_run["report"]["runs"][0]["completion"]["type"], "complete",
        "{compatible_run:#}"
    );
    assert_eq!(
        compatible_run["report"]["packs"]["dependency_mode"],
        "configured"
    );
    assert_eq!(compatible_run["report"]["packs"]["complete"], true);
    assert_eq!(
        compatible_readiness["semantic_packs_ready"], true,
        "the query awaited the installed stage, and the installed fixture pack leaves no \
         expensive acquisition outstanding, so the warm must read settled right after it: {compatible_readiness:#}"
    );
    assert!(
        compatible_candidates["results"]
            .as_array()
            .expect("resolution candidate rows")
            .iter()
            .any(|candidate| {
                candidate["result_type"] == "resolution_candidate"
                    && candidate["boundary"] == "external_indexed"
                    && candidate["outcome"] == "selected"
                    && candidate["external_target"] == "java.util.Collections.sort"
            }),
        "the bound MCP workspace must expose the exact selected boundary; readiness was \
         {compatible_readiness:#}: {compatible_candidates:#}"
    );

    let no_pack = pack_activation_project(r#"["jvm"]"#, false);
    let (_, _, no_pack_run) = run_pack_activation_policy(&no_pack, &jdk21);
    assert_eq!(no_pack_run["exit_status"], 2, "{no_pack_run:#}");
    assert_eq!(
        no_pack_run["report"]["runs"][0]["completion"]["type"],
        "inconclusive"
    );

    let incompatible = pack_activation_project(r#"["jvm"]"#, true);
    let jdk17 = fake_jdk_home(homes.path(), "17.0.10");
    let (_, _, incompatible_run) = run_pack_activation_policy(&incompatible, &jdk17);
    assert_eq!(incompatible_run["exit_status"], 2, "{incompatible_run:#}");
    assert!(
        incompatible_run["report"]["packs"]["decisions"]
            .as_array()
            .expect("incompatible decisions")
            .iter()
            .any(|decision| decision["status"] == "version_mismatch"),
        "{incompatible_run:#}"
    );

    let disabled = pack_activation_project("[]", true);
    let (_, _, disabled_run) = run_pack_activation_policy(&disabled, &jdk21);
    // Disabling dependency packs is a complete pack decision, so the run is
    // only Bifrost's own inconclusive verdict, which is advisory (#8111).
    assert_eq!(disabled_run["exit_status"], 0, "{disabled_run:#}");
    assert_eq!(
        disabled_run["report"]["packs"]["dependency_mode"],
        "disabled"
    );
    assert_eq!(
        disabled_run["report"]["runs"][0]["completion"]["type"],
        "inconclusive"
    );

    let failed = pack_activation_project(r#"["jvm"]"#, false);
    fs::write(
        failed.root().join(".bifrost/packs-catalog"),
        "not a catalog directory",
    )
    .expect("create invalid configured catalog path");
    let (_, _, failed_run) = run_pack_activation_policy(&failed, &jdk21);
    assert_eq!(failed_run["exit_status"], 2, "{failed_run:#}");
    assert_eq!(
        failed_run["report"]["packs"]["complete"], false,
        "{failed_run:#}"
    );
    assert!(
        failed_run["report"]["packs"]["decisions"]
            .as_array()
            .expect("failed activation decisions")
            .iter()
            .any(|decision| decision["status"] == "rejected"),
        "{failed_run:#}"
    );
    assert!(
        failed_run["report"]["diagnostics"]
            .as_array()
            .expect("failed activation diagnostics")
            .iter()
            .any(|diagnostic| diagnostic["code"] == "pack-activation-failed"),
        "{failed_run:#}"
    );
}

fn assert_same_canonical_path(actual: &str, expected: &std::path::Path) {
    assert_eq!(
        std::path::Path::new(actual)
            .canonicalize()
            .expect("canonicalize actual path"),
        expected.canonicalize().expect("canonicalize expected path")
    );
}

#[test]
fn bifrost_searchtools_server_speaks_mcp_stdio() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::write(
        fixture_root.path().join("SampleTest.java"),
        r#"
        import org.junit.jupiter.api.Test;
        import static org.junit.jupiter.api.Assertions.assertEquals;

        public class SampleTest {
            @Test
            void sameValue() {
                String value = "x";
                assertEquals(value, value);
            }
        }
        "#,
    )
    .expect("write java fixture");
    fs::write(
        fixture_root.path().join("sample_spec.rb"),
        r#"
        RSpec.describe Widget do
          it "compares itself" do
            expect(value).to eq(value)
          end
        end
        "#,
    )
    .expect("write ruby fixture");
    fs::write(
        fixture_root.path().join("SampleClone.java"),
        r#"
        public class SampleClone {
            int sameValue(int input) {
                int total = input + 1;
                int doubled = total * 2;
                int adjusted = total - 3;
                if (total > 10) {
                    total = doubled;
                } else {
                    total = adjusted;
                }
                for (int index = 0; index < 3; index++) {
                    total += index;
                }
                if (total % 2 == 0) {
                    total += 5;
                } else {
                    total -= 5;
                }
                return total;
            }
        }
        "#,
    )
    .expect("write clone java fixture");
    fs::write(
        fixture_root.path().join("PeerClone.java"),
        r#"
        public class PeerClone {
            int sameValue(int seed) {
                int amount = seed + 1;
                int doubled = amount * 2;
                int adjusted = amount - 3;
                if (amount > 10) {
                    amount = doubled;
                } else {
                    amount = adjusted;
                }
                for (int index = 0; index < 3; index++) {
                    amount += index;
                }
                if (amount % 2 == 0) {
                    amount += 5;
                } else {
                    amount -= 5;
                }
                return amount;
            }
        }
        "#,
    )
    .expect("write peer clone java fixture");
    let repo = git2::Repository::init(fixture_root.path()).expect("init fixture repo");
    let mut index = repo.index().expect("repo index");
    index
        .add_path(std::path::Path::new("SampleTest.java"))
        .expect("add sample file");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let sig = git2::Signature::now("Test User", "test@example.com").expect("signature");
    repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
        .expect("initial commit");
    repo.reference_symbolic(
        "refs/remotes/origin/HEAD",
        "refs/heads/master",
        true,
        "set remote default",
    )
    .expect("set remote default");

    let mut command = common::ignore_home::IsolatedCommand::new(Command::new(
        common::mcp_server::mcp_server_binary(),
    ));
    command
        .arg("--root")
        .arg(fixture_root.path())
        .arg("--mcp")
        .arg("searchtools")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_test_request_budget(&mut command);
    let mut child = command.spawn().expect("spawn bifrost");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    let initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {
                    "name": "test-client",
                    "version": "0.1.0"
                }
            }
        }),
    );
    assert_eq!("2.0", initialize["jsonrpc"]);
    assert_eq!(0, initialize["id"]);
    assert_eq!("2025-11-25", initialize["result"]["protocolVersion"]);
    assert_eq!(initialize["result"]["capabilities"]["tools"], json!({}));
    assert_eq!(initialize["result"]["capabilities"]["resources"], json!({}));
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .expect("server instructions");
    assert!(
        instructions.starts_with("Source-code analysis and repository navigation."),
        "{initialize}"
    );
    assert!(instructions.contains("Symbol tools"), "{initialize}");
    assert!(instructions.contains("CodeQuery and RQL"), "{initialize}");
    assert!(instructions.contains("repository policies"), "{initialize}");
    assert!(
        !instructions.contains("Semantic search finds"),
        "semantic search is disabled for this process: {initialize}"
    );
    assert!(instructions.chars().count() <= 2_000, "{initialize}");

    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );

    let list_tools = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        }),
    );
    let tools = list_tools["result"]["tools"]
        .as_array()
        .expect("tools array");
    let diff = tools
        .iter()
        .find(|tool| tool["name"] == "analyze_diff")
        .expect("diff tool");
    assert_eq!(
        diff["inputSchema"]["properties"]["call_edges"]["default"],
        "changed_lines"
    );
    assert_eq!(
        diff["inputSchema"]["properties"]["call_edges"]["enum"],
        json!(["changed_lines", "changed_files", "omit"])
    );
    assert_eq!(tool_names(tools), {
        let expected = vec![
            "search_symbols",
            "get_symbol_sources",
            "get_summaries",
            "scan_usages_by_location",
            "get_declarations_by_location",
            "get_definitions_by_location",
            "get_type_by_location",
            "rename_symbol",
            "usage_graph",
            "refresh",
            "update_paths",
            "update_to_revision",
            "activate_workspace",
            "get_active_workspace",
            "list_function_sources",
            "analyze_diff",
            "blast_radius",
            "cyclomatic_complexity",
            "missing_tests",
            "score_diff",
            "query_code_diagnostics",
            "query_code",
            "list_policies",
            "run_policy",
            "explain_policy",
            "flow_query",
            "get_symbol_locations",
            "get_symbol_ancestors",
            "most_relevant_files",
            "file_graph",
            "get_file_contents",
            "search_file_contents",
            "find_files_containing",
            "compute_cyclomatic_complexity",
            "compute_cognitive_complexity",
            "report_comment_density_for_code_unit",
            "report_exception_handling_smells",
            "report_comment_density_for_files",
            "analyze_git_hotspots",
            "report_test_assertion_smells",
            "report_structural_clone_smells",
            "report_long_method_and_god_object_smells",
            "report_dead_code_and_unused_abstraction_smells",
            "report_secret_like_code",
        ];
        expected
    });
    common::mcp_server::assert_tool_schema_omits_property(
        tools,
        "get_definitions_by_location",
        "include_tests",
    );
    common::mcp_server::assert_tool_schema_omits_property(
        tools,
        "get_declarations_by_location",
        "include_tests",
    );
    // #1575: ranking reports a per-file test verdict instead of taking a
    // boolean it could only honour by guessing.
    common::mcp_server::assert_tool_schema_omits_property(
        tools,
        "most_relevant_files",
        "include_tests",
    );
    assert_definition_lookup_schema_limits_and_requires_location(tools);
    assert_declaration_lookup_schema_limits_and_requires_location(tools);
    assert_tool_schema_contains_property(tools, "scan_usages_by_location", "targets");
    common::mcp_server::assert_tool_schema_omits_property(
        tools,
        "scan_usages_by_location",
        "max_duration_secs",
    );
    assert_scan_usages_location_schema(tools);
    assert_type_lookup_schema_limits_and_requires_location(tools);
    assert_rename_symbol_schema_requires_location_and_new_name(tools);
    let blast_radius = tools
        .iter()
        .find(|tool| tool["name"] == "blast_radius")
        .expect("blast_radius descriptor");
    assert_eq!(
        blast_radius["inputSchema"]["properties"]["max_scopes"]["default"],
        100
    );
    assert_eq!(
        blast_radius["inputSchema"]["properties"]["max_scopes"]["minimum"],
        1
    );
    assert_eq!(
        blast_radius["inputSchema"]["properties"]["max_scopes"]["maximum"],
        1000
    );
    assert!(blast_radius["outputSchema"].is_object());
    let cyclomatic_complexity = tools
        .iter()
        .find(|tool| tool["name"] == "cyclomatic_complexity")
        .expect("cyclomatic_complexity descriptor");
    assert_eq!(
        cyclomatic_complexity["inputSchema"]["properties"]["include_tests"]["default"],
        false
    );
    assert!(cyclomatic_complexity["outputSchema"].is_object());
    let missing_tests = tools
        .iter()
        .find(|tool| tool["name"] == "missing_tests")
        .expect("missing_tests descriptor");
    assert!(missing_tests["outputSchema"].is_object());
    let missing_tests_schema = missing_tests["outputSchema"].to_string();
    for closed_value in [
        "file_imports_then_exact_usages",
        "file_graph_narrowed_binding_reachability",
        "unresolved_changed_target",
        "open_binding_frontier",
        "unsupported_binding_boundary",
        "unproven_binding_edge",
        "reference_graph_cancelled",
        "reference_graph_stale",
    ] {
        assert!(
            missing_tests_schema.contains(closed_value),
            "missing_tests output schema omitted {closed_value}: {missing_tests_schema}"
        );
    }

    let list_resources = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1_1,
            "method": "resources/list"
        }),
    );
    assert_eq!(
        list_resources["result"]["resources"],
        json!([
            {
                "uri": "bifrost://agent-guidance/agents.md",
                "name": "bifrost-agents.md",
                "title": "Bifrost AGENTS.md guidance",
                "description": "Appendable agent instructions for Bifrost code-intelligence workflows.",
                "mimeType": "text/markdown",
                "annotations": {
                    "audience": ["user", "assistant"],
                    "priority": 0.8
                }
            },
            {
                "uri": "bifrost://query-code/steps",
                "name": "query-code-steps",
                "title": "query_code step reference",
                "description": "Every query_code step, one per line, as `name (input -> output): meaning`.",
                "mimeType": "text/plain",
                "annotations": { "audience": ["assistant"] }
            }
        ]),
        "{list_resources}"
    );

    let resource = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1_2,
            "method": "resources/read",
            "params": { "uri": "bifrost://agent-guidance/agents.md" }
        }),
    );
    assert_eq!(
        resource["result"]["contents"][0]["uri"], "bifrost://agent-guidance/agents.md",
        "{resource}"
    );
    assert_eq!(
        resource["result"]["contents"][0]["mimeType"], "text/markdown",
        "{resource}"
    );
    let guidance = resource["result"]["contents"][0]["text"]
        .as_str()
        .expect("resource guidance text");
    assert!(guidance.contains("get_summaries"), "{guidance}");
    assert!(guidance.contains("search_symbols"), "{guidance}");
    assert!(guidance.contains("get_symbol_sources"), "{guidance}");
    assert!(guidance.contains("scan_usages_by_location"), "{guidance}");

    let step_reference = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1_4,
            "method": "resources/read",
            "params": { "uri": "bifrost://query-code/steps" }
        }),
    );
    assert_eq!(
        step_reference["result"]["contents"],
        json!([{
            "uri": "bifrost://query-code/steps",
            "mimeType": "text/plain",
            "text": brokk_bifrost_rql::query::schema::query_step_reference()
        }])
    );

    let missing_resource = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1_3,
            "method": "resources/read",
            "params": { "uri": "bifrost://agent-guidance/missing.md" }
        }),
    );
    assert_eq!(
        missing_resource["error"]["code"], -32002,
        "{missing_resource}"
    );
    assert!(
        missing_resource["error"]["message"]
            .as_str()
            .expect("missing resource error message")
            .contains("Resource not found"),
        "{missing_resource}"
    );

    let ping = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "ping"
        }),
    );
    assert_eq!(json!({}), ping["result"]);

    let test_assertion_smells = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "report_test_assertion_smells",
                "arguments": {
                    "file_paths": ["SampleTest.java", "sample_spec.rb"]
                }
            }
        }),
    );
    let report = test_assertion_smells["result"]["structuredContent"]["report"]
        .as_str()
        .unwrap_or_else(|| panic!("report string: {test_assertion_smells}"));
    assert!(report.starts_with("## Test assertion smells"), "{report}");
    assert!(report.contains("self-comparison"), "{report}");
    assert!(report.contains("SampleTest.java"), "{report}");
    assert!(report.contains("sample_spec.rb"), "{report}");
    let assertion_contract = &test_assertion_smells["result"]["structuredContent"]["structured"];
    assert_eq!(assertion_contract["schema_id"], "bifrost.quality.findings");
    assert_eq!(assertion_contract["schema_version"], 1);
    assert_eq!(assertion_contract["finding_kind"], "test_assertion");
    assert!(assertion_contract["completion"]["input_complete"].is_boolean());
    assert!(assertion_contract["findings"][0]["evidence"]["subject"]["symbol"].is_string());
    assert!(assertion_contract["findings"][0]["evidence"]["source_sha256"].is_string());
    assert_eq!(
        assertion_contract["findings"][0]["evidence"]["location"]["status"],
        "exact"
    );

    let symbol_sources = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 7_1,
            "method": "tools/call",
            "params": {
                "name": "get_symbol_sources",
                "arguments": {
                    "symbols": ["SampleTest.sameValue"]
                }
            }
        }),
    );
    let source_preview = symbol_sources["result"]["content"][0]["text"]
        .as_str()
        .expect("source preview text");
    assert!(
        source_preview.starts_with("## SampleTest.sameValue\n\n- Location: SampleTest.java:"),
        "{source_preview}"
    );
    assert!(source_preview.contains("```text\n"), "{source_preview}");
    assert!(
        !source_preview.trim_start().starts_with('{'),
        "{source_preview}"
    );
    let source_text = symbol_sources["result"]["structuredContent"]["sources"][0]["text"]
        .as_str()
        .expect("source block text");
    assert!(!source_text.starts_with("6: "), "{source_text}");

    fs::write(
        fixture_root.path().join("PeerTest.java"),
        r#"
        public class PeerTest {
            int sameValue(int seed) {
                int amount = seed + 1;
                if (amount > 10) {
                    return amount * 2;
                }
                return amount - 3;
            }
        }
        "#,
    )
    .expect("write peer java fixture");
    fs::write(fixture_root.path().join("helpers.rs"), "fn helper() {}\n")
        .expect("write rust fixture");
    fs::write(fixture_root.path().join("main.rs"), "fn main() {}\n")
        .expect("write rust main fixture");

    let dead_code_smells = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "report_dead_code_and_unused_abstraction_smells",
                "arguments": {
                    "file_paths": ["helpers.rs", "main.rs"],
                    "fq_names": ["helpers.helper"]
                }
            }
        }),
    );
    let dead_code_report = dead_code_smells["result"]["structuredContent"]["report"]
        .as_str()
        .expect("dead code report string");
    assert!(
        dead_code_report.starts_with("## Dead code and unused abstraction smells"),
        "{dead_code_report}"
    );
    assert!(
        dead_code_report.contains("helpers.helper"),
        "{dead_code_report}"
    );

    let tracked_clone_inputs = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 7_2,
            "method": "tools/call",
            "params": {
                "name": "get_file_contents",
                "arguments": {
                    "file_paths": ["SampleClone.java", "PeerClone.java"]
                }
            }
        }),
    );
    assert_eq!(
        2,
        tracked_clone_inputs["result"]["structuredContent"]["files"]
            .as_array()
            .expect("tracked clone files array")
            .len()
    );
    sleep_for_mtime_tick();
    fs::write(
        fixture_root.path().join("SampleClone.java"),
        r#"
        public class SampleClone {
            int sameValue(int number) {
                int total = number + 1;
                if (total > 10) {
                    return total * 2;
                }
                return total - 3;
            }
        }
        "#,
    )
    .expect("rewrite clone java fixture");
    fs::write(
        fixture_root.path().join("PeerClone.java"),
        r#"
        public class PeerClone {
            int sameValue(int seed) {
                int result = seed + 1;
                if (result > 10) {
                    return result * 2;
                }
                return result - 3;
            }
        }
        "#,
    )
    .expect("rewrite peer java fixture");
    let refresh = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "refresh",
                "arguments": {}
            }
        }),
    );
    assert!(refresh["result"]["structuredContent"]["analyzed_files"].is_number());

    let clone_smells = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "report_structural_clone_smells",
                "arguments": {
                    "file_paths": ["SampleClone.java", "PeerClone.java"]
                }
            }
        }),
    );
    let clone_report = clone_smells["result"]["structuredContent"]["report"]
        .as_str()
        .expect("clone report string");
    assert!(
        clone_report.starts_with("## Structural clone smells"),
        "{clone_report}"
    );
    assert!(
        clone_report.contains("SampleClone.sameValue"),
        "{clone_report}"
    );
    assert!(
        clone_report.contains("PeerClone.sameValue"),
        "{clone_report}"
    );
    let clone_contract = &clone_smells["result"]["structuredContent"]["structured"];
    assert_eq!(clone_contract["finding_kind"], "structural_clone");
    assert!(clone_contract["findings"][0]["primary"]["subject"]["symbol"].is_string());
    assert!(clone_contract["findings"][0]["peer"]["subject"]["symbol"].is_string());
    assert_eq!(
        clone_contract["findings"][0]["primary"]["location"]["status"],
        "exact"
    );
    assert_eq!(
        clone_contract["findings"][0]["peer"]["location"]["status"],
        "exact"
    );

    let secret_file = fixture_root.path().join("config.properties");
    fs::write(
        &secret_file,
        "aws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    )
    .expect("write secret fixture");
    let repo = git2::Repository::open(fixture_root.path()).expect("open fixture repo");
    let mut index = repo.index().expect("repo index");
    index
        .add_path(std::path::Path::new("config.properties"))
        .expect("add secret file");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let head_commit = repo
        .head()
        .expect("repo head")
        .target()
        .and_then(|oid| repo.find_commit(oid).ok())
        .expect("head commit");
    let sig = git2::Signature::now("Test User", "test@example.com").expect("signature");
    repo.commit(
        Some("HEAD"),
        &sig,
        &sig,
        "add secret",
        &tree,
        &[&head_commit],
    )
    .expect("commit secret");
    let refresh_after_secret = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "refresh",
                "arguments": {}
            }
        }),
    );
    assert!(refresh_after_secret["result"]["structuredContent"]["analyzed_files"].is_number());

    let secret_scan = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "report_secret_like_code",
                "arguments": {
                    "max_findings": 10,
                    "max_commits": 10
                }
            }
        }),
    );
    let secret_report = secret_scan["result"]["structuredContent"]["report"]
        .as_str()
        .expect("secret report string");
    assert!(
        secret_report.starts_with("## brokk-secret-scan"),
        "{secret_report}"
    );
    assert!(
        secret_report.contains("config.properties"),
        "{secret_report}"
    );
    assert!(
        !secret_report.contains("AKIAIOSFODNN7EXAMPLE"),
        "{secret_report}"
    );
    assert!(
        !secret_report.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        "{secret_report}"
    );

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn cognitive_complexity_reports_every_supported_language_in_one_mcp_call() {
    let workspace = InlineTestProject::new()
        .file(
            "main.go",
            "package main\nfunc goBusy(a, b bool) { if a { if b {} } }\n",
        )
        .file(
            "main.c",
            "int cBusy(int a, int b) { if (a) { if (b) return 1; } return 0; }\n",
        )
        .file(
            "main.cpp",
            "int cppBusy(int a, int b) { if (a) { if (b) return 1; } return 0; }\n",
        )
        .file(
            "main.js",
            "function jsBusy(a, b) { if (a) { if (b) return 1; } return 0; }\n",
        )
        .file(
            "view.jsx",
            "function jsxBusy(a, b) { if (a) { if (b) return <span />; } return null; }\n",
        )
        .file(
            "main.ts",
            "function tsBusy(a: boolean, b: boolean) { if (a) { if (b) return 1; } return 0; }\n",
        )
        .file(
            "view.tsx",
            "function tsxBusy(a: boolean, b: boolean) { if (a) { if (b) return <span />; } return null; }\n",
        )
        .file(
            "main.php",
            "<?php function phpBusy($a, $b) { if ($a) { if ($b) return 1; } return 0; }\n",
        )
        .file(
            "Main.scala",
            "def scalaBusy(a: Boolean, b: Boolean): Int = { if (a) { if (b) 1 else 0 } else 0 }\n",
        )
        .file(
            "Service.cs",
            "class Service { int csharpBusy(bool a, bool b) { if (a) { if (b) return 1; } return 0; } }\n",
        )
        .build();
    let file_paths = [
        "main.go",
        "main.c",
        "main.cpp",
        "main.js",
        "view.jsx",
        "main.ts",
        "view.tsx",
        "main.php",
        "Main.scala",
        "Service.cs",
    ];

    let mut child = spawn_server(workspace.root(), "slopcop", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "compute_cognitive_complexity",
                "arguments": {
                    "file_paths": file_paths,
                    "threshold": 1
                }
            }
        }),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_eq!(
        response["result"]["structuredContent"]["truncated"], false,
        "{response}"
    );
    let report = response["result"]["structuredContent"]["report"]
        .as_str()
        .expect("cognitive complexity report");
    for function in [
        "goBusy",
        "cBusy",
        "cppBusy",
        "jsBusy",
        "jsxBusy",
        "tsBusy",
        "tsxBusy",
        "phpBusy",
        "scalaBusy",
        "csharpBusy",
    ] {
        assert!(
            report.contains(&format!("{function}: 3")),
            "missing {function} from report:\n{report}"
        );
    }

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn complexity_tools_publish_structured_rows_paging_and_reject_a_zero_limit() {
    let workspace = InlineTestProject::new()
        .file(
            "src/lib.rs",
            "pub fn busy(a: bool, b: bool) -> i32 {\n    if a && b { 1 } else if a { 2 } else { 3 }\n}\n\npub fn flat() -> i32 {\n    1\n}\n",
        )
        .file(
            "src/other.rs",
            "pub fn other(a: bool) -> i32 {\n    if a { 1 } else { 2 }\n}\n",
        )
        .file(
            "src/tests/check_test.rs",
            "pub fn checks(a: bool) -> i32 {\n    if a { 1 } else { 2 }\n}\n",
        )
        .build();

    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    );
    let tools = listed["result"]["tools"].as_array().expect("tools");
    for name in [
        "compute_cyclomatic_complexity",
        "compute_cognitive_complexity",
    ] {
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == name)
            .expect("complexity descriptor");
        let properties = &tool["inputSchema"]["properties"];
        assert_eq!(properties["include_tests"]["default"], false, "{tool}");
        assert_eq!(properties["include_all"]["default"], false, "{tool}");
        assert_eq!(properties["limit"]["minimum"], 1, "{tool}");
        assert!(tool["inputSchema"].get("required").is_none(), "{tool}");
    }

    let workspace_root = workspace.root().display().to_string();
    let mut call = |id: u64, name: &str, arguments: Value| {
        round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
        )
    };

    for (id, name) in [
        (10, "compute_cyclomatic_complexity"),
        (11, "compute_cognitive_complexity"),
    ] {
        // No `file_paths`: the whole workspace. Tests are excluded by default.
        let response = call(id, name, json!({ "threshold": 1, "include_all": true }));
        assert_eq!(response["result"]["isError"], false, "{response}");
        let result = &response["result"]["structuredContent"];
        assert_eq!(result["complete"], true, "{result}");
        assert_eq!(result["scope"]["whole_workspace"], true, "{result}");
        let paths: Vec<&str> = result["functions"]
            .as_array()
            .expect("functions")
            .iter()
            .map(|row| row["path"].as_str().expect("path"))
            .collect();
        assert!(!paths.contains(&"src/tests/check_test.rs"), "{result}");
        assert_eq!(paths.len(), 3, "{result}");
        assert_eq!(result["summary"]["test_functions_excluded"], 1, "{result}");
        assert_eq!(
            result["page"]["total"],
            result["summary"]["functions_matching"]
        );
        assert_eq!(result["page"]["truncated"], false, "{result}");
        let row = &result["functions"][0];
        assert!(
            row["declaration_id"]
                .as_str()
                .expect("id")
                .starts_with("decl:v1:"),
            "{row}"
        );
        assert_eq!(row["is_test"], false, "{row}");

        let second = call(
            id + 10,
            name,
            json!({ "include_all": true, "limit": 1, "offset": 1, "include_tests": true }),
        );
        let page = &second["result"]["structuredContent"];
        assert_eq!(page["page"]["returned"], 1, "{page}");
        assert_eq!(page["page"]["total"], 4, "{page}");
        assert_eq!(page["page"]["next_offset"], 2, "{page}");
        assert_eq!(page["page"]["truncated"], true, "{page}");
        assert_eq!(page["truncated"], true, "{page}");

        let zero = call(id + 20, name, json!({ "limit": 0 }));
        assert_eq!(zero["error"]["code"], -32602, "{zero}");

        // The absolute workspace root selects the whole workspace, like `.`;
        // it is not a blank selector.
        let root = call(
            id + 30,
            name,
            json!({ "file_paths": [workspace_root], "threshold": 1, "include_all": true }),
        );
        assert_eq!(root["result"]["isError"], false, "{root}");
        let by_root = &root["result"]["structuredContent"];
        assert_eq!(by_root["complete"], true, "{name}: {by_root}");
        assert_eq!(
            by_root["functions"].as_array().map(Vec::len),
            Some(3),
            "{name}: {by_root}"
        );
        assert!(
            by_root["scope"].get("invalid_paths").is_none(),
            "{name}: {by_root}"
        );
    }

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[hardwon(
    "064ceb22f0c2: the default bifrost launch had stopped starting the MCP searchtools server"
)]
fn bifrost_defaults_to_cwd_searchtools_server() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::write(
        fixture_root.path().join("DefaultRoot.java"),
        "public class DefaultRoot {}\n",
    )
    .expect("write java fixture");
    let repo = git2::Repository::init(fixture_root.path()).expect("init fixture repo");
    let mut index = repo.index().expect("repo index");
    index
        .add_path(std::path::Path::new("DefaultRoot.java"))
        .expect("add java file");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let sig = git2::Signature::now("Test User", "test@example.com").expect("signature");
    repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
        .expect("initial commit");

    let mut child = spawn_server_no_args(fixture_root.path());

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let active_workspace = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_active_workspace",
                "arguments": {}
            }
        }),
    );
    assert_same_canonical_path(
        active_workspace["result"]["structuredContent"]["workspace_path"]
            .as_str()
            .expect("workspace path"),
        fixture_root.path(),
    );

    let list_symbols = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "list_symbols",
                "arguments": { "file_patterns": ["DefaultRoot.java"] }
            }
        }),
    );
    assert_eq!(list_symbols["result"]["isError"], true, "{list_symbols}");
    assert_eq!(
        list_symbols["result"]["content"][0]["text"],
        "Unknown tool: list_symbols"
    );

    let symbol_sources = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "get_symbol_sources",
                "arguments": { "symbols": ["DefaultRoot.java"] }
            }
        }),
    );
    assert_eq!(
        symbol_sources["result"]["isError"], false,
        "{symbol_sources}"
    );
    assert_eq!(
        symbol_sources["result"]["structuredContent"]["sources"][0]["path"],
        "DefaultRoot.java"
    );
    let source_preview = symbol_sources["result"]["content"][0]["text"]
        .as_str()
        .expect("source preview text");
    assert!(
        source_preview.contains("## DefaultRoot.java"),
        "{source_preview}"
    );
    assert!(
        source_preview.contains("- Location: DefaultRoot.java:1.."),
        "{source_preview}"
    );
    assert!(source_preview.contains("```text\n"), "{source_preview}");

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn bifrost_mcp_query_code_transports_explain_and_profile_reports() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::write(fixture_root.path().join("App.java"), "class App {}\n").expect("write fixture");
    let mut child = spawn_server(fixture_root.path(), "extended", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let explain = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "query_code",
                "arguments": {
                    "execution_mode": "explain",
                    "match": {"kind": "class", "name": "App"}
                }
            }
        }),
    );
    assert_eq!(explain["result"]["isError"], false, "{explain}");
    assert_eq!(
        explain["result"]["structuredContent"]["format"],
        "bifrost_code_query_explain/v1"
    );
    assert!(
        explain["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("planning only")),
        "{explain}"
    );

    let profile = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "query_code",
                "arguments": {
                    "execution_mode": "profile",
                    "match": {"kind": "class", "name": "App"}
                }
            }
        }),
    );
    assert_eq!(profile["result"]["isError"], false, "{profile}");
    assert_eq!(
        profile["result"]["structuredContent"]["format"],
        "bifrost_code_query_profile/v3"
    );
    assert_eq!(
        profile["result"]["structuredContent"]["result"]["results"][0]["kind"],
        "class"
    );
    assert!(
        profile["result"]["structuredContent"]["operators"]
            .as_array()
            .is_some_and(|operators| !operators.is_empty()),
        "{profile}"
    );

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
#[hardwon("#13216: long MCP flow runs reported no progress")]
fn run_policy_progress_names_flow_phases() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "App.java",
            include_str!("fixtures/policy-flow-progress/App.java"),
        )
        .file(
            "policy.rqlp",
            include_str!("fixtures/policy-flow-progress/policy.rqlp"),
        )
        .build();
    let mut child = spawn_server(project.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    // A cold server answers a workspace-dependent call at once with
    // `workspace_not_ready` (#13391). `round_trip` retries readiness probes
    // until the analyzer is ready or its build failed, so wait for it first.
    let probe = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_active_workspace", "arguments": {}}}),
    );
    assert_eq!(
        probe["result"]["structuredContent"]["analyzer_ready"], true,
        "{probe}"
    );
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {"policy_files": ["policy.rqlp"], "evaluation_date": "2026-11-15"},
                "_meta": {"progressToken": "flow-progress"}
            }
        }),
    );
    let (response, progress) = read_response_collecting_progress(&mut reader, &mut stderr, 2);
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_progress_is_monotonic(&progress);
    assert!(
        progress
            .iter()
            .all(|p| p["progressToken"] == "flow-progress"),
        "{progress:?}"
    );
    let phases = progress
        .iter()
        .filter_map(|p| p["message"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        phases
            .iter()
            .filter(|phase| **phase == "discovering value flow for test.flow-progress")
            .count(),
        1,
        "one discovery phase covers every root: {progress:?}"
    );
    let mut next = 0;
    for expected in [
        "preparing 1 flow policies",
        "compiling flow policy test.flow-progress",
        "binding observation endpoints of test.flow-progress",
        "binding origin endpoints of test.flow-progress",
        "discovering value flow for test.flow-progress",
        "planning flow batches",
        "seeding flow store channels",
        "solving flow batch 1 of 1 (1 policies)",
        "projecting flow witnesses and findings",
        "assembling the policy report",
    ] {
        let offset = phases[next..]
            .iter()
            .position(|phase| *phase == expected)
            .unwrap_or_else(|| panic!("missing ordered phase {expected:?}: {progress:?}"));
        next += offset + 1;
    }
    child.kill().expect("stop server");
    child.wait().expect("reap server");
}

#[test]
#[hardwon("#13215: incomplete flow runs and unresolved empty roles were labeled clean")]
#[hardwon("#17476: a content gap on an empty endpoint role was reported as an execution failure")]
fn bifrost_mcp_run_policy_distinguishes_inconclusive_and_unresolved_roles() {
    // Keep this test self-contained: the public MCP test cannot embed the
    // private flow-evidence fixtures. These mirror the unresolved- and
    // absent-origin golden policies so the three verdicts stay covered here.
    const GAP: &str = r#"(policy :schema-version 1 :id "test.zero-partial" :name "Zero partial" :message "flow" :severity warning
 :analysis (analysis :type flow :mode may :call-modeling (call-modeling :unmodeled paranoid)
 :origins (endpoint-set :entries [(origin :id input :display-name "unresolved missing" :selector (rql :schema-version 1 (language java (call-bindings (call-shape (call :callee (name "missing")))))) :bind return-value)])
 :observations (endpoint-set :entries [(observation :id output :display-name "sink" :selector (rql :schema-version 1 (language java (call :callee (name "sink")))) :observed-operand (argument :index 0))])))
"#;
    const CONTROL: &str = r#"(policy :schema-version 1 :id "test.zero-partial" :name "Zero partial" :message "flow" :severity warning
 :analysis (analysis :type flow :mode may :call-modeling (call-modeling :unmodeled paranoid)
 :origins (endpoint-set :entries [(origin :id input :display-name "unresolved missing" :selector (rql :schema-version 1 (language java (call-bindings (call-shape (call :callee (name "absent")))))) :bind return-value)])
 :observations (endpoint-set :entries [(observation :id output :display-name "sink" :selector (rql :schema-version 1 (language java (call :callee (name "sink")))) :observed-operand (argument :index 0))])))
"#;
    let mixed = GAP.replace(
        "(call-bindings (call-shape (call :callee (name \"missing\"))))",
        "(union (call :callee (name \"source\")) (call-bindings (call-shape (call :callee (name \"missing\")))))",
    );
    assert_ne!(mixed, GAP);
    let project = InlineTestProject::with_language(Language::Java)
        .file("App.java", "class App { static Object source() { return null; } static void sink(Object x) {} void run(Unknown receiver) { source(); sink(receiver.missing()); } }")
        .file("gap.rqlp", GAP)
        .file("control.rqlp", CONTROL)
        .file("mixed.rqlp", &mixed)
        .build();
    let mut child = spawn_server(project.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    for (index, (policy, status, exit, completion, sources)) in [
        ("gap.rqlp", "inconclusive", 0, "inconclusive", 0),
        ("control.rqlp", "clean", 0, "complete", 0),
        ("mixed.rqlp", "inconclusive", 0, "inconclusive", 1),
    ]
    .into_iter()
    .enumerate()
    {
        let response = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0", "id": index + 1, "method": "tools/call",
                "params": { "name": "run_policy", "arguments": {
                    "policy_files": [policy], "evaluation_date": "2026-11-15"
                }}
            }),
        );
        assert_eq!(response["result"]["isError"], false, "{response}");
        let result = &response["result"]["structuredContent"];
        assert_eq!(result["status"], status, "{result}");
        assert_eq!(result["exit_status"], exit, "{result}");
        let run = &result["report"]["runs"][0];
        assert_eq!(run["completion"]["type"], completion, "{run}");
        if completion == "inconclusive" {
            assert_eq!(run["completion"]["reasons"], json!(["partial_discovery"]));
        }
        let metrics = run["work"]["metrics"].as_array().expect("metrics");
        for (name, count) in [
            ("taint.compiled_source_endpoints", sources),
            ("taint.compiled_sink_endpoints", 1),
        ] {
            assert_eq!(
                metrics
                    .iter()
                    .find(|m| m["name"] == name)
                    .expect("endpoint metric")["value"],
                count,
                "{run}"
            );
        }
    }
    child.kill().expect("stop server");
    child.wait().expect("reap server");
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn bifrost_mcp_run_policy_uses_the_active_snapshot_and_durable_suppressions() {
    let initial = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", "def harmless(value):\n    return value\n")
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .build();
    let switched = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", MCP_POLICY_APP)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .build();
    let evaluation_date = "2026-07-27";
    let expected = evaluate_policy_files(
        switched.root(),
        &[PathBuf::from("policies/dynamic-eval.rqlp")],
        &PolicyEvaluationOptions::new(evaluation_date.parse().expect("fixed evaluation date"))
            .with_fail_on(PolicyFailOn::Warning),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("direct policy evaluation");
    assert_eq!(expected.exit_status(), 1);
    let mut expected_report =
        serde_json::to_value(expected.report()).expect("serialize direct report");
    mask_batch_remaining_ms(&mut expected_report);

    let mut child = spawn_server(initial.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let list_tools = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    );
    assert!(
        tool_names(
            list_tools["result"]["tools"]
                .as_array()
                .expect("tools array")
        )
        .contains(&"run_policy"),
        "{list_tools}"
    );

    let activate = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "activate_workspace",
                "arguments": {
                    "workspace_path": switched.root().display().to_string()
                }
            }
        }),
    );
    assert_eq!(activate["result"]["isError"], false, "{activate}");
    assert_same_canonical_path(
        activate["result"]["structuredContent"]["workspace_path"]
            .as_str()
            .expect("activated workspace"),
        switched.root(),
    );

    let baseline = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": ["policies/dynamic-eval.rqlp"],
                    "evaluation_date": evaluation_date,
                    "fail_on": "warning"
                }
            }
        }),
    );
    assert_eq!(baseline["result"]["isError"], false, "{baseline}");
    let structured = &baseline["result"]["structuredContent"];
    // A log-safe hash of the request id, so a policy report found in a log can
    // be traced back to the call that produced it without the raw
    // client-controlled id ever being written down. Asserted here, over the
    // wire, because the feature landed as a unit test against one host while
    // the other host serves by default -- which is how it would go missing.
    let correlation = structured["request_correlation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("run_policy must report a correlation id: {baseline}"));
    assert!(
        correlation.starts_with("sha256:") && correlation.len() > "sha256:".len(),
        "correlation id must be a hash, not the raw request id: {correlation}"
    );
    assert_sha256_correlation(correlation);
    assert_eq!(structured["status"], "finding", "{baseline}");
    assert_eq!(structured["exit_status"], 1, "{baseline}");
    let mut baseline_report = structured["report"].clone();
    mask_batch_remaining_ms(&mut baseline_report);
    assert_eq!(baseline_report, expected_report, "{baseline}");
    assert_eq!(
        structured["report"]["schema_version"],
        brokk_bifrost_policy::PolicyReportDocument::SCHEMA_VERSION
    );
    assert_eq!(
        structured["report"]["execution"]["stage_timings"],
        json!([])
    );
    // Stage attribution is an explicit opt-in sibling (#2611): by default the
    // result carries no `stage_timings` key at all.
    assert!(
        structured.get("stage_timings").is_none(),
        "timings must be requested explicitly: {baseline}"
    );
    assert_eq!(
        structured["report"]["evaluation"]["evaluation_date"],
        evaluation_date
    );
    assert_eq!(
        structured["report"]["runs"][0]["findings"][0]["primary"]["path"],
        "src/app.py"
    );

    let attributed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": ["policies/dynamic-eval.rqlp"],
                    "evaluation_date": evaluation_date,
                    "fail_on": "warning",
                    "include_stage_timings": true
                }
            }
        }),
    );
    assert_eq!(attributed["result"]["isError"], false, "{attributed}");
    let attributed = &attributed["result"]["structuredContent"];
    // Requested timings ride beside the report as `stage_timings`, plus
    // per-policy splits inside each run's work: `evaluation.elapsed_ms`
    // (#2893), the four disjoint `units.*_ms` phases for a policy that ran
    // unit by unit, and one `cpu.<phase>.available` count per #9947 phase
    // (0 when the phase was not sampled), and the schedule-dependent
    // `evaluation.peak_tracked_bytes` (#15244). The index review (#16294) is
    // a timing-gated top-level section, not a per-run metric. With those
    // removed the report is the unattributed run's. Reports list metrics by
    // name.
    const POLICY_TIMING_METRICS: [(&str, &str); 11] = [
        ("cpu.compilation.available", "count"),
        ("cpu.compilation_exclusive.available", "count"),
        ("cpu.output_recompute.available", "count"),
        ("cpu.refusal_fallback.available", "count"),
        ("cpu.selector_binding.available", "count"),
        ("evaluation.elapsed_ms", "milliseconds"),
        ("evaluation.peak_tracked_bytes", "bytes"),
        ("units.lookup_replay_ms", "milliseconds"),
        ("units.prefetch_ms", "milliseconds"),
        ("units.recompute_ms", "milliseconds"),
        ("units.verify_ms", "milliseconds"),
    ];
    let mut report_without_timings = attributed["report"].clone();
    let mut removed_timings = Vec::new();
    for (index, run) in report_without_timings["runs"]
        .as_array_mut()
        .expect("attributed runs")
        .iter_mut()
        .enumerate()
    {
        let metrics = run["work"]["metrics"].as_array_mut().expect("work metrics");
        removed_timings.extend(
            metrics
                .extract_if(.., |metric| {
                    POLICY_TIMING_METRICS
                        .iter()
                        .any(|(name, _)| metric["name"] == *name)
                })
                .map(|metric| (metric["name"].clone(), metric["unit"].clone())),
        );
        // The metrics' own bytes count toward the run's retained size, so
        // that one field is larger than the baseline's by the metrics'
        // serialized footprint.
        let baseline_bytes = expected_report["runs"][index]["work"]["retained_report_bytes"]
            .as_u64()
            .expect("baseline retained bytes");
        let attributed_bytes = run["work"]["retained_report_bytes"]
            .as_u64()
            .expect("attributed retained bytes");
        assert!(
            attributed_bytes > baseline_bytes,
            "{attributed_bytes} vs {baseline_bytes}: {attributed}"
        );
        run["work"]["retained_report_bytes"] = json!(baseline_bytes);
    }
    assert_eq!(
        removed_timings,
        POLICY_TIMING_METRICS
            .iter()
            .map(|(name, unit)| (json!(name), json!(unit)))
            .collect::<Vec<_>>(),
        "{attributed}"
    );
    // #16294 measures the index the run read under `--policy-timings` only;
    // a direct evaluation does not carry it.
    let index_review = report_without_timings
        .as_object_mut()
        .expect("attributed report object")
        .remove("index")
        .expect("timed report carries the index review");
    assert!(index_review.is_object(), "{index_review}");
    mask_batch_remaining_ms(&mut report_without_timings);
    assert_eq!(report_without_timings, expected_report, "{attributed}");
    assert_eq!(
        attributed["report"]["execution"]["stage_timings"],
        json!([])
    );
    let attribution_stages = attributed["stage_timings"]
        .as_array()
        .expect("requested stage timings")
        .iter()
        .map(|timing| timing["stage"].as_str().expect("stage name").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        attribution_stages,
        vec![
            "policy_selection",
            "suppression_preflight",
            "workspace_snapshot",
            "policy_registration",
            "policy_preparation",
            "policy_evaluation",
            "report_construction",
        ],
        "{attributed}"
    );

    let policy_id = structured["report"]["rules"][0]["policy_id"].clone();
    let policy_hash = structured["report"]["rules"][0]["policy_hash"].clone();
    let finding_id = structured["report"]["runs"][0]["findings"][0]["id"].clone();
    let suppression_path = switched.root().join("reviews/accepted.json");
    fs::create_dir_all(suppression_path.parent().expect("suppression parent"))
        .expect("create suppression directory");
    fs::write(
        &suppression_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "suppressions": [{
                "policy_id": policy_id,
                "finding_id": finding_id,
                "identity_stability": "strong",
                "status": "accepted",
                "reason": "Reviewed through MCP",
                "policy_hash_at_acceptance": policy_hash,
                "accepted_by": "mcp-review",
                "accepted_at": "2026-07-01",
                "expires_at": evaluation_date
            }]
        }))
        .expect("serialize suppressions"),
    )
    .expect("write suppressions");

    let suppressed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": ["policies/dynamic-eval.rqlp"],
                    "suppression_file": "reviews/accepted.json",
                    "evaluation_date": evaluation_date
                }
            }
        }),
    );
    let suppressed = &suppressed["result"]["structuredContent"];
    assert_eq!(suppressed["status"], "clean");
    assert_eq!(
        suppressed["report"]["runs"][0]["completion"]["type"],
        "complete"
    );
    assert_eq!(suppressed["exit_status"], 0);
    assert_eq!(
        suppressed["report"]["runs"][0]["findings"][0]["id"],
        finding_id
    );
    assert_eq!(
        suppressed["report"]["runs"][0]["findings"][0]["suppression"]["status"],
        "accepted"
    );
    assert_eq!(suppressed["report"]["suppressions"][0]["applied"], true);

    let expired = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": ["policies/dynamic-eval.rqlp"],
                    "suppression_file": "reviews/accepted.json",
                    "evaluation_date": "2026-07-28"
                }
            }
        }),
    );
    assert_eq!(
        expired["result"]["structuredContent"]["status"], "finding",
        "{expired}"
    );
    assert_eq!(
        expired["result"]["structuredContent"]["report"]["suppressions"][0]["temporal_state"],
        "expired",
        "{expired}"
    );

    fs::write(&suppression_path, "{ invalid suppression json").expect("invalidate suppressions");
    let invalid_suppression = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": ["policies/dynamic-eval.rqlp"],
                    "suppression_file": "reviews/accepted.json",
                    "evaluation_date": evaluation_date
                }
            }
        }),
    );
    assert_eq!(
        invalid_suppression["result"]["structuredContent"]["status"], "unreliable",
        "{invalid_suppression}"
    );
    assert_eq!(
        invalid_suppression["result"]["structuredContent"]["exit_status"],
        2
    );
    assert_eq!(
        invalid_suppression["result"]["structuredContent"]["report"]["diagnostics"][0]["code"],
        "suppression-load-failed"
    );

    for (id, arguments) in [
        (
            7,
            json!({
                "policy_files": ["../outside.rqlp"],
                "evaluation_date": evaluation_date
            }),
        ),
        (
            8,
            json!({
                "policy_files": ["policies/dynamic-eval.rqlp"],
                "evaluation_date": "2026-02-30"
            }),
        ),
        (9, json!({ "policy_files": ["policies/dynamic-eval.rqlp"] })),
    ] {
        let invalid = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "run_policy", "arguments": arguments }
            }),
        );
        assert_eq!(invalid["error"]["code"], -32602, "{invalid}");
    }

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

/// Malformed suppressions are configuration input, not analyzer input. The
/// RMCP host must return their canonical report before it waits for the cold
/// watcher/snapshot, while retaining the wire correlation contract.
#[test]
#[hardwon("65092f1ba920: malformed suppressions must fail before waiting for deferred readiness")]
fn rmcp_run_policy_malformed_suppressions_fail_before_readiness() {
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", "def harmless(value):\n    return value\n")
        .file(".bifrost/suppressions.json", "{ malformed")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        malformed_run_policy_request(1),
    );
    assert_compact_malformed_run_policy_reply(&response, false);

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Task-capable clients must still receive the immediate canonical report;
/// malformed configuration cannot be parked behind a task handle.
#[test]
#[hardwon("65092f1ba920: malformed suppressions must never create an asynchronous MCP task")]
fn task_capable_rmcp_run_policy_malformed_suppressions_is_not_a_task() {
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", "def harmless(value):\n    return value\n")
        .file(".bifrost/suppressions.json", "{ malformed")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    discover_tasks_server(&mut stdin, &mut reader, &mut stderr);

    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        stateless_malformed_run_policy_request(1),
    );
    assert_compact_malformed_run_policy_reply(&response, true);

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn bifrost_mcp_lists_and_runs_built_in_policies() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", MCP_POLICY_APP)
        .build();
    let mut child = spawn_server(project.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_policies", "arguments": {} }
        }),
    );
    assert_eq!(listed["result"]["isError"], false, "{listed}");
    let catalog = &listed["result"]["structuredContent"];
    // Schema 2 records the authored catalog identity and the executable
    // identity as separate fields; a shipped policy with no deferred locator
    // records both.
    assert_eq!(catalog["schema_version"], 2);
    let packs = catalog["packs"].as_array().expect("policy packs");
    assert_eq!(packs.len(), 4);
    assert_eq!(packs[3]["id"], "bifrost.effects");
    assert_eq!(
        packs[3]["policies"]
            .as_array()
            .expect("effects policies")
            .len(),
        10
    );
    assert_eq!(packs[0]["id"], "bifrost.code-smells");
    let code_smells_policies = packs[0]["policies"]
        .as_array()
        .expect("code-smells policies");
    assert_eq!(code_smells_policies.len(), 30);
    assert!(code_smells_policies.iter().all(|policy| {
        policy["authored_hash"].as_str().is_some()
            && policy["resolved_semantic_hash"]
                .as_str()
                .is_some_and(|hash| Some(hash) == policy["authored_hash"].as_str())
    }));
    assert!(
        code_smells_policies
            .iter()
            .any(|policy| policy["id"] == "bifrost.correctness.c-self-assignment")
    );
    assert!(
        code_smells_policies
            .iter()
            .any(|policy| policy["id"] == "bifrost.correctness.unreachable-statement")
    );
    assert_eq!(packs[1]["id"], "bifrost.correctness");
    let resource_lifecycle_policies = packs[1]["policies"]
        .as_array()
        .expect("correctness policies");
    assert_eq!(resource_lifecycle_policies.len(), 1);
    assert!(
        resource_lifecycle_policies
            .iter()
            .any(|policy| policy["id"] == "bifrost.correctness.resource-lifecycle")
    );
    assert_eq!(packs[2]["id"], "bifrost.security");
    let security_policies = packs[2]["policies"].as_array().expect("security policies");
    // The pack carries the two JVM policies and the Python
    // process-input-to-os-system policy, plus the declared-storage family:
    // one stored-request-to-SQL policy and one store-requires-validation
    // policy for each of the thirteen supported languages. Those 26 are
    // opt-in, so a run activates them only when a policy-id selector names
    // them, and they defer their workspace-authored endpoint-set imports, so
    // the catalog records no resolved hash for them.
    assert_eq!(security_policies.len(), 29);
    let opt_in = security_policies
        .iter()
        .filter(|policy| policy["activation"] == "opt-in")
        .collect::<Vec<_>>();
    assert_eq!(opt_in.len(), 26);
    assert!(
        opt_in
            .iter()
            .all(|policy| policy["resolved_semantic_hash"].is_null())
    );
    assert!(
        security_policies.iter().any(|policy| {
            policy["id"] == "bifrost.security.java.system-getenv-to-runtime-exec"
        })
    );
    assert!(
        security_policies
            .iter()
            .any(|policy| policy["id"] == "bifrost.security.python.stored-request-to-sql")
    );
    assert!(security_policies.iter().any(|policy| {
        policy["id"] == "bifrost.security.python.process-input-to-os-system"
            && policy["activation"] != "opt-in"
    }));

    let run = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_ids": ["bifrost.correctness.dynamic-evaluation"],
                    "evaluation_date": "2026-07-28",
                    "fail_on": "warning"
                }
            }
        }),
    );
    assert_eq!(run["result"]["isError"], false, "{run}");
    let structured = &run["result"]["structuredContent"];
    assert_eq!(structured["status"], "finding", "{run}");
    assert_eq!(
        structured["report"]["runs"][0]["policy_id"],
        "bifrost.correctness.dynamic-evaluation"
    );
    assert_eq!(
        structured["report"]["runs"][0]["findings"][0]["primary"]["path"],
        "src/app.py"
    );

    let category = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_categories": ["correctness"],
                    "evaluation_date": "2026-07-28",
                    "fail_on": "never"
                }
            }
        }),
    );
    let category_ids = category["result"]["structuredContent"]["report"]["runs"]
        .as_array()
        .expect("category runs")
        .iter()
        .map(|run| run["policy_id"].as_str().expect("category policy id"))
        .collect::<Vec<_>>();
    assert_eq!(
        category_ids,
        vec![
            "bifrost.correctness.c-self-assignment",
            "bifrost.correctness.contradictory-condition",
            "bifrost.correctness.discarded-pure-result",
            "bifrost.correctness.dynamic-evaluation",
            "bifrost.correctness.empty-failure-handler",
            "bifrost.correctness.failed-swap",
            "bifrost.correctness.go-nil-dereference",
            "bifrost.correctness.go-wrong-error-on-failure-path",
            "bifrost.correctness.identical-conditional-branches",
            "bifrost.correctness.ignored-status-result",
            "bifrost.correctness.local-self-assignment",
            "bifrost.correctness.loop-body-never-repeats",
            "bifrost.correctness.overwritten-unread-value",
            "bifrost.correctness.python-absent-member",
            "bifrost.correctness.python-absent-member-conditional",
            "bifrost.correctness.rayon-in-blocking-lazy-init",
            "bifrost.correctness.redundant-boolean-branches",
            "bifrost.correctness.repeated-branch-condition",
            "bifrost.correctness.resource-lifecycle",
            "bifrost.correctness.unreachable-statement",
            "bifrost.correctness.unsafe-deserialization"
        ],
        "{category}"
    );

    let pack = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_packs": ["bifrost.code-smells"],
                    "evaluation_date": "2026-07-28",
                    "fail_on": "never"
                }
            }
        }),
    );
    let pack_runs = pack["result"]["structuredContent"]["report"]["runs"]
        .as_array()
        .expect("pack runs");
    let pack_ids = pack_runs
        .iter()
        .map(|run| run["policy_id"].as_str().expect("pack policy id"))
        .collect::<Vec<_>>();
    assert_eq!(
        pack_ids,
        vec![
            "bifrost.correctness.c-self-assignment",
            "bifrost.correctness.contradictory-condition",
            "bifrost.correctness.discarded-pure-result",
            "bifrost.correctness.dynamic-evaluation",
            "bifrost.correctness.empty-failure-handler",
            "bifrost.correctness.failed-swap",
            "bifrost.correctness.go-nil-dereference",
            "bifrost.correctness.go-wrong-error-on-failure-path",
            "bifrost.correctness.identical-conditional-branches",
            "bifrost.correctness.ignored-status-result",
            "bifrost.correctness.local-self-assignment",
            "bifrost.correctness.loop-body-never-repeats",
            "bifrost.correctness.overwritten-unread-value",
            "bifrost.correctness.python-absent-member",
            "bifrost.correctness.python-absent-member-conditional",
            "bifrost.correctness.rayon-in-blocking-lazy-init",
            "bifrost.correctness.redundant-boolean-branches",
            "bifrost.correctness.repeated-branch-condition",
            "bifrost.correctness.unreachable-statement",
            "bifrost.correctness.unsafe-deserialization",
            "bifrost.performance.database-call-in-loop",
            "bifrost.performance.expensive-operation-in-nested-loop",
            "bifrost.performance.file-read-in-loop",
            "bifrost.performance.loop-invariant-sort",
            "bifrost.performance.network-call-in-loop",
            "bifrost.performance.parsing-in-loop",
            "bifrost.performance.regex-compile-in-loop",
            "bifrost.performance.serialization-in-loop",
            "bifrost.performance.sleep-in-loop",
            "bifrost.performance.subprocess-in-loop",
        ],
        "{pack}"
    );

    let unknown = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_ids": ["bifrost.correctness.missing"],
                    "evaluation_date": "2026-07-28"
                }
            }
        }),
    );
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn bifrost_mcp_normalizes_absolute_paths_inside_workspace() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::create_dir(fixture_root.path().join("src")).expect("src dir");
    let java_path = fixture_root.path().join("src").join("A.java");
    fs::write(
        &java_path,
        r#"
        public class A {
            void marker() {
                String value = "NEEDLE";
            }
        }
        "#,
    )
    .expect("write java fixture");

    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let contents = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_file_contents",
                "arguments": { "file_paths": [java_path.display().to_string()] }
            }
        }),
    );
    assert_eq!(contents["result"]["isError"], false, "{contents}");
    assert_eq!(
        contents["result"]["structuredContent"]["files"][0]["path"],
        "src/A.java"
    );

    let summaries = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "get_summaries",
                "arguments": { "targets": [java_path.display().to_string()] }
            }
        }),
    );
    assert_eq!(summaries["result"]["isError"], false, "{summaries}");
    assert_eq!(
        summaries["result"]["structuredContent"]["summaries"][0]["path"],
        "src/A.java"
    );

    let absolute_glob_root = fixture_root
        .path()
        .canonicalize()
        .expect("canonicalize fixture root");
    let absolute_glob = format!("{}/src/**/*.java", absolute_glob_root.display());
    let search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "search_file_contents",
                "arguments": {
                    "patterns": ["NEEDLE"],
                    "file_path": absolute_glob,
                    "context_lines": 0
                }
            }
        }),
    );
    assert_eq!(search["result"]["isError"], false, "{search}");
    assert_eq!(
        search["result"]["structuredContent"]["matches"][0]["path"],
        "src/A.java"
    );

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn bifrost_mcp_reports_absolute_paths_outside_workspace_as_tool_errors() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::write(fixture_root.path().join("A.java"), "public class A {}\n")
        .expect("write java fixture");
    let outside = TempDir::new().expect("outside dir");
    let outside_file = outside.path().join("outside.txt");
    fs::write(&outside_file, "outside").expect("write outside fixture");

    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_file_contents",
                "arguments": { "file_paths": [outside_file.display().to_string()] }
            }
        }),
    );
    assert!(response.get("error").is_none(), "{response}");
    assert_eq!(response["result"]["isError"], true, "{response}");
    let message = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error text");
    assert!(message.contains("outside active workspace"), "{message}");
    assert!(!message.contains("not found"), "{message}");
    assert!(
        message.contains(&outside_file.display().to_string()),
        "{message}"
    );
    // The server reports its canonical root, which differs from the raw temp
    // path where `/var` is a symlink to `/private/var` (macOS).
    let workspace_root = fixture_root
        .path()
        .canonicalize()
        .expect("canonicalize fixture root")
        .normalize()
        .display()
        .to_string();
    assert!(message.contains(&workspace_root), "{message}");
    let (offending, workspace) = message
        .split_once(" (workspace: ")
        .expect("error identifies the workspace path");
    assert!(
        offending.ends_with(&outside_file.display().to_string()),
        "submitted path must be the offender: {message}"
    );
    assert_eq!(
        workspace.strip_suffix(')'),
        Some(workspace_root.as_str()),
        "workspace field must identify the active root: {message}"
    );

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn bifrost_mcp_rejects_absolute_path_with_workspace_name_prefix() {
    let parent = TempDir::new().expect("temp dir");
    let root = parent.path().join("workspace");
    fs::create_dir(&root).expect("workspace");
    let outside = parent.path().join("workspace-other").join("Absent.java");
    let mut child = spawn_server(&root, "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "get_file_contents",
                "arguments": { "file_paths": [outside.display().to_string()] } } }),
    );
    assert_eq!(response["result"]["isError"], true, "{response}");
    let message = response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(message.contains("outside active workspace"), "{message}");
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn bifrost_mcp_absolute_paths_follow_activated_workspace() {
    let initial_root = TempDir::new().expect("initial temp dir");
    fs::write(
        initial_root.path().join("Initial.java"),
        "public class Initial {}\n",
    )
    .expect("write initial fixture");

    let switched = TempDir::new().expect("switched temp dir");
    let switched_file = switched.path().join("Switched.java");
    fs::write(&switched_file, "public class Switched {}\n").expect("write switched fixture");
    let switched_root = switched.path().canonicalize().expect("canonicalize");

    let mut child = spawn_server(initial_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let activate = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "activate_workspace",
                "arguments": { "workspace_path": switched_root.display().to_string() }
            }
        }),
    );
    assert_eq!(activate["result"]["isError"], false, "{activate}");

    let contents = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "get_file_contents",
                "arguments": { "file_paths": [switched_file.display().to_string()] }
            }
        }),
    );
    assert_eq!(contents["result"]["isError"], false, "{contents}");
    assert_eq!(
        contents["result"]["structuredContent"]["files"][0]["path"],
        "Switched.java"
    );

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn bifrost_mcp_get_summaries_mixed_targets_include_directory_listing() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::write(
        fixture_root.path().join("A.java"),
        "public class A { int x() { return 1; } }\n",
    )
    .expect("write fixture");
    fs::write(
        fixture_root.path().join("B.java"),
        "public class B { int y() { return 2; } }\n",
    )
    .expect("write fixture");

    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_summaries",
                "arguments": { "targets": ["A.java", "."] }
            }
        }),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let structured = &response["result"]["structuredContent"];
    assert_eq!("A.java", structured["summaries"][0]["path"], "{structured}");
    assert_eq!(false, structured["degraded"], "{structured}");
    assert!(
        structured["listings"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["kind"] == "file" && entry["path"] == "A.java"),
        "{structured}"
    );
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    assert!(text.contains("A.java"), "{text}");
    assert!(text.contains("Directory ."), "{text}");

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn bifrost_mcp_get_summaries_accepts_go_import_path() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::write(
        fixture_root.path().join("go.mod"),
        "module example.com/m\n\ngo 1.21\n",
    )
    .expect("write go.mod");
    let pkg_dir = fixture_root.path().join("internal").join("pkg");
    fs::create_dir_all(&pkg_dir).expect("create package dir");
    fs::write(
        pkg_dir.join("foo.go"),
        "package pkg\n\nfunc Foo() int { return 1 }\n\ntype Bar struct{}\n",
    )
    .expect("write go source");

    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);

    // Import/package paths return direct child packages and exact-package top-level types.
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_summaries",
                "arguments": { "targets": ["example.com/m/internal/pkg"] }
            }
        }),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let structured = &response["result"]["structuredContent"];
    assert_eq!(false, structured["degraded"], "{structured}");
    assert!(
        structured["summaries"]
            .as_array()
            .map(Vec::is_empty)
            .unwrap_or(true),
        "{structured}"
    );
    let entries = structured["listings"][0]["entries"]
        .as_array()
        .expect("package listing entries");
    let package_type = entries
        .iter()
        .find(|entry| {
            entry["kind"] == "type" && entry["symbol"] == "example.com/m/internal/pkg.Bar"
        })
        .unwrap_or_else(|| panic!("missing package type in {structured}"));
    assert_eq!("go", package_type["language"]);
    assert_eq!("internal/pkg/foo.go", package_type["path"]);

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

/// #3279: the issue's discovery request spelled its patterns as globs
/// (`*Capability*`, `*Language*`, ...), which are invalid regex and were
/// silently dropped, so the wire answer was "No files matched" on a workspace
/// full of matching symbols. Glob patterns must match over the real MCP wire,
/// and the structured answer must still satisfy the advertised outputSchema
/// (which now carries `invalid_patterns`).
#[test]
#[hardwon(
    "#3279: a broad wildcard search stalled beyond two minutes without a bounded request deadline"
)]
fn bifrost_mcp_search_symbols_matches_glob_wildcard_patterns() {
    let fixture_root = TempDir::new().expect("temp dir");
    fs::write(
        fixture_root.path().join("Capability.java"),
        "public class LanguageRegistry {}\n\
         public class PolicyDefinition {}\n\
         public class Unrelated {}\n",
    )
    .expect("write fixture");

    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    );
    let tools = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone();

    let response = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        2,
        "search_symbols",
        json!({
            "patterns": [
                "*Capability*",
                "*Language*",
                "*PolicyDefinition*",
                "*Query*Domain*"
            ],
            "include_tests": true,
            "limit": 100
        }),
    );
    let structured = &response["result"]["structuredContent"];
    assert_eq!(1, structured["total_files"], "{structured}");
    let classes: Vec<&str> = structured["files"][0]["classes"]
        .as_array()
        .expect("classes array")
        .iter()
        .filter_map(|class| class["symbol"].as_str())
        .collect();
    assert_eq!(2, classes.len(), "{structured}");
    assert!(
        classes
            .iter()
            .any(|symbol| symbol.contains("LanguageRegistry")),
        "{classes:?}"
    );
    assert!(
        classes
            .iter()
            .any(|symbol| symbol.contains("PolicyDefinition")),
        "{classes:?}"
    );
    assert!(
        structured.get("invalid_patterns").is_none(),
        "every pattern compiled: {structured}"
    );
    assert_structured_content_matches_advertised_schema(&tools, "search_symbols", &response);
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    assert!(!text.contains("No files matched"), "{text}");

    // A pattern that is neither regex nor glob is reported as invalid instead
    // of silently matching nothing, while the valid pattern still answers.
    let mixed = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        3,
        "search_symbols",
        json!({ "patterns": ["foo(bar", "Language"], "include_tests": false, "limit": 10 }),
    );
    let mixed_structured = &mixed["result"]["structuredContent"];
    assert_eq!(
        json!(["foo(bar"]),
        mixed_structured["invalid_patterns"],
        "{mixed_structured}"
    );
    assert_eq!(1, mixed_structured["total_files"], "{mixed_structured}");
    let mixed_text = mixed["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    assert!(
        mixed_text.contains("could not be interpreted as regex or wildcard"),
        "{mixed_text}"
    );
    assert_structured_content_matches_advertised_schema(&tools, "search_symbols", &mixed);

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
fn bifrost_mcp_budgets_large_get_summaries_responses() {
    let fixture_root = TempDir::new().expect("temp dir");
    for class_idx in 0..18 {
        let mut source = format!("public class Caller{class_idx} {{\n");
        for method_idx in 0..12 {
            source.push_str(&format!(
                "    public int method{method_idx}(int input) {{ return input + {class_idx} + {method_idx}; }}\n"
            ));
        }
        source.push_str("}\n");
        fs::write(
            fixture_root.path().join(format!("Caller{class_idx}.java")),
            source,
        )
        .expect("write fixture");
    }

    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);

    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_summaries",
                "arguments": { "targets": ["*.java"] }
            }
        }),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    assert!(
        text.len() <= 4096,
        "mcp text should stay within budget, got {} bytes",
        text.len()
    );
    let structured = &response["result"]["structuredContent"];
    assert_eq!(true, structured["degraded"], "{structured}");
    assert_eq!(
        "response_budget_exceeded", structured["degradation"]["reason"],
        "{structured}"
    );
    assert!(
        structured["summaries"].as_array().unwrap().is_empty(),
        "{structured}"
    );

    drop(stdin);
    let status = child.wait().expect("wait bifrost");
    assert!(status.success(), "bifrost exited unsuccessfully: {status}");
}

#[test]
#[hardwon("98d3d99b13a7: one oversized compact file escaped the summaries budget")]
fn bifrost_mcp_bounds_single_file_compact_outline() {
    let fixture_root = TempDir::new().expect("temp dir");
    let mut source = String::from("public class LargeOutline {\n");
    for index in 0..240 {
        source.push_str(&format!(
            "  public int method{index:03}(int value) {{ return value + {index}; }}\n"
        ));
    }
    source.push_str("}\n");
    fs::write(fixture_root.path().join("LargeOutline.java"), source).expect("write fixture");

    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "get_summaries", "arguments": { "targets": ["LargeOutline.java"] } }
        }),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let value = &response["result"]["structuredContent"];
    assert_eq!(value["degraded"], true, "{value}");
    assert_eq!(
        value["degradation"]["returned_format"], "compact_symbols",
        "{value}"
    );
    assert!(serde_json::to_vec(value).unwrap().len() <= 4096, "{value}");
    assert_eq!(value["compact_symbols"]["truncated"], true, "{value}");
    let files = value["compact_symbols"]["files"].as_array().expect("files");
    assert_eq!(files.len(), 1, "{value}");
    assert_eq!(files[0]["path"], "LargeOutline.java");
    let lines = files[0]["lines"].as_array().expect("lines");
    assert!(!lines.is_empty(), "{value}");
    for line in lines {
        let line = line.as_str().expect("symbol line");
        assert!(
            line == "- LargeOutline" || line.starts_with("  - method"),
            "{line}"
        );
    }
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
#[hardwon("b7ad378b8dc0: get_summaries text budget cut panicked inside a UTF-8 character")]
fn get_summaries_unicode_text_budget_cut_preserves_utf8() {
    let fixture_root = TempDir::new().expect("temp dir");
    let mut source = String::from("public class UnicodeOutline {\n");
    for index in 0..240 {
        source.push_str(&format!(
            "  public int 方法方法{index:03}(int value) {{ return value + {index}; }}\n"
        ));
    }
    source.push_str("}\n");
    fs::write(fixture_root.path().join("UnicodeOutline.java"), source).expect("write fixture");
    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"get_summaries","arguments":{"targets":["UnicodeOutline.java"]}}}),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(text.len() <= 4096, "{} bytes", text.len());
    assert!(
        text.contains("[truncated for MCP text budget"),
        "{response}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn bifrost_mcp_bounds_two_file_compact_outline() {
    let fixture_root = TempDir::new().expect("temp dir");
    for file in ["First", "Second"] {
        let mut source = format!("public class {file} {{\n");
        for index in 0..240 {
            source.push_str(&format!(
                "  public int method{index:03}(int value) {{ return value + {index}; }}\n"
            ));
        }
        source.push_str("}\n");
        fs::write(fixture_root.path().join(format!("{file}.java")), source).expect("write fixture");
    }
    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"get_summaries","arguments":{"targets":["First.java","Second.java"]}}}),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let value = &response["result"]["structuredContent"];
    assert_eq!(
        value["degradation"]["returned_format"], "compact_symbols",
        "{value}"
    );
    assert!(serde_json::to_vec(value).unwrap().len() <= 4096, "{value}");
    assert_eq!(value["compact_symbols"]["truncated"], true, "{value}");
    let files = value["compact_symbols"]["files"].as_array().expect("files");
    assert!(
        files.iter().any(|file| file["lines"]
            .as_array()
            .is_some_and(|lines| !lines.is_empty())),
        "{value}"
    );
    for file in files {
        assert!(
            matches!(file["path"].as_str(), Some("First.java" | "Second.java")),
            "{file}"
        );
        for line in file["lines"].as_array().expect("lines") {
            let line = line.as_str().expect("line");
            assert!(
                line == "- First"
                    || line == "- Second"
                    || line
                        .strip_prefix("  - method")
                        .and_then(|name| name.parse::<usize>().ok())
                        .is_some_and(|index| index < 240),
                "{line}"
            );
        }
    }
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn bifrost_mcp_reports_truncated_container_entries_consistently() {
    let root = TempDir::new().expect("temp dir");
    fs::create_dir(root.path().join("many")).expect("many directory");
    fs::create_dir(root.path().join("single")).expect("single directory");
    fs::create_dir(root.path().join("many").join("nested")).expect("nested directory");
    fs::write(
        root.path().join("single").join("Only.java"),
        "class Only {}\n",
    )
    .expect("single file");
    for index in 0..180 {
        fs::write(
            root.path().join("many").join(format!(
                "File{index:03}_meaningful_declaration_name_for_budget.java"
            )),
            format!("class File{index:03} {{}}\n"),
        )
        .expect("many file");
    }
    let mut child = spawn_server(root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"get_summaries","arguments":{"targets":["many","single","many/*.java"]}}}),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let value = &response["result"]["structuredContent"];
    assert_eq!(value["degraded"], true, "{value}");
    assert_eq!(
        value["degradation"]["returned_format"], "truncated_container_listing",
        "{value}"
    );
    assert!(serde_json::to_vec(value).unwrap().len() <= 4096, "{value}");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(text.len() <= 4096, "{text}");
    assert!(text.len() > 2048, "{} bytes: {text}", text.len());
    assert!(
        !text.contains("[truncated for MCP text budget"),
        "{} bytes: {text}",
        text.len()
    );
    let skipped = &value["too_broad"][0];
    assert_eq!(skipped["target"], "many/*.java", "{value}");
    assert_eq!(skipped["cap"], 20, "{value}");
    assert!(
        skipped["matched"].as_u64().expect("matched") > 20,
        "{value}"
    );
    assert!(text.contains("Too broad: target many/*.java"), "{text}");
    assert!(text.contains("over the 20 file limit"), "{text}");
    let listings = value["listings"].as_array().expect("listings");
    let single = listings
        .iter()
        .find(|listing| listing["target"] == "single")
        .expect("single directory listing");
    assert_eq!(single["truncated"], false, "{single}");
    assert_eq!(
        single["entries"].as_array().expect("single entries").len(),
        1,
        "{single}"
    );
    let single_text = text
        .split("Directory single")
        .nth(1)
        .expect("single listing in text")
        .split("\n\n")
        .next()
        .expect("single listing block");
    assert!(single_text.contains("[file] single/Only.java"), "{text}");
    assert!(!single_text.contains("(empty)"), "{text}");
    assert!(
        listings.iter().any(|listing| listing["truncated"] == true),
        "{value}"
    );
    for listing in listings {
        for entry in listing["entries"].as_array().expect("entries") {
            let path = entry["path"].as_str().expect("path");
            let kind = entry["kind"].as_str().expect("kind");
            assert!(root.path().join(path).exists(), "{entry}");
            assert!(text.contains(&format!("[{kind}] {path}")), "{text}");
        }
        if !listing["entries"].as_array().expect("entries").is_empty() {
            assert!(
                !text.contains(&format!(
                    "Directory {}\n(empty)",
                    listing["target"].as_str().unwrap()
                )),
                "{text}"
            );
        }
    }
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn bifrost_mcp_watcher_off_retains_snapshot_until_refresh() {
    let off_root = TempDir::new().expect("off root");
    let on_root = TempDir::new().expect("on root");
    for root in [&off_root, &on_root] {
        fs::write(root.path().join("Changed.java"), "class BeforeChange {}\n")
            .expect("initial source");
    }
    let mut off = mcp_server_command(off_root.path(), "searchtools", &[])
        .env("BIFROST_MCP_FILE_WATCHER", "off")
        .spawn()
        .expect("off server");
    let mut on = mcp_server_command(on_root.path(), "searchtools", &[])
        .env("BIFROST_MCP_FILE_WATCHER", "on")
        .spawn()
        .expect("on server");
    let mut off_in = off.stdin.take().expect("off stdin");
    let mut off_out = BufReader::new(off.stdout.take().expect("off stdout"));
    let mut off_err = DrainedStderr::spawn(off.stderr.take().expect("off stderr"));
    let mut on_in = on.stdin.take().expect("on stdin");
    let mut on_out = BufReader::new(on.stdout.take().expect("on stdout"));
    let mut on_err = DrainedStderr::spawn(on.stderr.take().expect("on stderr"));
    initialize_session(&mut off_in, &mut off_out, &mut off_err);
    initialize_session(&mut on_in, &mut on_out, &mut on_err);
    let search = |id, name| {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
        "params":{"name":"search_symbols","arguments":{"patterns":[name]}}})
    };
    for (stdin, stdout, stderr) in [
        (&mut off_in, &mut off_out, &mut off_err),
        (&mut on_in, &mut on_out, &mut on_err),
    ] {
        let before = round_trip(stdin, stdout, stderr, search(1, "BeforeChange"));
        assert!(
            !before["result"]["structuredContent"]["files"]
                .as_array()
                .expect("files")
                .is_empty(),
            "{before}"
        );
    }
    sleep_for_mtime_tick();
    for root in [&off_root, &on_root] {
        fs::write(root.path().join("Changed.java"), "class AfterChange {}\n")
            .expect("changed source");
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let updated = round_trip(
            &mut on_in,
            &mut on_out,
            &mut on_err,
            search(2, "AfterChange"),
        );
        if !updated["result"]["structuredContent"]["files"]
            .as_array()
            .expect("files")
            .is_empty()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "watcher did not observe edit: {updated}"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let stale = round_trip(
        &mut off_in,
        &mut off_out,
        &mut off_err,
        search(3, "AfterChange"),
    );
    assert!(
        stale["result"]["structuredContent"]["files"]
            .as_array()
            .expect("files")
            .is_empty(),
        "{stale}"
    );
    drop(off_in);
    drop(on_in);
    assert!(off.wait().expect("off exit").success());
    assert!(on.wait().expect("on exit").success());
}

#[test]
fn bifrost_mcp_advertises_tool_effects_and_required_inputs() {
    let fixture_root = TempDir::new().expect("temp dir");
    let mut child = spawn_server(fixture_root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    );
    let tools = response["result"]["tools"].as_array().expect("tools");
    for (name, read_only) in [
        ("search_symbols", true),
        ("get_summaries", true),
        ("refresh", false),
        ("update_paths", false),
        ("update_to_revision", false),
        ("activate_workspace", false),
    ] {
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == name)
            .expect("descriptor");
        assert_eq!(tool["annotations"]["readOnlyHint"], read_only, "{tool}");
        assert_eq!(tool["annotations"]["destructiveHint"], false, "{tool}");
    }
    for (name, field) in [
        ("get_symbol_sources", "symbols"),
        ("get_summaries", "targets"),
    ] {
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == name)
            .expect("descriptor");
        assert!(
            tool["inputSchema"]["required"]
                .as_array()
                .expect("required")
                .iter()
                .any(|value| value == field),
            "{tool}"
        );
    }
    let slopcop = tools
        .iter()
        .find(|tool| tool["name"] == "report_long_method_and_god_object_smells")
        .expect("slopcop descriptor");
    let threshold = &slopcop["inputSchema"]["properties"]["long_method_span_lines"]["description"];
    assert!(
        threshold.as_str().expect("description").contains("<= 0"),
        "{slopcop}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

fn sleep_for_mtime_tick() {
    thread::sleep(Duration::from_millis(25));
}

fn tool_names(tools: &[Value]) -> Vec<&str> {
    tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect()
}

/// A direct evaluation has no hard request deadline while an MCP `run_policy`
/// call carries one. `batch_remaining_ms` samples that execution context, not
/// the policy answer, so mask it when comparing reports from the two.
fn mask_batch_remaining_ms(report: &mut Value) {
    report["evaluation"]["budget"]["batch_remaining_ms"] = Value::Null;
}

fn assert_sha256_correlation(correlation: &str) {
    let digest = correlation.strip_prefix("sha256:").expect("sha256 prefix");
    assert_eq!(digest.len(), 64, "{correlation}");
    assert!(
        digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "{correlation}"
    );
}

fn assert_tool_schema_contains_property(tools: &[Value], tool_name: &str, property_name: &str) {
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == tool_name)
        .unwrap_or_else(|| panic!("missing tool descriptor for {tool_name}"));
    let schema = serde_json::to_string(&tool["inputSchema"]).expect("schema serializes");
    assert!(
        schema.contains(property_name),
        "{tool_name} schema should contain {property_name}: {schema}"
    );
}

fn assert_scan_usages_location_schema(tools: &[Value]) {
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "scan_usages_by_location")
        .expect("missing scan_usages_by_location descriptor");
    let schema = &tool["inputSchema"];

    assert_eq!(schema["properties"]["targets"]["minItems"], 1);
    assert_location_item_requires_path_and_line(&schema["properties"]["targets"]["items"]);
    let serialized = serde_json::to_string(schema).unwrap();
    assert!(!serialized.contains("start_byte"), "{serialized}");
    assert!(!serialized.contains("end_byte"), "{serialized}");
}

fn assert_type_lookup_schema_limits_and_requires_location(tools: &[Value]) {
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "get_type_by_location")
        .expect("missing get_type_by_location descriptor");
    let schema = &tool["inputSchema"];

    assert_eq!(schema["properties"]["references"]["maxItems"], 100);
    assert_location_item_requires_path_and_line(&schema["properties"]["references"]["items"]);
    let serialized = serde_json::to_string(schema).unwrap();
    assert!(!serialized.contains("start_byte"), "{serialized}");
    assert!(!serialized.contains("end_byte"), "{serialized}");
}

fn assert_location_item_requires_path_and_line(items: &Value) {
    assert_eq!(items["required"], json!(["path", "line"]));
}

fn assert_definition_lookup_schema_limits_and_requires_location(tools: &[Value]) {
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "get_definitions_by_location")
        .expect("missing get_definitions_by_location descriptor");
    let schema = &tool["inputSchema"];

    assert_eq!(schema["properties"]["references"]["maxItems"], 100);
    assert_location_item_requires_path_and_line(&schema["properties"]["references"]["items"]);
}

fn assert_declaration_lookup_schema_limits_and_requires_location(tools: &[Value]) {
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "get_declarations_by_location")
        .expect("missing get_declarations_by_location descriptor");
    let schema = &tool["inputSchema"];

    assert_eq!(schema["properties"]["references"]["maxItems"], 100);
    assert_location_item_requires_path_and_line(&schema["properties"]["references"]["items"]);
}

fn assert_rename_symbol_schema_requires_location_and_new_name(tools: &[Value]) {
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "rename_symbol")
        .expect("missing rename_symbol descriptor");
    let schema = &tool["inputSchema"];

    assert_eq!(
        schema["required"],
        json!(["path", "line", "column", "new_name"])
    );
    let serialized = serde_json::to_string(schema).unwrap();
    assert!(!serialized.contains("start_byte"), "{serialized}");
    assert!(!serialized.contains("end_byte"), "{serialized}");
    assert_eq!(schema["properties"]["new_name"]["minLength"], 1);
    assert_eq!(schema["properties"]["new_name"]["maxLength"], json!(256));
}

/// The `outputSchema` the running server published for `tool_name`.
///
/// The schema is taken off the wire rather than recomputed in the test: the
/// advertised artifact is the thing that has to describe real output.
fn advertised_output_schema<'a>(tools: &'a [Value], tool_name: &str) -> &'a Value {
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == tool_name)
        .unwrap_or_else(|| panic!("missing tool descriptor for {tool_name}"));
    let schema = tool
        .get("outputSchema")
        .unwrap_or_else(|| panic!("{tool_name} advertised no outputSchema: {tool}"));
    assert_eq!(
        schema["$schema"], JSON_SCHEMA_2020_12,
        "{tool_name} outputSchema does not declare the 2020-12 dialect: {schema}"
    );
    schema
}

/// Validate one real `structuredContent` against the schema the server
/// advertised for the tool that produced it.
fn assert_structured_content_matches_advertised_schema(
    tools: &[Value],
    tool_name: &str,
    response: &Value,
) {
    let schema = advertised_output_schema(tools, tool_name);
    let structured = response["result"]
        .get("structuredContent")
        .unwrap_or_else(|| panic!("{tool_name} returned no structuredContent: {response}"));
    let validator = jsonschema::draft202012::new(schema).unwrap_or_else(|error| {
        panic!("{tool_name} outputSchema is not a valid 2020-12 schema: {error}\n{schema}")
    });
    let violations: Vec<String> = validator
        .iter_errors(structured)
        .map(|error| format!("{} at instance path `{}`", error, error.instance_path()))
        .collect();
    assert!(
        violations.is_empty(),
        "{tool_name} structuredContent violates its advertised outputSchema: {violations:?}\nschema: {schema}\ninstance: {structured}"
    );
}

#[test]
fn query_code_advertised_input_schema_accepts_its_registered_filters() {
    use brokk_bifrost_rql::query::schema::{
        ALL_CONFIGURATION_FACTS_FILTER_FIELDS, ALL_USAGE_KINDS, QueryStepField,
        environment_filter_labels,
    };

    let tool = advertised_query_code_tool();
    let validator =
        jsonschema::draft202012::new(&tool["inputSchema"]).expect("published input schema");
    let valid = [
        json!({"bindings":{"kind":["local"],"hoisting":["scope_wide"]}}),
        json!({"bindings":{"name":["a".repeat(256)]}}),
        json!({"bindings":{"kind":["local"]}}),
        json!({"paths":{"min_segments":1}}),
        json!({"scopes":{"kind":["function"]}}),
        json!({"occurrences":{"namespace":["type"]}}),
        json!({"generation_sites":{"input":["literal"]}}),
        json!({"exports":{"name":["a".repeat(256)]}}),
        json!({"configuration_facts":{"formats":["json"],"value_gt":1.5,"xml_peer_min_shared_children":0}}),
        json!({"dependency_evidence":{}}),
        json!({"dependency_evidence":{},"where":["sample.py"]}),
        json!({"paths":{"min_segments":2},"where":["sample.py"],"languages":["python"]}),
        json!({"match":{"kind":"call"},"steps":[{"op":"candidates_of","tier":["lexical_binding"],"outcome":["selected"],"boundary":["workspace_local"]}]}),
        json!({"match":{"kind":"call"},"steps":[{"op":"edges_of","usage":[ALL_USAGE_KINDS[0].wire_label()],"relation":["same_owner"]}]}),
        json!({"require_both":{"code":{"match":{"kind":"call"}},"configuration":{"configuration_facts":{}}}}),
        json!({"correlate":{"relation":{"configuration_key":{"documents":["settings.properties"]}},"code":{"match":{"kind":"call"}},"configuration":{"configuration_facts":{}}}}),
    ];
    for query in &valid {
        assert!(validator.is_valid(query), "valid query rejected: {query}");
    }
    let invalid = [
        json!({"bindings":{"kind":["local","local"]}}),
        json!({"bindings":{"kind":["scope_wide"]}}),
        json!({"bindings":{"hoisting":["local"]}}),
        json!({"bindings":{"name":["a".repeat(257)]}}),
        json!({"scopes":{"kind":["function"],"typo":true}}),
        json!({"paths":{"min_segments":0}}),
        json!({"occurrences":{"namespace":["read"]}}),
        json!({"generation_sites":{"input":["unknown"]}}),
        json!({"exports":{"name":["a".repeat(257)]}}),
        json!({"configuration_facts":{"unknown":[]}}),
        json!({"configuration_facts":{"value_gt":"1.5"}}),
        json!({"configuration_facts":{"xml_peer_min_shared_children":-1}}),
        json!({"dependency_evidence":{"typo":["x"]}}),
        json!({"dependency_evidence":{},"languages":["python"]}),
        json!({"paths":{"min_segments":2},"inside":{"kind":"call"}}),
        json!({"require_both":{"code":{"match":{"kind":"call"}}}}),
        json!({"correlate":{"relation":{"configuration_key":{"documents":["settings.properties"]}},"code":{"match":{"kind":"call"}}}}),
        json!({"match":{"kind":"call"},"steps":[{"op":"candidates_of","tier":["selected"]}]}),
        json!({"match":{"kind":"call"},"steps":[{"op":"candidates_of","outcome":["lexical_binding"]}]}),
        json!({"match":{"kind":"call"},"steps":[{"op":"candidates_of","boundary":["lexical_binding"]}]}),
    ];
    for query in &invalid {
        assert!(
            !validator.is_valid(query),
            "invalid query advertised: {query}"
        );
    }
    for (field, labels) in [
        (
            "kind",
            environment_filter_labels(QueryStepField::BindingKinds),
        ),
        (
            "hoisting",
            environment_filter_labels(QueryStepField::BindingHoisting),
        ),
    ] {
        let published =
            &tool["inputSchema"]["properties"]["bindings"]["properties"][field]["items"]["enum"];
        assert_eq!(
            published,
            &json!(labels),
            "binding {field} vocabulary drifted"
        );
    }
    let published = tool["inputSchema"]["properties"]["configuration_facts"]["properties"]
        .as_object()
        .expect("configuration axes");
    let expected = ALL_CONFIGURATION_FACTS_FILTER_FIELDS
        .iter()
        .map(|field| field.label())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        published
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        expected
    );
}

/// The `query_code` tool as a real server advertises it in `tools/list`.
fn advertised_query_code_tool() -> Value {
    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", "def f():\n    pass\n")
        .build();
    let mut child = spawn_server(project.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let mut reader = BufReader::new(stdout);
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    );
    let tool = response["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == "query_code")
        .expect("query_code tool")
        .clone();
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
    tool
}

/// The wire `query_code` schema shares definitions that the native schema
/// repeats. Both must accept exactly the same queries, at the root and in a
/// nested branch.
#[test]
fn query_code_advertised_input_schema_is_compact_and_equivalent_to_the_native_schema() {
    use brokk_bifrost_rql::query::schema::ALL_QUERY_STEP_OPS;

    let mut tool = advertised_query_code_tool();
    // The wire schema omits the step reference, so both descriptions must name
    // the resource that serves it.
    for description in [
        &tool["description"],
        &tool["inputSchema"]["properties"]["steps"]["description"],
    ] {
        let description = description.as_str().expect("description");
        assert!(
            description.contains("bifrost://query-code/steps"),
            "{description}"
        );
    }
    let wire = tool["inputSchema"].take();
    let native = brokk_bifrost_mcp::mcp_registry::resolve_server_spec("searchtools")
        .expect("searchtools spec")
        .tool_descriptors
        .into_iter()
        .find(|tool| tool["name"] == "query_code")
        .expect("native query_code tool")["inputSchema"]
        .take();

    let wire_bytes = wire.to_string().len();
    println!(
        "query_code inputSchema bytes: native {}, wire {wire_bytes}",
        native.to_string().len()
    );
    assert!(
        wire_bytes < 60_000,
        "query_code wire inputSchema is {wire_bytes} bytes; every client loads it into its prompt"
    );

    let wire_validator = jsonschema::draft202012::new(&wire).expect("wire input schema");
    let native_validator = jsonschema::draft202012::new(&native).expect("native input schema");
    let verdict = |query: &Value| {
        let accepted = native_validator.is_valid(query);
        assert_eq!(
            wire_validator.is_valid(query),
            accepted,
            "wire and native schemas disagree (native accepts: {accepted}): {query}"
        );
        accepted
    };

    let call = json!({"match": {"kind": "call"}});
    for (query, expected) in [
        (call.clone(), true),
        (json!({"query_file": "query.rql"}), true),
        (json!({"union": [call, call]}), true),
        (json!({"intersect": [call, call]}), true),
        (
            json!({"except": [{"union": [call, call]}, call], "steps": [{"op": "enclosing_decl"}]}),
            true,
        ),
        (json!({}), false),
        (json!([]), false),
        (json!({"union": [call]}), false),
        (json!({"union": [call, {}]}), false),
        (json!({"union": [call, []]}), false),
        (json!({"union": [call, {"match": {}, "typo": 1}]}), false),
        (json!({"union": [call, {"match": {}, "limit": 1}]}), false),
        (json!({"union": [call, {"query_file": "query.rql"}]}), false),
        (
            json!({"union": [call, {"match": {}, "steps": [{"op": "no_such_step"}]}]}),
            false,
        ),
        (
            json!({"union": [call, {"except": [call, {"match": {}, "typo": 1}]}]}),
            false,
        ),
        (
            json!({"match": {}, "steps": [{"op": "no_such_step"}]}),
            false,
        ),
        (json!({"match": {}, "query_file": "query.rql"}), false),
        (json!({"limit": 1, "query_file": "query.rql"}), false),
    ] {
        assert_eq!(verdict(&query), expected, "{query}");
    }

    let samples = json!({
        "match": {"kind": "call"},
        "inside": {"kind": "function"},
        "inside_decl": {"kind": "function"},
        "inside_iteration": {"kind": "loop"},
        "not_inside": {"kind": "function"},
        "where": ["sample.py"],
        "languages": ["python"],
        "union": [call, call],
        "intersect": [call, call],
        "except": [call, call],
        "occurrences": {},
        "scopes": {},
        "bindings": {},
        "paths": {"min_segments": 1},
        "dependency_evidence": {},
        "generation_sites": {},
        "exports": {},
        "configuration_facts": {},
        "call_reachability": {"sources": call, "sinks": call},
        "correlate": {
            "relation": {"configuration_key": {"documents": ["settings.properties"]}},
            "code": call,
            "configuration": {"configuration_facts": {}}
        },
        "require_both": {"code": call, "configuration": {"configuration_facts": {}}},
        "join": {"kind": "inner", "on": ["left", "right"], "left": call, "right": call},
        "steps": [{"op": "enclosing_decl"}],
        "limit": 1,
        "result_detail": "full",
        "execution_mode": "explain",
        "schema_version": "1",
        "query_file": "query.rql"
    });
    let samples = samples.as_object().expect("samples");
    let advertised = native["properties"].as_object().expect("properties");
    assert_eq!(
        samples.keys().collect::<std::collections::BTreeSet<_>>(),
        advertised.keys().collect::<std::collections::BTreeSet<_>>(),
        "every query_code property needs a sample"
    );

    // Every pair of fields covers the source exclusions; a value of the wrong
    // type covers each property's own schema. Each query is also a branch.
    let mut queries = Vec::new();
    for (left, left_value) in samples {
        queries.push(json!({left: 0.5}));
        queries.push(json!({"match": {}, left: 0.5}));
        for (right, right_value) in samples {
            queries.push(json!({left: left_value, right: right_value}));
        }
    }
    for op in ALL_QUERY_STEP_OPS {
        for step in [
            json!({"op": op.label()}),
            json!({"op": op.label(), "typo": true}),
        ] {
            queries.push(json!({"match": {}, "steps": [step]}));
        }
    }
    let (mut accepted, mut accepted_nested) = (0, 0);
    for query in &queries {
        accepted += usize::from(verdict(query));
        accepted_nested += usize::from(verdict(&json!({"union": [call, query]})));
    }
    for (surface, count) in [("root", accepted), ("nested", accepted_nested)] {
        assert!(
            0 < count && count < queries.len(),
            "{surface} queries must include accepted and rejected ones: {count} of {}",
            queries.len()
        );
    }
}

fn call_tool(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    id: i64,
    name: &str,
    arguments: Value,
) -> Value {
    let response = round_trip(
        stdin,
        reader,
        stderr,
        common::mcp_wire::tool_call_request(id, name, arguments),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    response
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[hardwon(
    "#13391: an outstanding roots reply held server locks and blocked another readiness probe"
)]
fn readiness_probe_negotiates_while_another_roots_reply_is_outstanding() {
    let plugin = TempDir::new().unwrap();
    let workspace = InlineTestProject::new()
        .file("Bound.java", "class Bound {}\n")
        .build();
    let mut child = spawn_rootless_server(plugin.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = DrainedStderr::spawn(child.stderr.take().unwrap());
    let initialized = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0", "id":0, "method":"initialize", "params":{"protocolVersion":"2025-11-25", "capabilities":{"roots":{"listChanged":true}}, "clientInfo":{"name":"probe-roots", "version":"1"}}}),
    );
    assert!(initialized.get("error").is_none(), "{initialized}");
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
    );
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"search_symbols", "arguments":{"patterns":["Bound"]}}}),
    );
    let first_roots = read_line(&mut reader, &mut stderr);
    assert_eq!(first_roots["method"], "roots/list", "{first_roots}");
    // Leave that reply outstanding. The probe must be able to ask its own
    // roots question, rather than find any server guard held by the first call.
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{"name":"get_active_workspace", "arguments":{}}}),
    );
    let probe_roots = read_line(&mut reader, &mut stderr);
    assert_eq!(probe_roots["method"], "roots/list", "{probe_roots}");
    let uri = url::Url::from_directory_path(workspace.root()).unwrap();
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0", "id":probe_roots["id"], "result":{"roots":[{"uri":uri.as_str(), "name":"approved"}]}}),
    );
    let probe = read_line(&mut reader, &mut stderr);
    assert_eq!(probe["id"], 2, "{probe}");
    assert_eq!(probe["result"]["isError"], false, "{probe}");
    let bound = probe["result"]["structuredContent"]["workspace_path"]
        .as_str()
        .unwrap();
    assert_eq!(
        PathBuf::from(bound).canonicalize().unwrap(),
        workspace.root().canonicalize().unwrap()
    );
    // The older answer cannot replace the binding established in the gap.
    let stale_uri = url::Url::from_directory_path(plugin.path()).unwrap();
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0", "id":first_roots["id"], "result":{"roots":[{"uri":stale_uri.as_str(), "name":"older"}]}}),
    );
    let first = read_line(&mut reader, &mut stderr);
    assert_eq!(first["id"], 1, "{first}");
    assert!(first.get("error").is_none(), "{first}");
    let current = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0", "id":3, "method":"tools/call", "params":{"name":"get_active_workspace", "arguments":{}}}),
    );
    assert_eq!(
        current["result"]["structuredContent"]["workspace_path"],
        bound
    );
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
#[hardwon(
    "#1035: the plugin workspace root negotiation selected process cwd instead of the client root"
)]
fn rootless_mcp_binds_to_client_roots_without_analyzing_process_cwd() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    fs::write(
        plugin_dir.path().join("PluginOnly.java"),
        "class PluginOnly {}\n",
    )
    .expect("write plugin fixture");
    let relative_workspace = plugin_dir.path().join("workspace");
    fs::create_dir(&relative_workspace).expect("create relative workspace fixture");
    fs::write(
        relative_workspace.join("RelativeWorkspace.java"),
        "class RelativeWorkspace {}\n",
    )
    .expect("write relative workspace fixture");
    let workspace = TempDir::new().expect("workspace");
    fs::write(
        workspace.path().join("ClientWorkspace.java"),
        "class ClientWorkspace {}\n",
    )
    .expect("write workspace fixture");
    let replacement = TempDir::new().expect("replacement workspace");
    fs::write(
        replacement.path().join("ReplacementWorkspace.java"),
        "class ReplacementWorkspace {}\n",
    )
    .expect("write replacement fixture");

    let mut child = spawn_rootless_server(plugin_dir.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": { "roots": { "listChanged": true } },
                "clientInfo": { "name": "cursor-vscode", "version": "3.12.30" }
            }
        }),
    );
    assert_eq!(initialize["result"]["serverInfo"]["name"], "bifrost");
    assert!(
        initialize["result"]["capabilities"]["experimental"].is_null(),
        "standard roots must take precedence over Codex metadata: {initialize}"
    );
    write_line(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    // A roots change that reaches the server while its roots/list is still
    // outstanding supersedes the answer. The client withdrew that scope, so it
    // must never become analyzer scope -- not even briefly, and not by being
    // stamped as current when it is bound.
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 19,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["PluginOnly"] }
            }
        }),
    );
    let stale_roots_request = read_line(&mut reader, &mut stderr);
    assert_eq!(
        stale_roots_request["method"], "roots/list",
        "{stale_roots_request}"
    );
    write_line(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/roots/list_changed" }),
    );
    let plugin_uri = url::Url::from_directory_path(plugin_dir.path())
        .expect("plugin file URI")
        .to_string();
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": stale_roots_request["id"],
            "result": { "roots": [{ "uri": plugin_uri, "name": "stale" }] }
        }),
    );
    let superseded = read_line(&mut reader, &mut stderr);
    assert!(
        superseded["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "a superseded roots answer must not be bound: {superseded}"
    );
    assert!(
        !plugin_dir
            .path()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "a withdrawn root must never become analyzer storage"
    );

    // Bifrost asks for roots when a request actually needs a workspace, so the
    // first tool call is what triggers the exchange. A relative root can never
    // resolve against process cwd, so answering with one leaves the call
    // unserved rather than silently scoping the analyzer to the plugin dir.
    let rejected_relative_root = call_tool_answering_roots(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["RelativeWorkspace"] }
            }
        }),
        json!({ "roots": [{ "uri": "workspace", "name": "relative" }] }),
    );
    assert!(
        rejected_relative_root["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "a relative client root must never resolve against process cwd: {rejected_relative_root}"
    );

    // Cursor 3.12.30 advertises standard MCP roots but returns its workspace as
    // a native absolute path rather than a file URI. Codex sandbox metadata on
    // the same call must not win against it.
    let search = call_tool_answering_roots(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["ClientWorkspace"] },
                "_meta": codex_sandbox_metadata(plugin_dir.path(), "roots-precedence")
            }
        }),
        json!({
            "roots": [{ "uri": workspace.path().display().to_string(), "name": "fixture" }]
        }),
    );
    assert_eq!(search["result"]["isError"], false, "{search}");
    assert!(search.to_string().contains("ClientWorkspace"), "{search}");
    assert!(!search.to_string().contains("PluginOnly"), "{search}");

    let rejected_activation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "activate_workspace",
                "arguments": { "workspace_path": plugin_dir.path().display().to_string() }
            }
        }),
    );
    assert_eq!(
        rejected_activation["result"]["isError"], true,
        "MCP roots must remain the only workspace authority: {rejected_activation}"
    );
    assert!(
        rejected_activation["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|message| message.contains("controlled by MCP client roots")),
        "{rejected_activation}"
    );

    // An approved root stays approved: no further roots exchange, and the
    // rejected activation left it untouched.
    let still_bound_search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["ClientWorkspace"] }
            }
        }),
    );
    assert_eq!(
        still_bound_search["result"]["isError"], false,
        "a rejected activation must leave the approved root active: {still_bound_search}"
    );
    assert!(
        still_bound_search.to_string().contains("ClientWorkspace"),
        "{still_bound_search}"
    );

    // A roots change revokes the scope immediately; the next request that needs
    // a workspace re-negotiates one.
    write_line(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/roots/list_changed" }),
    );
    let replacement_uri = url::Url::from_directory_path(replacement.path())
        .expect("replacement file URI")
        .to_string();
    let replacement_search = call_tool_answering_roots(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["ReplacementWorkspace"] },
                "_meta": codex_sandbox_metadata(plugin_dir.path(), "roots-refresh")
            }
        }),
        json!({ "roots": [{ "uri": replacement_uri }] }),
    );
    assert_eq!(
        replacement_search["result"]["isError"], false,
        "{replacement_search}"
    );
    assert!(
        replacement_search
            .to_string()
            .contains("ReplacementWorkspace"),
        "{replacement_search}"
    );

    // An empty roots list is the client revoking Bifrost's scope outright.
    write_line(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/roots/list_changed" }),
    );
    let revoked_search = call_tool_answering_roots(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["ReplacementWorkspace"] }
            }
        }),
        json!({ "roots": [] }),
    );
    assert!(
        revoked_search["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "{revoked_search}"
    );
    assert!(
        !plugin_dir
            .path()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "plugin cwd must not become analyzer storage"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
#[hardwon("#1077: Codex active-workspace metadata did not bind the client's selected workspace")]
fn rootless_mcp_binds_from_codex_sandbox_state_and_revokes_per_call_scope() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    fs::write(
        plugin_dir.path().join("PluginOnly.java"),
        "class PluginOnly {}\n",
    )
    .expect("write plugin fixture");
    let workspace = InlineTestProject::new()
        .file("CodexWorkspace.java", "class CodexWorkspace {}\n")
        .build();
    let replacement = InlineTestProject::new()
        .file("SecondWorkspace.java", "class SecondWorkspace {}\n")
        .build();

    assert_codex_metadata_cannot_bind_before_initialize(plugin_dir.path(), workspace.root());

    let mut child = spawn_rootless_server(plugin_dir.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_initialize_request(1),
    );
    assert_eq!(
        initialize["result"]["capabilities"]["experimental"]["codex/sandbox-state-meta"],
        json!({}),
        "{initialize}"
    );

    write_line(&mut stdin, codex_handshake_message("initialized"));

    let search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(2, workspace.root(), "codex-test-thread", "CodexWorkspace"),
    );
    assert_eq!(search["result"]["isError"], false, "{search}");
    assert!(search.to_string().contains("CodexWorkspace"), "{search}");

    let rejected_activation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "activate_workspace",
                "arguments": { "workspace_path": plugin_dir.path().display().to_string() },
                "_meta": codex_sandbox_metadata(
                    workspace.root(),
                    "codex-test-thread"
                )
            }
        }),
    );
    assert_eq!(
        rejected_activation["result"]["isError"], true,
        "sandbox metadata must remain the only workspace authority: {rejected_activation}"
    );
    assert!(
        rejected_activation["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|message| message.contains("controlled by Codex sandbox metadata")),
        "{rejected_activation}"
    );

    let plugin_scope_search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(2_1, workspace.root(), "codex-test-thread", "PluginOnly"),
    );
    assert_eq!(
        plugin_scope_search["result"]["structuredContent"]["files"],
        json!([]),
        "plugin cwd content must not enter workspace scope: {plugin_scope_search}"
    );

    let replacement_search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(
            3,
            replacement.root(),
            "codex-test-thread",
            "SecondWorkspace",
        ),
    );
    assert_eq!(
        replacement_search["result"]["isError"], false,
        "{replacement_search}"
    );
    assert!(
        replacement_search.to_string().contains("SecondWorkspace"),
        "{replacement_search}"
    );

    let old_scope_search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(
            3_1,
            replacement.root(),
            "codex-test-thread",
            "CodexWorkspace",
        ),
    );
    assert_eq!(
        old_scope_search["result"]["structuredContent"]["files"],
        json!([]),
        "old workspace must not remain queryable: {old_scope_search}"
    );

    let mut invalid_request = codex_search_symbols_call(
        4,
        replacement.root(),
        "codex-test-thread",
        "SecondWorkspace",
    );
    invalid_request["params"]["_meta"]["codex/sandbox-state-meta"]["sandboxCwd"] =
        json!("https://example.com/not-a-workspace");
    let invalid = round_trip(&mut stdin, &mut reader, &mut stderr, invalid_request);
    assert_eq!(invalid["error"]["code"], -32602, "{invalid}");
    assert!(
        invalid["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Invalid Codex sandbox workspace metadata")),
        "{invalid}"
    );

    let rebound = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(
            5,
            replacement.root(),
            "codex-test-thread",
            "SecondWorkspace",
        ),
    );
    assert_eq!(rebound["result"]["isError"], false, "{rebound}");

    let unavailable_root = replacement.root().join("missing-workspace");
    let unavailable = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(
            5_1,
            &unavailable_root,
            "codex-test-thread",
            "SecondWorkspace",
        ),
    );
    assert_eq!(unavailable["error"]["code"], -32602, "{unavailable}");
    assert!(
        unavailable["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("client workspace root")),
        "a failed replacement must surface the unusable root: {unavailable}"
    );

    let rebound_after_failure = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(
            5_2,
            replacement.root(),
            "codex-test-thread",
            "SecondWorkspace",
        ),
    );
    assert_eq!(
        rebound_after_failure["result"]["isError"], false,
        "a failed replacement must leave the old root revoked but allow a later valid bind: {rebound_after_failure}"
    );

    let duplicate_initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 5_3,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": { "roots": { "listChanged": true } },
                "clientInfo": { "name": "replacement-client", "version": "1" }
            }
        }),
    );
    assert_eq!(
        duplicate_initialize["error"]["code"], -32600,
        "duplicate initialize must not replace the connection authority: {duplicate_initialize}"
    );

    let missing = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["SecondWorkspace"] }
            }
        }),
    );
    assert_eq!(missing["error"]["code"], -32603, "{missing}");
    assert!(
        missing["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "{missing}"
    );
    assert!(
        !plugin_dir
            .path()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "plugin cwd must not become analyzer storage"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
    let mut logs = String::new();
    stderr.read_to_string(&mut logs).expect("read stderr");
    assert!(
        logs.contains("workspace_protocol=codex-sandbox-state"),
        "{logs}"
    );
    assert!(logs.contains("source=codex/sandbox-state-meta"), "{logs}");
    assert!(logs.contains("thread_id=codex-test-thread"), "{logs}");
    assert!(logs.contains("reason=metadata changed"), "{logs}");
    assert!(logs.contains("reason=metadata invalid"), "{logs}");
    assert!(logs.contains("reason=metadata missing"), "{logs}");
    assert!(logs.contains("failed workspace bind"), "{logs}");
    assert!(!logs.contains("permissionProfile"), "{logs}");
    assert!(!logs.contains("writableRoots"), "{logs}");
}

#[test]
#[hardwon("#1077: the first Codex workspace activation could escape the declared sandbox")]
fn rootless_mcp_rejects_first_codex_workspace_activation_outside_sandbox() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    let workspace = InlineTestProject::new()
        .file("FirstCallWorkspace.java", "class FirstCallWorkspace {}\n")
        .build();

    let mut child = spawn_rootless_server(plugin_dir.path(), "workspace");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_initialize_request(1),
    );
    assert_eq!(
        initialize["result"]["capabilities"]["experimental"]["codex/sandbox-state-meta"],
        json!({}),
        "{initialize}"
    );
    write_line(&mut stdin, codex_handshake_message("initialized"));

    let rejected_activation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "activate_workspace",
                "arguments": { "workspace_path": plugin_dir.path().display().to_string() },
                "_meta": codex_sandbox_metadata(workspace.root(), "first-call-activation")
            }
        }),
    );
    assert_eq!(
        rejected_activation["result"]["isError"], true,
        "the first metadata-bearing call must not escape its sandbox: {rejected_activation}"
    );

    let active_workspace = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "get_active_workspace",
                "arguments": {},
                "_meta": codex_sandbox_metadata(workspace.root(), "first-call-activation")
            }
        }),
    );
    let active_path = active_workspace["result"]["structuredContent"]["workspace_path"]
        .as_str()
        .expect("active workspace path");
    assert_same_canonical_path(active_path, workspace.root());
    assert!(
        !plugin_dir
            .path()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "rejected activation must not create analyzer state in the escaped root"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
#[hardwon("#1077: an explicit MCP root must override ambient Codex sandbox metadata")]
fn explicit_mcp_root_ignores_codex_sandbox_state() {
    let explicit_workspace = InlineTestProject::new()
        .file("ExplicitWorkspace.java", "class ExplicitWorkspace {}\n")
        .build();
    let conflicting_workspace = InlineTestProject::new()
        .file("MetadataWorkspace.java", "class MetadataWorkspace {}\n")
        .build();
    let mut child = spawn_server(explicit_workspace.root(), "symbol", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_initialize_request(1),
    );
    assert!(
        initialize["result"]["capabilities"]["experimental"].is_null(),
        "explicit roots must not negotiate metadata binding: {initialize}"
    );
    write_line(&mut stdin, codex_handshake_message("initialized"));

    let search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["ExplicitWorkspace"] },
                "_meta": codex_sandbox_metadata(conflicting_workspace.root(), "explicit-root")
            }
        }),
    );
    assert_eq!(search["result"]["isError"], false, "{search}");
    assert!(search.to_string().contains("ExplicitWorkspace"), "{search}");
    assert!(
        !search.to_string().contains("MetadataWorkspace"),
        "{search}"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
#[hardwon("#1077: compatible Codex clients must be able to bind through sandbox metadata")]
fn rootless_mcp_accepts_codex_sandbox_metadata_from_a_compatible_client() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    fs::write(
        plugin_dir.path().join("PluginOnly.java"),
        "class PluginOnly {}\n",
    )
    .expect("write plugin fixture");
    let workspace = InlineTestProject::new()
        .file("CompatibleWorkspace.java", "class CompatibleWorkspace {}\n")
        .build();
    let mut child = spawn_rootless_server(plugin_dir.path(), "symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let initialize = initialize_session(&mut stdin, &mut reader, &mut stderr);
    assert_eq!(
        initialize["result"]["capabilities"]["experimental"]["codex/sandbox-state-meta"],
        json!({}),
        "{initialize}"
    );

    let tools = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    );
    assert!(
        tools["result"]["tools"]
            .as_array()
            .is_some_and(|tools| !tools.is_empty()),
        "{tools}"
    );
    let search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["CompatibleWorkspace"] },
                "_meta": codex_sandbox_metadata(workspace.root(), "compatible-client")
            }
        }),
    );
    assert_eq!(search["result"]["isError"], false, "{search}");
    assert!(
        search.to_string().contains("CompatibleWorkspace"),
        "{search}"
    );
    assert!(
        !plugin_dir
            .path()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "plugin cwd must not become analyzer storage"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Exercise the production handler and transport, including its public-name
/// guard. Service calls alone cannot prove a descriptor-free control is routed.
#[test]
fn retention_census_control_is_private_but_callable_over_stdio() {
    let root = TempDir::new().unwrap();
    let mut child = spawn_server(root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = DrainedStderr::spawn(child.stderr.take().unwrap());
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0", "id":1, "method":"tools/list", "params":{}}),
    );
    let called = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc":"2.0", "id":2, "method":"tools/call",
            "params":{"name":"__bifrost_retention_census", "arguments":{}}
        }),
    );
    drop(stdin);
    assert!(child.wait().expect("wait census-control server").success());
    assert!(listed["result"]["tools"].is_array(), "{listed}");
    assert!(
        !listed.to_string().contains("__bifrost_retention_census"),
        "hidden control leaked into tools/list or its schemas: {listed}"
    );
    assert!(called["error"].is_null(), "{called}");
    #[cfg(feature = "test-support")]
    {
        assert_eq!(called["result"]["isError"], false, "{called}");
        let result = &called["result"]["structuredContent"];
        assert!(
            matches!(result["status"].as_str(), Some("available" | "unavailable")),
            "hidden control was not dispatched to the census service: {called}"
        );
        if result["status"] == "unavailable" {
            assert!(result["reason"].is_string(), "{called}");
        }
    }
    #[cfg(not(feature = "test-support"))]
    {
        assert_eq!(called["result"]["isError"], true, "{called}");
        assert!(
            called["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|message| message.contains("Unknown tool: __bifrost_retention_census")),
            "default build exposed the hidden census control: {called}"
        );
    }
}

fn initialize_session(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
) -> Value {
    initialize_session_speaking(stdin, reader, stderr, "2025-11-25")
}

fn initialize_session_speaking(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    protocol_version: &str,
) -> Value {
    let initialize = round_trip(
        stdin,
        reader,
        stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    );
    assert_eq!(
        initialize["result"]["protocolVersion"], protocol_version,
        "server did not negotiate the requested revision: {initialize}"
    );
    write_line(
        stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    initialize
}

fn codex_handshake_message(name: &str) -> Value {
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/fixtures/mcp/codex-sandbox-state-handshake.json"
    )))
    .expect("parse recorded Codex MCP handshake fixture");
    fixture
        .get(name)
        .unwrap_or_else(|| panic!("recorded Codex MCP handshake has no {name} message"))
        .clone()
}

fn codex_initialize_request(id: i64) -> Value {
    let mut request = codex_handshake_message("initialize");
    request["id"] = json!(id);
    request
}

/// Send a tool call, answering the `roots/list` request it provokes.
///
/// Bifrost asks a Roots-capable client for its workspace from inside the call
/// that needs one, so a call made while unbound is answered only after the
/// client supplies roots. A call made while already bound provokes no request
/// and its response arrives directly, which is why this peeks at the method
/// rather than assuming an exchange happens.
fn call_tool_answering_roots(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    request: Value,
    roots_result: Value,
) -> Value {
    write_line(stdin, request.clone());
    let message = read_line(reader, stderr);
    if message["method"] != "roots/list" {
        return message;
    }
    write_line(
        stdin,
        json!({ "jsonrpc": "2.0", "id": message["id"], "result": roots_result }),
    );
    let response = read_line(reader, stderr);
    if response["result"]["_meta"]["io.bifrost/incomplete"]["completion"]["reasons"]
        == json!(["workspace_not_ready"])
    {
        round_trip(stdin, reader, stderr, request)
    } else {
        response
    }
}

/// A Codex tool call sent before `initialize` must not bind a workspace.
///
/// The MCP lifecycle permits only `ping` before `initialize`, so the server
/// refuses the call outright and ends the session rather than answering it.
/// That is stricter than returning an "unbound workspace" error: the sandbox
/// metadata is never even interpreted, and the sandbox root is never touched.
/// `server/discover` is the stateless 2026-07-28 entry point: a client sends it
/// *instead of* `initialize`, carrying the negotiation keys in `_meta`, and
/// rmcp answers it before any session exists. It is not a mid-session call.
#[test]
fn rmcp_host_answers_2026_07_28_discovery_before_any_handshake() {
    let workspace = InlineTestProject::new()
        .file("DiscoverMe.java", "class DiscoverMe {}\n")
        .build();
    let mut child = mcp_server_command(workspace.root(), "searchtools", &[])
        .spawn()
        .expect("spawn RMCP bifrost");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let discover = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }}
        }),
    );
    let versions = discover["result"]["supportedVersions"]
        .as_array()
        .unwrap_or_else(|| panic!("server/discover must list supported versions: {discover}"));
    assert_eq!(
        versions,
        &[json!("2025-11-25"), json!("2026-07-28")],
        "server/discover must advertise exactly the revisions Bifrost validates: {discover}"
    );
    assert_eq!(
        discover["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "bifrost",
        "{discover}"
    );

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_2026_07_28_clients_get_result_types() {
    let workspace = InlineTestProject::new()
        .file("DiscoverMe.java", "class DiscoverMe {}\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let discover = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );
    assert!(
        discover["result"]["supportedVersions"]
            .as_array()
            .is_some_and(|versions| versions.iter().any(|version| version == "2026-07-28")),
        "the server must advertise the stateless revision: {discover}"
    );

    // The discriminator is what tells a 2026-07-28 client the result is final
    // rather than an MRTR intermediate, so it has to be present.
    let call = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(3, "DiscoverMe"),
    );
    assert_eq!(call["result"]["resultType"], "complete", "{call}");
    assert_eq!(call["result"]["isError"], false, "{call}");

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn cache_hints_reach_new_clients_and_stay_off_the_legacy_wire() {
    let workspace = InlineTestProject::new()
        .file("Cacheable.java", "class Cacheable {}\n")
        .build();

    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );

    let tools = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );
    assert_eq!(tools["result"]["ttlMs"], 300_000, "{tools}");
    // Two servers started in different modes publish different tool lists and
    // nothing in the response says which, so this must not be shared.
    assert_eq!(tools["result"]["cacheScope"], "private", "{tools}");

    let resource = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": {
                "uri": "bifrost://agent-guidance/agents.md",
                "_meta": common::mcp_server::stateless_meta()
            }
        }),
    );
    // Compiled into the binary, so identical for every client of this build.
    assert_eq!(resource["result"]["ttlMs"], 3_600_000, "{resource}");
    assert_eq!(resource["result"]["cacheScope"], "public", "{resource}");

    // Bifrost advertises neither prompts nor resource templates. Returning an
    // SDK-default empty list here would be worse than rejecting the method:
    // every 2026-07-28 list result must carry cache hints, so that default is
    // schema-invalid even though the corresponding capability is absent.
    for (id, method) in [(4, "prompts/list"), (5, "resources/templates/list")] {
        let unsupported = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": { "_meta": common::mcp_server::stateless_meta() }
            }),
        );
        assert_eq!(unsupported["error"]["code"], -32601, "{unsupported}");
    }

    // Tool results are never cacheable: every one depends on the bound
    // workspace and the current state of the files in it.
    let call = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(6, "Cacheable"),
    );
    assert!(call["result"]["ttlMs"].is_null(), "{call}");
    assert!(call["result"]["cacheScope"].is_null(), "{call}");
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());

    // A 2025-11-25 client has no schema for these fields; rmcp strips
    // `resultType` for legacy peers but not the cache hints, so Bifrost has to.
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let tools = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    assert!(tools["result"]["ttlMs"].is_null(), "{tools}");
    assert!(tools["result"]["cacheScope"].is_null(), "{tools}");
    let resource = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": "bifrost://agent-guidance/agents.md" }
        }),
    );
    assert!(resource["result"]["ttlMs"].is_null(), "{resource}");
    assert!(resource["result"]["cacheScope"].is_null(), "{resource}");
    for (id, method) in [(4, "prompts/list"), (5, "resources/templates/list")] {
        let unsupported = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": {} }),
        );
        assert_eq!(unsupported["error"]["code"], -32601, "{unsupported}");
    }

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn legacy_clients_never_see_a_result_type() {
    let workspace = InlineTestProject::new()
        .file("LegacyOnly.java", "class LegacyOnly {}\n")
        .build();
    // Pinned: the fallback host has no `resultType` to suppress, so asserting
    // its absence there would pass without testing anything.
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let call = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "search_symbols", "arguments": { "patterns": ["LegacyOnly"] } }
        }),
    );
    // A 2025-11-25 client has no `resultType` in its schema; emitting one would
    // be a wire-shape regression for every client that ships today.
    assert!(
        call["result"]["resultType"].is_null(),
        "a legacy session must not carry resultType: {call}"
    );
    assert_eq!(call["result"]["isError"], false, "{call}");

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// The tools whose `structuredContent` shapes are published as contracts.
/// published tool answers with a shape that is not yet a declared contract.
const OUTPUT_SCHEMA_TOOLS: [&str; 21] = [
    "query_code",
    "query_code_diagnostics",
    "update_paths",
    "update_to_revision",
    "analyze_diff",
    "get_symbol_locations",
    "get_symbol_ancestors",
    "score_diff",
    "list_function_sources",
    "blast_radius",
    "cyclomatic_complexity",
    "missing_tests",
    "get_active_workspace",
    "list_policies",
    "search_symbols",
    "get_definitions_by_location",
    "report_structural_clone_smells",
    "report_test_assertion_smells",
    "compute_cyclomatic_complexity",
    "compute_cognitive_complexity",
    "file_graph",
];

#[test]
fn output_schema_reaches_every_supported_revision() {
    let workspace = InlineTestProject::new()
        .file("Described.java", "class Described {}\n")
        .build();

    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    );
    let tools = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    let mut advertising: Vec<&str> = tools
        .iter()
        .filter(|tool| tool.get("outputSchema").is_some())
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    advertising.sort_unstable();
    let mut expected = OUTPUT_SCHEMA_TOOLS;
    expected.sort_unstable();
    assert_eq!(advertising, expected, "{listed}");
    for tool_name in OUTPUT_SCHEMA_TOOLS {
        // Asserts the 2020-12 dialect declaration.
        advertised_output_schema(&tools, tool_name);
    }
    // A tool outside the slice must stay silent rather than advertise a shape
    // nobody has reviewed as a contract.
    assert!(
        tools
            .iter()
            .find(|tool| tool["name"] == "get_file_contents")
            .expect("get_file_contents descriptor")
            .get("outputSchema")
            .is_none(),
        "{listed}"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());

    // The other supported revision is stateless. Its tools/list result must
    // publish the same reviewed output contracts through the modern wire
    // shape; revisions older than 2025-11-25 are intentionally not advertised.
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "server/discover",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );

    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );
    let mut stateless_advertising: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter(|tool| tool.get("outputSchema").is_some())
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    stateless_advertising.sort_unstable();
    assert_eq!(stateless_advertising, expected, "{listed}");
    assert_eq!(listed["result"]["resultType"], "complete", "{listed}");

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn update_paths_transport_fences_edits_and_describes_its_result() {
    let workspace = InlineTestProject::new()
        .file("Fence.java", "class Fence { void before() {} }\n")
        .build();
    let mut child = mcp_server_command(workspace.root(), "searchtools", &[])
        .spawn()
        .expect("spawn mcp server");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = DrainedStderr::spawn(child.stderr.take().unwrap());
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    let descriptor = tools
        .iter()
        .find(|tool| tool["name"] == "update_paths")
        .unwrap();
    assert!(
        descriptor["description"]
            .as_str()
            .unwrap()
            .contains("List every changed path")
    );
    assert_eq!(descriptor["annotations"]["readOnlyHint"], false);
    assert!(
        descriptor["inputSchema"]["properties"]["paths"]
            .get("maxItems")
            .is_none()
    );
    fs::write(
        workspace.root().join("Fence.java"),
        "class Fence { void after() {} }\n",
    )
    .unwrap();
    let updated = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        2,
        "update_paths",
        json!({"paths": vec!["Fence.java"; 1025]}),
    );
    assert_eq!(updated["result"]["isError"], false, "{updated}");
    assert_structured_content_matches_advertised_schema(tools, "update_paths", &updated);
    assert_eq!(
        updated["result"]["structuredContent"],
        json!({"applied_paths": ["Fence.java"]}),
        "{updated}"
    );
    let found = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        3,
        "search_symbols",
        json!({"patterns":["after"]}),
    );
    assert_eq!(
        found["result"]["structuredContent"]["total_files"], 1,
        "{found}"
    );
    assert!(
        found["result"]["structuredContent"]["files"]
            .to_string()
            .contains("after"),
        "{found}"
    );
    for (offset, arguments) in [
        json!({}),
        json!({"paths":[1]}),
        json!({"paths":[""]}),
        json!({"paths":["../outside"]}),
    ]
    .into_iter()
    .enumerate()
    {
        let invalid = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            common::mcp_wire::tool_call_request(10 + offset as i64, "update_paths", arguments),
        );
        assert_eq!(invalid["error"]["code"], -32602, "{invalid}");
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn output_schema_describes_real_workspace_and_policy_results() {
    let workspace = InlineTestProject::new()
        .file("Described.java", "class Described {}\n")
        .build();
    let repo = Repository::init(workspace.root()).expect("initialize schema fixture repository");
    let mut index = repo.index().expect("schema fixture index");
    index
        .add_all(["*"], IndexAddOption::DEFAULT, None)
        .expect("stage schema fixture");
    index.write().expect("write schema fixture index");
    let tree = repo
        .find_tree(index.write_tree().expect("schema fixture tree id"))
        .expect("schema fixture tree");
    let signature = Signature::now("Tester", "tester@example.com").expect("signature");
    repo.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])
        .expect("commit schema fixture");
    fs::write(
        workspace.root().join("Described.java"),
        "class Described { void changed() {} }\n",
    )
    .expect("edit schema fixture");
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    );
    let tools = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone();

    let functions = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        20,
        "list_function_sources",
        json!({"paths": ["Described.java"]}),
    );
    assert_eq!(
        functions["result"]["structuredContent"]["summary"]["record_count"], 1,
        "{functions}"
    );
    let record = &functions["result"]["structuredContent"]["records"][0];
    assert_eq!(record["name"], "changed");
    assert_eq!(record["source"], "void changed() {}");
    assert_eq!(
        record["blob_oid"],
        git2::Oid::hash_object(
            git2::ObjectType::Blob,
            b"class Described { void changed() {} }\n"
        )
        .unwrap()
        .to_string()
    );
    assert_structured_content_matches_advertised_schema(
        &tools,
        "list_function_sources",
        &functions,
    );

    let workspace_result = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        2,
        "get_active_workspace",
        json!({}),
    );
    assert_same_canonical_path(
        workspace_result["result"]["structuredContent"]["workspace_path"]
            .as_str()
            .expect("workspace_path"),
        workspace.root(),
    );
    let readiness = &workspace_result["result"]["structuredContent"];
    assert_eq!(readiness["analyzer_ready"], true, "{workspace_result}");
    assert_eq!(
        readiness["workspace_build"]["status"], "completed",
        "{workspace_result}"
    );
    assert!(
        readiness["workspace_build"]["generation"].is_u64(),
        "{workspace_result}"
    );
    assert_structured_content_matches_advertised_schema(
        &tools,
        "get_active_workspace",
        &workspace_result,
    );

    let policies = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        3,
        "list_policies",
        json!({}),
    );
    // Without this the schema check would pass on an empty manifest, proving
    // nothing about the entry shape.
    assert!(
        policies["result"]["structuredContent"]["packs"]
            .as_array()
            .is_some_and(|entries| !entries.is_empty()),
        "{policies}"
    );
    assert_structured_content_matches_advertised_schema(&tools, "list_policies", &policies);

    let blast_radius = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        4,
        "blast_radius",
        json!({}),
    );
    assert_eq!(
        blast_radius["result"]["structuredContent"]["analysis"]["mode"], "file_imports",
        "{blast_radius}"
    );
    assert_structured_content_matches_advertised_schema(&tools, "blast_radius", &blast_radius);

    let cyclomatic_complexity = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        5,
        "cyclomatic_complexity",
        json!({}),
    );
    assert_eq!(
        cyclomatic_complexity["result"]["structuredContent"]["summary"]["introduced"], 1,
        "{cyclomatic_complexity}"
    );
    assert_structured_content_matches_advertised_schema(
        &tools,
        "cyclomatic_complexity",
        &cyclomatic_complexity,
    );

    let missing_tests = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        6,
        "missing_tests",
        json!({}),
    );
    assert_eq!(
        missing_tests["result"]["structuredContent"]["analysis"]["mode"],
        "file_imports_then_exact_usages",
        "{missing_tests}"
    );
    assert_structured_content_matches_advertised_schema(&tools, "missing_tests", &missing_tests);

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #3170: a request waiting on the analyzer cache build lock names it
/// while it is still waiting.
///
/// The reproduction from the issue: hold the analyzer cache build lock from
/// another process and call a diff-derived tool. Before this, the tool's
/// thread parked in `File::lock` and the client was told only that the tool
/// "exhausted its request budget", which is why five occurrences on the
/// Windows runner produced no diagnosis at all.
///
/// This asserted that budget error until now, and could not be made reliable
/// that way: it raced a wall-clock budget against however long a loaded runner
/// takes to reach the lock, and failed on the Windows leg at a 5s budget and
/// again at 20s, the second time with the request still short of the first
/// diff phase. The phase is the same diagnostic without the race. The request
/// publishes it while it waits and the host forwards it as a progress
/// notification, so a slow box only makes this test wait longer for it.
///
/// The host sends no response at all for a request cancelled by
/// `notifications/cancelled` (rmcp drops it), so the naming proof here is the
/// phase; releasing the lock afterwards proves the wait was the only thing
/// holding the call up. The analyzer's own lock error is covered by
/// `a_held_build_lock_ends_a_budgeted_request_by_naming_the_lock`.
///
/// Everything the request does before the lock -- opening the repository,
/// resolving the endpoints, materializing the diff, opening the shared cache,
/// starting the base revision analyzer -- publishes a phase of its own, so a
/// request that never reaches the lock still reports where it is instead of
/// falling back to "executing <tool>".
#[test]
#[hardwon(
    "#3170: a Windows cache build lock wedged a schema-contract request instead of reporting its phase"
)]
fn a_held_build_lock_is_reported_as_the_request_phase() {
    let workspace = InlineTestProject::new()
        .file("Described.java", "class Described {}\n")
        .build();
    let repo = Repository::init(workspace.root()).expect("initialize lock fixture repository");
    let mut index = repo.index().expect("lock fixture index");
    index
        .add_all(["*"], IndexAddOption::DEFAULT, None)
        .expect("stage lock fixture");
    index.write().expect("write lock fixture index");
    let tree = repo
        .find_tree(index.write_tree().expect("lock fixture tree id"))
        .expect("lock fixture tree");
    let signature = Signature::now("Tester", "tester@example.com").expect("signature");
    repo.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])
        .expect("commit lock fixture");
    fs::write(
        workspace.root().join("Described.java"),
        "class Described { void changed() {} }\n",
    )
    .expect("edit lock fixture");

    let mut child = common::ignore_home::IsolatedCommand::new(Command::new(
        common::mcp_server::mcp_server_binary(),
    ))
    .arg("--root")
    .arg(workspace.root())
    .arg("--mcp")
    .arg("searchtools")
    // Long enough that it never fires: the lock is released as soon as the
    // phase that names it arrives, so this test costs the fixture build
    // plus a lock poll, not a budget.
    .env(MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV, "60")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn bifrost");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    // The workspace build takes the same lock, so let it finish and release
    // before the test takes it.
    call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        1,
        "get_active_workspace",
        json!({}),
    );

    let (held, lock_path) = hold_analyzer_cache_build_lock(workspace.root());
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "cyclomatic_complexity",
                "arguments": {},
                "_meta": { "progressToken": "lock-wait" }
            }
        }),
    );

    // Nothing but this call's progress can arrive while the lock is held: the
    // call cannot finish without it, and no other request is in flight.
    let mut progress = Vec::new();
    let lock_phase = loop {
        let message = read_line(&mut reader, &mut stderr);
        assert_eq!(
            message["method"], "notifications/progress",
            "the call cannot answer while another process holds the build lock: {message}"
        );
        assert_eq!(message["params"]["progressToken"], "lock-wait", "{message}");
        let phase = message["params"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("every phase notification carries a message: {message}"))
            .to_string();
        progress.push(message["params"].clone());
        if phase.starts_with("waiting for the analyzer cache build lock") {
            break phase;
        }
    };
    assert!(
        lock_phase.contains(&lock_path.display().to_string()),
        "the phase must name the lock file the request is waiting on: {lock_phase}"
    );
    assert_progress_is_monotonic(&progress);

    // The wait was the only thing holding the call up: released, it answers.
    drop(held);
    let (response, _) = read_response_collecting_progress(&mut reader, &mut stderr, 2);
    assert_eq!(response["result"]["isError"], false, "{response}");

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
#[hardwon(
    "#13147: the cold MCP index build waited on the shared cache build lock without telling the client"
)]
fn a_cold_index_build_reports_and_clears_the_build_lock_holder() {
    let workspace = InlineTestProject::new()
        .file("Described.java", "class Described {}\n")
        .build();
    let cache_dir = workspace.root().join(".bifrost").join("cache");
    fs::create_dir_all(&cache_dir).expect("create workspace cache");
    let store_dir = cache_dir.join(brokk_bifrost_core::gitblob::CACHE_DIR_STORE_SUBDIR);
    fs::create_dir_all(&store_dir).expect("create the BIFROST_CACHE_DIR store child");
    let db_path = store_dir.join(brokk_bifrost_core::cache_db::cache_db_file_name());
    let purpose = "building the analyzer for another worktree";
    let held = brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire(&db_path, purpose)
        .expect("hold the cold build lock");
    let mut child = common::ignore_home::IsolatedCommand::new(Command::new(
        common::mcp_server::mcp_server_binary(),
    ))
    .arg("--root")
    .arg(workspace.root())
    .arg("--mcp")
    .arg("searchtools")
    .env("BIFROST_CACHE_DIR", &cache_dir)
    .env_remove(MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn bifrost");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let wait_text = "waiting for the analyzer cache build lock";
    let holder = format!("pid {} on ", std::process::id());
    let watchdog = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let response = common::mcp_wire::round_trip_json_line(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":"get_active_workspace", "arguments":{}}}),
        );
        let probe = &response["result"]["structuredContent"];
        assert_eq!(probe["analyzer_ready"], false, "{response}");
        assert_eq!(probe["workspace_build"]["status"], "running", "{response}");
        if probe["workspace_build"]["phase"]
            .as_str()
            .is_some_and(|phase| phase.contains(wait_text))
        {
            let phase = probe["workspace_build"]["phase"].as_str().unwrap();
            assert!(
                phase.contains(&holder) && phase.contains(purpose),
                "{response}"
            );
            break;
        }
        assert!(std::time::Instant::now() < watchdog, "{response}");
        thread::sleep(Duration::from_millis(10));
    }
    let response = common::mcp_wire::round_trip_json_line(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{
            "name":"get_summaries", "arguments":{"targets":["Described.java"]}}}),
    );
    let encoded = response.to_string();
    assert!(
        encoded.contains(wait_text) && encoded.contains(&holder) && encoded.contains(purpose),
        "{response}"
    );
    assert_eq!(
        response["result"]["_meta"]["io.bifrost/incomplete"]["completion"]["reasons"],
        json!(["workspace_not_ready"])
    );
    drop(held);
    call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        3,
        "get_active_workspace",
        json!({}),
    );
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0", "id":4, "method":"tools/call", "params":{
        "name":"get_active_workspace", "arguments":{}, "_meta":{"progressToken":"cold-lock-released"}}}),
    );
    let (response, progress) = read_response_collecting_progress(&mut reader, &mut stderr, 4);
    assert_eq!(
        response["result"]["structuredContent"]["analyzer_ready"],
        true
    );
    let completed = progress
        .iter()
        .find(|n| n["_meta"]["io.bifrost/workspace-build"]["status"] == "completed")
        .unwrap_or_else(|| panic!("no completed snapshot: {progress:?}"));
    assert!(!completed.to_string().contains(wait_text), "{completed}");
    assert!(completed["_meta"]["io.bifrost/workspace-build"]["phase"].is_null());
    let response = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        5,
        "get_summaries",
        json!({"targets":["Described.java"]}),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_eq!(
        response["result"]["structuredContent"]["summaries"][0]["path"], "Described.java",
        "{response}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Take the analyzer cache build lock of the workspace rooted at `root`, the
/// way another builder in another process holds it, and report which file it
/// is so a test can assert the wait names it.
fn hold_analyzer_cache_build_lock(root: &std::path::Path) -> (fs::File, std::path::PathBuf) {
    let cache_dir = brokk_bifrost_core::gitblob::cache_dir_path(root);
    let lock_path = fs::read_dir(&cache_dir)
        .expect("the built workspace has a cache directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".initial-build.lock"))
        })
        .unwrap_or_else(|| panic!("no build lock in {}", cache_dir.display()));
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open the build lock");
    file.lock().expect("hold the build lock");
    (file, lock_path)
}

/// `search_symbols` answers in four shapes and every one of them has to satisfy
/// the single advertised schema: a ranked hit, a bounded answer, an empty
/// answer, and the overload reply that reports counts instead of results.
///
/// The overload needs more deduplicated candidates than
/// `SEARCH_SYMBOLS_MAX_RANKED_CANDIDATES` (10_000), which is why this workspace
/// carries a generated file with that many declarations; the other three shapes
/// share the server so the corpus is indexed once.
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[hardwon("#4627: fresh Python functions rescanned all earlier declaration metadata")]
fn output_schema_describes_search_symbols_hits_bounds_and_overload() {
    let generated_declarations: String = (0..10_000)
        .map(|index| format!("def widget{index}(): pass\n"))
        .collect();
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("widgets.py", generated_declarations)
        .file("alpha.py", "def shared_handler(): pass\n")
        .file("beta.py", "def shared_handler_two(): pass\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    );
    let tools = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone();

    let hits = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        2,
        "search_symbols",
        json!({ "patterns": ["shared_handler"] }),
    );
    let hit_content = &hits["result"]["structuredContent"];
    assert_eq!(hit_content["truncated"], false, "{hits}");
    assert!(
        hit_content["files"]
            .as_array()
            .is_some_and(|files| !files.is_empty()),
        "{hits}"
    );
    assert_structured_content_matches_advertised_schema(&tools, "search_symbols", &hits);

    let bounded = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        3,
        "search_symbols",
        json!({ "patterns": ["shared_handler"], "limit": 1 }),
    );
    let bounded_content = &bounded["result"]["structuredContent"];
    assert_eq!(bounded_content["truncated"], true, "{bounded}");
    assert_eq!(bounded_content["files"].as_array().map(Vec::len), Some(1));
    assert_structured_content_matches_advertised_schema(&tools, "search_symbols", &bounded);

    let overloaded = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        4,
        "search_symbols",
        json!({ "patterns": ["widget"] }),
    );
    let overloaded_content = &overloaded["result"]["structuredContent"];
    assert!(
        overloaded_content["too_many_matches"]["total_candidates"]
            .as_u64()
            .is_some_and(|total| total > 10_000),
        "{overloaded}"
    );
    // Ranking was skipped, not truncated, so the overload reply carries counts
    // and no file at all.
    assert_eq!(overloaded_content["total_files"], 0, "{overloaded}");
    assert_structured_content_matches_advertised_schema(&tools, "search_symbols", &overloaded);

    let empty = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        5,
        "search_symbols",
        json!({ "patterns": ["ZzzNoSuchDeclarationAnywhere"] }),
    );
    let empty_content = &empty["result"]["structuredContent"];
    assert_eq!(empty_content["files"].as_array().map(Vec::len), Some(0));
    assert_eq!(empty_content["truncated"], false, "{empty}");
    assert!(empty_content.get("too_many_matches").is_none(), "{empty}");
    assert_structured_content_matches_advertised_schema(&tools, "search_symbols", &empty);

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn rootless_mcp_binds_through_mrtr_roots_on_2026_07_28() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    fs::write(
        plugin_dir.path().join("PluginOnly.java"),
        "class PluginOnly {}\n",
    )
    .expect("write plugin fixture");
    let workspace = InlineTestProject::new()
        .file("MrtrWorkspace.java", "class MrtrWorkspace {}\n")
        .build();

    let mut child = spawn_rootless_server(plugin_dir.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );

    // 2026-07-28 removed the post-handshake roots lifecycle, so an unbound
    // server answers the tool call with an embedded roots request instead of a
    // result, and the client retries the same call once it can answer.
    let search = common::stateless_search_symbols_call(2, "MrtrWorkspace");
    let input_required = round_trip(&mut stdin, &mut reader, &mut stderr, search.clone());
    assert_eq!(
        input_required["result"]["resultType"], "input_required",
        "{input_required}"
    );
    assert_eq!(
        input_required["result"]["inputRequests"]["roots"]["method"], "roots/list",
        "{input_required}"
    );
    let request_state = input_required["result"]["requestState"]
        .as_str()
        .unwrap_or_else(|| panic!("an activation must carry a requestState: {input_required}"));

    // requestState is echoed by the client and so is fully client-controlled.
    // It authorizes nothing; a value the server never issued must not activate
    // a workspace, however well-formed the roots beside it are.
    let workspace_uri = url::Url::from_directory_path(workspace.root())
        .expect("workspace file URI")
        .to_string();
    let mut tampered = search.clone();
    tampered["id"] = json!(3);
    tampered["params"]["requestState"] = json!("bifrost-roots-0-0");
    tampered["params"]["inputResponses"] =
        json!({ "roots": { "roots": [{ "uri": workspace_uri }] } });
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, tampered);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "an unsolicited requestState must not bind a workspace: {refused}"
    );

    let mut retry = search;
    retry["id"] = json!(4);
    retry["params"]["requestState"] = json!(request_state);
    retry["params"]["inputResponses"] = json!({ "roots": { "roots": [{ "uri": workspace_uri }] } });
    let bound = round_trip(&mut stdin, &mut reader, &mut stderr, retry);
    assert_eq!(bound["result"]["isError"], false, "{bound}");
    assert!(bound.to_string().contains("MrtrWorkspace"), "{bound}");
    assert!(!bound.to_string().contains("PluginOnly"), "{bound}");
    assert!(
        !plugin_dir
            .path()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "MRTR activation must not analyze the process working directory"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

fn stateless_run_policy_request(id: i64) -> Value {
    common::mcp_server::stateless_tasks_request(run_policy_request(id))
}

fn stateless_malformed_run_policy_request(id: i64) -> Value {
    common::mcp_server::stateless_tasks_request(malformed_run_policy_request(id))
}

/// Issue #2007: the `2026-07-28` lifecycle is stateless. A rootless client
/// that never sends `initialize` discovers the server, is asked for its roots
/// through MRTR on its first workspace tool call, and executes the retried
/// call -- every request negotiated independently through its own `_meta`.
#[test]
fn rootless_mcp_executes_stateless_2026_07_28_calls_without_initialize() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    fs::write(
        plugin_dir.path().join("PluginOnly.java"),
        "class PluginOnly {}\n",
    )
    .expect("write plugin fixture");
    let workspace = InlineTestProject::new()
        .file("StatelessWorkspace.java", "class StatelessWorkspace {}\n")
        .build();

    let mut child = spawn_rootless_server(plugin_dir.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    // Discovery opens the session; there is no initialize and no
    // notifications/initialized anywhere in this exchange.
    let discover = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );
    assert!(
        discover["result"]["supportedVersions"]
            .as_array()
            .is_some_and(|versions| versions.iter().any(|version| version == "2026-07-28")),
        "{discover}"
    );

    let search = common::stateless_search_symbols_call(2, "StatelessWorkspace");
    let input_required = round_trip(&mut stdin, &mut reader, &mut stderr, search.clone());
    assert_eq!(
        input_required["result"]["resultType"], "input_required",
        "an unbound stateless call must be answered with an MRTR roots activation: {input_required}"
    );
    assert_eq!(
        input_required["result"]["inputRequests"]["roots"]["method"], "roots/list",
        "{input_required}"
    );
    let request_state = input_required["result"]["requestState"]
        .as_str()
        .unwrap_or_else(|| panic!("an activation must carry a requestState: {input_required}"));

    let workspace_uri = url::Url::from_directory_path(workspace.root())
        .expect("workspace file URI")
        .to_string();
    let mut retry = common::stateless_search_symbols_call(3, "StatelessWorkspace");
    retry["params"]["requestState"] = json!(request_state);
    retry["params"]["inputResponses"] = json!({ "roots": { "roots": [{ "uri": workspace_uri }] } });
    let bound = round_trip(&mut stdin, &mut reader, &mut stderr, retry);
    assert_eq!(
        bound["result"]["resultType"], "complete",
        "the retry must bind the validated root and execute: {bound}"
    );
    assert_eq!(bound["result"]["isError"], false, "{bound}");
    assert!(bound.to_string().contains("StatelessWorkspace"), "{bound}");
    assert!(!bound.to_string().contains("PluginOnly"), "{bound}");

    // A later call on the bound workspace needs no further activation, and
    // still carries its own negotiation keys like every stateless request.
    let followup = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(4, "StatelessWorkspace"),
    );
    assert_eq!(followup["result"]["resultType"], "complete", "{followup}");
    assert_eq!(followup["result"]["isError"], false, "{followup}");

    assert!(
        !plugin_dir
            .path()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "stateless activation must not analyze the process working directory"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #2007 negative coverage: every stateless request is validated on its
/// own, and nothing short of a Bifrost-issued activation binds a workspace.
#[test]
fn stateless_2026_07_28_requests_are_independently_validated() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    let workspace = InlineTestProject::new()
        .file("Validated.java", "class Validated {}\n")
        .build();
    let workspace_uri = url::Url::from_directory_path(workspace.root())
        .expect("workspace file URI")
        .to_string();

    let mut child = spawn_rootless_server(plugin_dir.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );

    // Required request metadata is per request: declaring the version without
    // the capabilities key is refused at dispatch, before any tool runs.
    let mut missing_capabilities = common::stateless_search_symbols_call(2, "Validated");
    missing_capabilities["params"]["_meta"] =
        json!({ "io.modelcontextprotocol/protocolVersion": "2026-07-28" });
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, missing_capabilities);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("required fields")),
        "a stateless request missing required metadata must be refused: {refused}"
    );

    // So is omitting `_meta` entirely on a session that opened statelessly.
    let mut no_meta = common::stateless_search_symbols_call(3, "Validated");
    no_meta["params"]
        .as_object_mut()
        .expect("params object")
        .remove("_meta");
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, no_meta);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("required fields")),
        "a stateless request without _meta must be refused: {refused}"
    );

    // An unknown protocol version is refused per request as well.
    let mut unknown_version = common::stateless_search_symbols_call(4, "Validated");
    unknown_version["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] =
        json!("2099-01-01");
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, unknown_version);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Unsupported protocol version")),
        "an unknown protocol version must be refused: {refused}"
    );

    // A requestState Bifrost never issued must not bind, however well-formed
    // the roots beside it are.
    let mut tampered = common::stateless_search_symbols_call(5, "Validated");
    tampered["params"]["requestState"] = json!("bifrost-roots-0-0");
    tampered["params"]["inputResponses"] =
        json!({ "roots": { "roots": [{ "uri": workspace_uri }] } });
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, tampered);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "an unsolicited requestState must not bind a workspace: {refused}"
    );

    // A genuine activation answered with unusable roots binds nothing, and
    // only one round is offered: the retry gets the plain unbound error.
    let activation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(6, "Validated"),
    );
    assert_eq!(
        activation["result"]["resultType"], "input_required",
        "{activation}"
    );
    let request_state = activation["result"]["requestState"]
        .as_str()
        .unwrap_or_else(|| panic!("an activation must carry a requestState: {activation}"));
    let missing_dir_uri = url::Url::from_directory_path(workspace.root().join("no-such-dir"))
        .expect("missing dir URI")
        .to_string();
    let mut unusable = common::stateless_search_symbols_call(7, "Validated");
    unusable["params"]["requestState"] = json!(request_state);
    unusable["params"]["inputResponses"] = json!({ "roots": { "roots": [
        { "uri": "https://example.com/not-a-file-root" },
        { "uri": missing_dir_uri }
    ] } });
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, unusable);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "unusable roots must leave the server unbound: {refused}"
    );

    // The spent requestState is single use: replaying it with usable roots is
    // no longer an activation.
    let mut replay = common::stateless_search_symbols_call(8, "Validated");
    replay["params"]["requestState"] = json!(request_state);
    replay["params"]["inputResponses"] =
        json!({ "roots": { "roots": [{ "uri": workspace_uri }] } });
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, replay);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "a replayed requestState must not bind a workspace: {refused}"
    );

    assert!(
        !workspace
            .root()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "no refused request may have analyzed the workspace"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Read messages until the response for `id` arrives, collecting the
/// `notifications/progress` params seen on the way. Any other interleaved
/// message fails the test: nothing but progress may precede the response.
fn read_response_collecting_progress(
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    id: i64,
) -> (Value, Vec<Value>) {
    let mut progress = Vec::new();
    loop {
        let message = read_line(reader, stderr);
        if message["id"] == json!(id) {
            return (message, progress);
        }
        assert_eq!(
            message["method"], "notifications/progress",
            "unexpected message while waiting for response {id}: {message}"
        );
        progress.push(message["params"].clone());
    }
}

fn assert_progress_is_monotonic(notifications: &[Value]) {
    let mut last = f64::NEG_INFINITY;
    for notification in notifications {
        let value = notification["progress"]
            .as_f64()
            .unwrap_or_else(|| panic!("progress must be a number: {notification}"));
        assert!(
            value > last,
            "progress must increase on every notification: {notifications:?}"
        );
        assert!(
            notification["total"].is_null(),
            "no phase has a known total; inventing one is forbidden: {notification}"
        );
        last = value;
    }
}

/// Issue #7557: with `stream_runs` and a progress token, each policy's run
/// reaches the caller as soon as that policy finishes, before the result, and
/// is the run the final report holds when nothing reviews it afterwards.
#[test]
fn run_policy_streams_each_finished_run_before_the_result() {
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", MCP_POLICY_APP)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .file(
            "policies/dynamic-eval-copy.rqlp",
            MCP_DYNAMIC_EVAL_POLICY.replace(
                "\"bifrost.security.dynamic-eval\"",
                "\"bifrost.security.dynamic-eval-copy\"",
            ),
        )
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        -1,
        "get_active_workspace",
        json!({}),
    );

    let call = |id: i64, stream_runs: bool| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": [
                        "policies/dynamic-eval.rqlp",
                        "policies/dynamic-eval-copy.rqlp"
                    ],
                    "evaluation_date": "2026-07-27",
                    "stream_runs": stream_runs
                },
                "_meta": { "progressToken": "runs" }
            }
        })
    };
    let streamed_runs = |progress: &[Value]| {
        progress
            .iter()
            .filter_map(|notification| {
                let streamed = &notification["_meta"]["io.bifrost/policy-run"];
                (!streamed.is_null()).then(|| streamed.clone())
            })
            .collect::<Vec<_>>()
    };

    write_line(&mut stdin, call(2, true));
    let (response, progress) = read_response_collecting_progress(&mut reader, &mut stderr, 2);
    assert_eq!(response["result"]["isError"], false, "{response}");
    let report = &response["result"]["structuredContent"]["report"];
    let mut streamed = streamed_runs(&progress);
    streamed.sort_by_key(|streamed| streamed["policy_id"].as_str().unwrap().to_string());
    let policy_ids = streamed
        .iter()
        .map(|streamed| streamed["policy_id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        policy_ids,
        [
            "bifrost.security.dynamic-eval",
            "bifrost.security.dynamic-eval-copy"
        ],
        "{progress:?}"
    );
    for streamed in &streamed {
        assert_eq!(streamed["progress"], "completed", "{streamed}");
        let mut final_run = report["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|run| run["policy_id"] == streamed["policy_id"])
            .expect("the report holds every streamed policy")
            .clone();
        // The report measures a run's retained bytes when it retains it.
        let mut streamed_run = streamed["run"].clone();
        for run in [&mut streamed_run, &mut final_run] {
            run["work"]["retained_report_bytes"] = Value::Null;
        }
        assert_eq!(streamed_run, final_run);
    }
    assert_progress_is_monotonic(&progress);

    // Without the opt-in, the same request streams no run.
    write_line(&mut stdin, call(3, false));
    let (response, progress) = read_response_collecting_progress(&mut reader, &mut stderr, 3);
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert!(streamed_runs(&progress).is_empty(), "{progress:?}");

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #2005: a caller that supplies `progressToken` observes truthful
/// phase progress -- readiness, admission, execution -- on its own request,
/// with the token echoed exactly; a caller that omits the token gets nothing.
#[test]
fn progress_token_yields_phase_progress_and_silence_without_it() {
    let workspace = InlineTestProject::new()
        .file("Progressive.java", "class Progressive {}\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        -1,
        "get_active_workspace",
        json!({}),
    );

    // A string token, echoed as a string.
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["Progressive"] },
                "_meta": { "progressToken": "progress-abc" }
            }
        }),
    );
    let (response, progress) = read_response_collecting_progress(&mut reader, &mut stderr, 2);
    assert_eq!(response["result"]["isError"], false, "{response}");
    let messages = progress
        .iter()
        .filter(|notification| notification["_meta"]["io.bifrost/workspace-build"].is_null())
        .map(|notification| {
            assert_eq!(
                notification["progressToken"], "progress-abc",
                "the token must be preserved exactly: {notification}"
            );
            notification["message"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        messages,
        vec!["waiting for analyzer admission", "executing search_symbols"],
        "{progress:?}"
    );
    assert_progress_is_monotonic(&progress);

    // An integer token, echoed as a number, not a string.
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["Progressive"] },
                "_meta": { "progressToken": 7 }
            }
        }),
    );
    let (response, progress) = read_response_collecting_progress(&mut reader, &mut stderr, 3);
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert!(!progress.is_empty(), "{response}");
    for notification in &progress {
        assert_eq!(
            notification["progressToken"],
            json!(7),
            "an integer token must stay a number: {notification}"
        );
    }

    // No token, no notifications: the response is the very next message.
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["Progressive"] }
            }
        }),
    );
    let (response, progress) = read_response_collecting_progress(&mut reader, &mut stderr, 4);
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert!(
        progress.is_empty(),
        "a caller that did not opt in must receive no progress: {progress:?}"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #2005: concurrent calls with distinct tokens must never cross-route.
/// Every notification carries the token of exactly the call whose phases it
/// reports, and each token's progress is independently monotonic.
#[test]
fn concurrent_progress_tokens_never_cross_route() {
    let workspace = InlineTestProject::new()
        .file(
            "Concurrent.java",
            "public class Concurrent { public void run() {} }\n",
        )
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        -1,
        "get_active_workspace",
        json!({}),
    );

    // Both calls are on the wire before either response, so their phase
    // notifications can interleave freely; routing is what must not.
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "scan_usages_by_location",
                "arguments": { "targets": [{ "path": "Concurrent.java", "line": 1, "symbol": "Concurrent" }] },
                "_meta": { "progressToken": "scan-token" }
            }
        }),
    );
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["Concurrent"] },
                "_meta": { "progressToken": "search-token" }
            }
        }),
    );

    let mut responses = HashMap::new();
    let mut progress_by_token: HashMap<String, Vec<Value>> = HashMap::new();
    while responses.len() < 2 {
        let message = read_line(&mut reader, &mut stderr);
        if let Some(id) = message["id"].as_i64() {
            responses.insert(id, message);
            continue;
        }
        assert_eq!(message["method"], "notifications/progress", "{message}");
        let token = message["params"]["progressToken"]
            .as_str()
            .unwrap_or_else(|| panic!("string token expected: {message}"))
            .to_string();
        progress_by_token
            .entry(token)
            .or_default()
            .push(message["params"].clone());
    }
    assert_eq!(responses[&10]["result"]["isError"], false, "{responses:?}");
    assert_eq!(responses[&11]["result"]["isError"], false, "{responses:?}");

    let scan = &progress_by_token["scan-token"];
    let search = &progress_by_token["search-token"];
    assert_eq!(progress_by_token.len(), 2, "{progress_by_token:?}");
    for (notifications, request_id) in [(scan, 10), (search, 11)] {
        for notification in notifications {
            if let Some(measured) = notification["_meta"].get("io.bifrost/workspace-build") {
                assert_eq!(measured["request_id"], request_id);
            }
        }
    }
    assert_progress_is_monotonic(scan);
    assert_progress_is_monotonic(search);
    assert!(
        scan.iter()
            .any(|n| n["message"] == "executing scan_usages_by_location"),
        "{scan:?}"
    );
    assert!(
        search
            .iter()
            .any(|n| n["message"] == "executing search_symbols"),
        "{search:?}"
    );
    assert!(
        !scan
            .iter()
            .any(|n| n["message"] == "executing search_symbols"),
        "phases of one call must not report under another call's token: {scan:?}"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #2005: cancelling a call that opted into progress leaves the session
/// healthy. The cancelled call's progress stops with the call, and the next
/// call is served normally.
#[test]
fn cancellation_with_progress_in_flight_leaves_the_session_healthy() {
    let workspace = InlineTestProject::new()
        .file("Cancellable.java", "class Cancellable {}\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        -1,
        "get_active_workspace",
        json!({}),
    );

    // Cancel immediately after sending, so the cancellation lands during
    // readiness, admission, or execution -- whichever phase the call is in.
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "scan_usages_by_location",
                "arguments": { "targets": [{ "path": "Cancellable.java", "line": 1, "symbol": "Cancellable" }] },
                "_meta": { "progressToken": "doomed" }
            }
        }),
    );
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": 20, "reason": "test cancels" }
        }),
    );
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["Cancellable"] }
            }
        }),
    );

    // The cancelled call may or may not still answer, depending on how far it
    // got; the follow-up must answer either way, and the only other traffic
    // permitted on the wire is the doomed call's own progress.
    loop {
        let message = read_line(&mut reader, &mut stderr);
        if message["id"] == json!(21) {
            assert_eq!(message["result"]["isError"], false, "{message}");
            break;
        }
        if message["id"] == json!(20) {
            continue;
        }
        assert_eq!(message["method"], "notifications/progress", "{message}");
        assert_eq!(message["params"]["progressToken"], "doomed", "{message}");
    }

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Open a session declaring the MCP Tasks extension (SEP-2663).
fn initialize_tasks_session(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    protocol_version: &str,
) -> Value {
    let initialize = round_trip(
        stdin,
        reader,
        stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": { "extensions": { "io.modelcontextprotocol/tasks": {} } },
                "clientInfo": { "name": "tasks-client", "version": "1" }
            }
        }),
    );
    write_line(
        stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    initialize
}

fn run_policy_request(id: i64) -> Value {
    run_policy_request_with_selector(id, "policy_files", json!(["policies/dynamic-eval.rqlp"]))
}

fn run_policy_request_with_selector(id: i64, field: &str, values: Value) -> Value {
    let mut arguments = serde_json::Map::new();
    arguments.insert(field.to_owned(), values);
    arguments.insert("evaluation_date".to_owned(), json!("2026-07-27"));
    arguments.insert("fail_on".to_owned(), json!("warning"));
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "run_policy",
            "arguments": arguments
        }
    })
}

fn malformed_run_policy_request(id: i64) -> Value {
    run_policy_request_with_selector(
        id,
        "policy_ids",
        json!(["bifrost.correctness.dynamic-evaluation"]),
    )
}

fn assert_compact_malformed_run_policy_reply(response: &Value, task_capable: bool) {
    assert!(response["error"].is_null(), "{response}");
    assert_eq!(response["result"]["isError"], false, "{response}");
    if task_capable {
        assert_ne!(response["result"]["resultType"], "task", "{response}");
    }
    let structured = &response["result"]["structuredContent"];
    assert_eq!(structured["status"], "unreliable", "{response}");
    assert_eq!(structured["exit_status"], 2, "{response}");
    assert_sha256_correlation(
        structured["request_correlation_id"]
            .as_str()
            .expect("early run_policy correlation"),
    );
    let report = &structured["report"];
    assert_eq!(
        report["schema_version"],
        brokk_bifrost_policy::PolicyReportDocument::SCHEMA_VERSION,
        "{response}"
    );
    assert_eq!(report["rules"], json!([]), "{response}");
    assert_eq!(report["runs"], json!([]), "{response}");
    assert_eq!(report["diagnostics"].as_array().map(Vec::len), Some(1));
    assert_eq!(report["diagnostics"][0]["code"], "suppression-load-failed");
    assert_eq!(
        report["execution"]["completed_policy_ids"],
        json!([]),
        "{response}"
    );
    assert_eq!(
        report["execution"]["pending_policy_ids"],
        json!([]),
        "{response}"
    );
    let stages = report["execution"]["stage_timings"]
        .as_array()
        .expect("stage timings");
    assert!(
        stages
            .iter()
            .any(|timing| timing["stage"] == "policy_selection")
    );
    assert!(
        stages
            .iter()
            .any(|timing| timing["stage"] == "suppression_preflight")
    );
    assert!(
        stages
            .iter()
            .any(|timing| timing["stage"] == "report_construction")
    );
    assert!(
        stages
            .iter()
            .all(|timing| timing["stage"] != "workspace_snapshot")
    );
    assert!(
        stages
            .iter()
            .all(|timing| timing["stage"] != "policy_evaluation")
    );
    assert!(
        serde_json::to_vec(structured)
            .expect("serialize compact report")
            .len()
            < 24_000,
        "malformed suppression report grew unexpectedly: {structured}"
    );
}

/// A workspace whose cold snapshot build and policy run are slow enough to
/// observe a task in flight: enough files that readiness alone takes long
/// past any cancellation or tiny-TTL window a test needs to hit.
fn slow_policy_project() -> common::BuiltInlineTestProject {
    let mut project = InlineTestProject::with_language(Language::Python)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY);
    for index in 0..300 {
        project = project.file(
            format!("src/module_{index}.py"),
            format!("def handler_{index}(value):\n    return eval(value)\n"),
        );
    }
    project.build()
}

/// Issue #2006: a capable `2026-07-28` client calling `run_policy` receives a
/// durable task handle and collects the finished report by polling, after the
/// initiating request has ended. The terminal result preserves the synchronous
/// content/structured-content contract, pinned by comparing the embedded
/// report against a direct in-process policy evaluation.
#[test]
fn mcp_tasks_run_policy_completes_through_a_task_handle() {
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", MCP_POLICY_APP)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .build();
    let expected = evaluate_policy_files(
        workspace.root(),
        &[PathBuf::from("policies/dynamic-eval.rqlp")],
        &PolicyEvaluationOptions::new("2026-07-27".parse().expect("fixed evaluation date"))
            .with_fail_on(PolicyFailOn::Warning),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("direct policy evaluation");
    let mut expected_report = serde_json::to_value(expected.report()).expect("serialize report");

    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let discover = discover_tasks_server(&mut stdin, &mut reader, &mut stderr);
    assert!(
        discover["result"]["capabilities"]["extensions"]
            .get("io.modelcontextprotocol/tasks")
            .is_some(),
        "the server must advertise the tasks extension: {discover}"
    );

    let created = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        stateless_run_policy_request(1),
    );
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    assert_eq!(created["result"]["status"], "working", "{created}");
    assert!(created["result"]["ttlMs"].is_number(), "{created}");
    let task_id = created["result"]["taskId"]
        .as_str()
        .unwrap_or_else(|| panic!("a task handle must carry a taskId: {created}"))
        .to_string();

    let terminal = poll_task_until_terminal(&mut stdin, &mut reader, &mut stderr, &task_id, 10);
    assert_eq!(terminal["result"]["status"], "completed", "{terminal}");
    let result = &terminal["result"]["result"];
    assert_eq!(result["isError"], false, "{terminal}");
    assert!(
        result["content"][0]["text"].is_string(),
        "the terminal result must keep the synchronous content contract: {terminal}"
    );
    let structured = &result["structuredContent"];
    assert_eq!(structured["status"], "finding", "{terminal}");
    assert_eq!(structured["exit_status"], 1, "{terminal}");
    let mut actual_report = structured["report"].clone();
    mask_batch_remaining_ms(&mut actual_report);
    mask_batch_remaining_ms(&mut expected_report);
    assert_eq!(actual_report, expected_report, "{terminal}");
    assert_sha256_correlation(
        structured["request_correlation_id"]
            .as_str()
            .expect("task correlation"),
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #2006: clients without the extension must never receive a
/// task-shaped result -- neither a `2026-07-28` client that did not declare
/// it, nor a legacy `2025-11-25` client that did (tasks require the new
/// revision's result discriminators).
#[test]
fn mcp_tasks_never_reach_incapable_or_legacy_clients() {
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", MCP_POLICY_APP)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .build();

    // A 2026-07-28 request without the capability keeps synchronous behavior,
    // and its tasks/get is refused before reaching Bifrost's handler.
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "server/discover",
            "params": { "_meta": common::mcp_server::stateless_meta() }
        }),
    );
    let mut request = run_policy_request(1);
    request["params"]["_meta"] = common::mcp_server::stateless_meta();
    let synchronous = round_trip(&mut stdin, &mut reader, &mut stderr, request);
    assert_eq!(
        synchronous["result"]["resultType"], "complete",
        "{synchronous}"
    );
    assert_eq!(
        synchronous["result"]["structuredContent"]["status"], "finding",
        "{synchronous}"
    );
    let refused = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tasks/get",
            "params": { "taskId": "irrelevant", "_meta": common::mcp_server::stateless_meta() }
        }),
    );
    assert!(
        !refused["error"].is_null(),
        "tasks/get without the capability must be refused: {refused}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());

    // A 2025-11-25 client declaring the capability still gets synchronous
    // results: the task result shape does not exist in its revision.
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_tasks_session(&mut stdin, &mut reader, &mut stderr, "2025-11-25");
    let synchronous = round_trip(&mut stdin, &mut reader, &mut stderr, run_policy_request(1));
    assert!(
        synchronous["result"]["resultType"].is_null(),
        "a legacy session has no result discriminators at all: {synchronous}"
    );
    assert_eq!(
        synchronous["result"]["structuredContent"]["status"], "finding",
        "{synchronous}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #2006: `tasks/cancel` requests cooperative cancellation and the task
/// settles as terminal `cancelled`, stopping the underlying analyzer work.
#[test]
fn mcp_tasks_cancel_settles_cancelled() {
    let workspace = slow_policy_project();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    discover_tasks_server(&mut stdin, &mut reader, &mut stderr);

    let created = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        stateless_run_policy_request(1),
    );
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let task_id = created["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_string();

    // Cancel immediately: the task is still waiting for the cold snapshot
    // build, so cancellation lands during readiness or admission.
    let ack = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tasks/cancel",
            "params": { "taskId": task_id, "_meta": common::mcp_server::stateless_tasks_meta() }
        }),
    );
    assert!(ack["error"].is_null(), "{ack}");

    let terminal = poll_task_until_terminal(&mut stdin, &mut reader, &mut stderr, &task_id, 10);
    assert_eq!(terminal["result"]["status"], "cancelled", "{terminal}");

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

/// Issue #2006: a task handle is bound to the workspace authorization it was
/// created under. After the client revokes its roots, polling the old handle
/// is refused -- the handle must never carry results across a workspace
/// boundary, even though the task itself completed before the revocation.
#[test]
fn mcp_tasks_handles_die_with_workspace_rebinding() {
    let plugin_dir = TempDir::new().expect("plugin dir");
    let workspace = InlineTestProject::with_language(Language::Python)
        .file("src/app.py", MCP_POLICY_APP)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .build();
    let workspace_uri = url::Url::from_directory_path(workspace.root())
        .expect("workspace file URI")
        .to_string();

    let mut child = spawn_rootless_server(plugin_dir.path(), "workspace|symbol|extended");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    discover_tasks_server(&mut stdin, &mut reader, &mut stderr);

    // Rootless 2026-07-28 binding goes through MRTR: the first call is
    // answered with a roots activation, and the retry that carries the roots
    // is the call that becomes the task.
    let activation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        stateless_run_policy_request(1),
    );
    assert_eq!(
        activation["result"]["resultType"], "input_required",
        "{activation}"
    );
    let request_state = activation["result"]["requestState"]
        .as_str()
        .expect("requestState")
        .to_string();
    let mut retry = stateless_run_policy_request(2);
    retry["params"]["requestState"] = json!(request_state);
    retry["params"]["inputResponses"] = json!({ "roots": { "roots": [{ "uri": workspace_uri }] } });
    let created = round_trip(&mut stdin, &mut reader, &mut stderr, retry);
    assert_eq!(
        created["result"]["resultType"], "task",
        "an MRTR retry from a capable client must still task-ify: {created}"
    );
    let task_id = created["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_string();
    let terminal = poll_task_until_terminal(&mut stdin, &mut reader, &mut stderr, &task_id, 10);
    assert_eq!(terminal["result"]["status"], "completed", "{terminal}");

    // The client withdraws its roots. The next tool call proves the
    // revocation landed (the server is unbound again and starts a fresh MRTR
    // round), and the old handle must now be dead.
    write_line(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/roots/list_changed" }),
    );
    let reactivation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["handler"] },
                "_meta": common::mcp_server::stateless_tasks_meta()
            }
        }),
    );
    assert_eq!(
        reactivation["result"]["resultType"], "input_required",
        "the roots change must unbind the workspace: {reactivation}"
    );

    let refused = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tasks/get",
            "params": { "taskId": task_id, "_meta": common::mcp_server::stateless_tasks_meta() }
        }),
    );
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("workspace authorization was revoked")),
        "a rebound workspace must kill outstanding handles: {refused}"
    );

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

fn assert_codex_metadata_cannot_bind_before_initialize(
    cwd: &std::path::Path,
    sandbox_root: &std::path::Path,
) {
    // Shape 1: a bare pre-initialize call. RMCP 3.3 returns a bounded protocol
    // error before ending startup negotiation; the request never reaches
    // Bifrost's handler and its sandbox metadata is never interpreted.
    let mut child = spawn_rootless_server(cwd, "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let refused = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        codex_search_symbols_call(0, sandbox_root, "codex-test-thread", "CodexWorkspace"),
    );
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message
                .contains("request _meta is missing or has malformed required fields")),
        "pre-initialize traffic must fail at protocol negotiation: {refused}"
    );
    assert!(
        !refused.to_string().contains("CodexWorkspace"),
        "no analyzer result may be returned for an unauthorized workspace: {refused}"
    );
    drop(stdin);
    child.wait().expect("wait bifrost");

    // Shape 2, and the one that actually got through: MCP 2026-07-28 has a
    // stateless lifecycle, so a request whose `_meta` carries the required
    // negotiation keys is dispatched to the handler with no `initialize` at
    // all. Bifrost must still refuse to read a directory on the strength of
    // sandbox metadata alone -- the handshake is what decides whether this
    // connection may name its own workspace. Supplying a junk `requestState`
    // is part of the shape: it steers the call past the MRTR activation branch
    // and straight at the Codex binding path.
    let mut child = spawn_rootless_server(cwd, "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));

    let mut stateless_call =
        codex_search_symbols_call(0, sandbox_root, "codex-test-thread", "CodexWorkspace");
    stateless_call["params"]["requestState"] = json!("unsolicited");
    stateless_call["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] =
        json!("2026-07-28");
    stateless_call["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({});
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, stateless_call);
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not bound to a workspace")),
        "the stateless 2026-07-28 lifecycle must not let Codex metadata bind a workspace \
         without a handshake: {refused}"
    );
    assert!(
        !refused.to_string().contains("CodexWorkspace"),
        "no analyzer result may be returned for an unauthorized workspace: {refused}"
    );
    assert!(
        !sandbox_root
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists(),
        "Codex metadata must not grant workspace authority before capability negotiation"
    );
    drop(stdin);
    child.wait().expect("wait bifrost");
}

fn codex_search_symbols_call(
    id: i64,
    root: &std::path::Path,
    thread_id: &str,
    pattern: &str,
) -> Value {
    let sandbox_cwd = url::Url::from_directory_path(root)
        .expect("sandbox cwd file URI")
        .to_string();
    let mut request = codex_handshake_message("toolCall");
    request["id"] = json!(id);
    assert_eq!(
        replace_fixture_placeholder(&mut request, "__BIFROST_SANDBOX_CWD__", &sandbox_cwd,),
        2,
        "recorded Codex tool call must contain sandboxCwd and writableRoots placeholders"
    );
    assert_eq!(
        replace_fixture_placeholder(&mut request, "__BIFROST_THREAD_ID__", thread_id),
        1,
        "recorded Codex tool call must contain one thread id placeholder"
    );
    assert_eq!(
        replace_fixture_placeholder(&mut request, "__BIFROST_SYMBOL_PATTERN__", pattern),
        1,
        "recorded Codex tool call must contain one search pattern placeholder"
    );
    request
}

fn replace_fixture_placeholder(value: &mut Value, placeholder: &str, replacement: &str) -> usize {
    match value {
        Value::String(text) if text == placeholder => {
            *text = replacement.to_owned();
            1
        }
        Value::Array(values) => values
            .iter_mut()
            .map(|value| replace_fixture_placeholder(value, placeholder, replacement))
            .sum(),
        Value::Object(fields) => fields
            .values_mut()
            .map(|value| replace_fixture_placeholder(value, placeholder, replacement))
            .sum(),
        _ => 0,
    }
}

fn codex_sandbox_metadata(root: &std::path::Path, thread_id: &str) -> Value {
    codex_search_symbols_call(0, root, thread_id, "unused")["params"]["_meta"].clone()
}

fn spawn_server(
    root: &std::path::Path,
    mode: &str,
    extra_args: &[&str],
) -> common::ignore_home::IsolatedChild {
    mcp_server_command(root, mode, extra_args)
        .spawn()
        .expect("spawn bifrost")
}

const PROFILED_STDERR_TAIL_BYTES: usize = 64 * 1024;
const PROFILED_PHASES: [&str; 4] = [
    "queue_wait",
    "execution",
    "response_queue_wait",
    "writer_delivery",
];
const PROFILED_PHASE_MARKERS: [&[u8]; 4] = [
    b"mcp_request.queue_wait[search_symbols]",
    b"mcp_request.execution[search_symbols]",
    b"mcp_request.response_queue_wait[search_symbols]",
    b"mcp_request.writer_delivery[search_symbols]",
];

#[derive(Clone, Default)]
struct ProfiledStderrState {
    tail: VecDeque<u8>,
    tail_truncated: bool,
    observed_phases: [bool; PROFILED_PHASES.len()],
    read_error: Option<String>,
}

impl ProfiledStderrState {
    fn push(&mut self, bytes: &[u8]) {
        if bytes.len() >= PROFILED_STDERR_TAIL_BYTES {
            self.tail.clear();
            self.tail.extend(
                bytes[bytes.len() - PROFILED_STDERR_TAIL_BYTES..]
                    .iter()
                    .copied(),
            );
            self.tail_truncated = true;
        } else {
            let overflow = self
                .tail
                .len()
                .saturating_add(bytes.len())
                .saturating_sub(PROFILED_STDERR_TAIL_BYTES);
            if overflow > 0 {
                self.tail.drain(..overflow);
                self.tail_truncated = true;
            }
            self.tail.extend(bytes.iter().copied());
        }

        for (observed, marker) in self.observed_phases.iter_mut().zip(PROFILED_PHASE_MARKERS) {
            *observed |= bytes.windows(marker.len()).any(|window| window == marker);
        }
    }

    fn observed_phase(&self, phase: &str) -> bool {
        PROFILED_PHASES
            .iter()
            .position(|candidate| *candidate == phase)
            .is_some_and(|index| self.observed_phases[index])
    }

    fn diagnostics(&self) -> String {
        let observed = PROFILED_PHASES
            .into_iter()
            .zip(self.observed_phases)
            .filter_map(|(phase, observed)| observed.then_some(phase))
            .collect::<Vec<_>>();
        let tail = self.tail.iter().copied().collect::<Vec<_>>();
        format!(
            "stderr tail (prefix truncated: {}, observed phases: {:?}, read error: {:?}):\n{}",
            self.tail_truncated,
            observed,
            self.read_error,
            String::from_utf8_lossy(&tail)
        )
    }
}

struct ProfiledStderrDrain {
    state: Arc<Mutex<ProfiledStderrState>>,
    reader: Option<thread::JoinHandle<()>>,
    diagnostic_snapshot: Cursor<Vec<u8>>,
    diagnostic_snapshot_loaded: bool,
}

impl ProfiledStderrDrain {
    fn spawn(stderr: ChildStderr) -> Self {
        let state = Arc::new(Mutex::new(ProfiledStderrState::default()));
        let reader_state = Arc::clone(&state);
        let reader = thread::Builder::new()
            .name("profiled-mcp-stderr".to_string())
            .spawn(move || {
                let mut stderr = BufReader::new(stderr);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    match stderr.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => reader_state
                            .lock()
                            .expect("profiled stderr state mutex poisoned")
                            .push(&line),
                        Err(error) => {
                            reader_state
                                .lock()
                                .expect("profiled stderr state mutex poisoned")
                                .read_error = Some(error.to_string());
                            break;
                        }
                    }
                }
            })
            .expect("spawn profiled MCP stderr drain");
        Self {
            state,
            reader: Some(reader),
            diagnostic_snapshot: Cursor::new(Vec::new()),
            diagnostic_snapshot_loaded: false,
        }
    }

    fn capture(&self) -> ProfiledStderrState {
        self.state
            .lock()
            .expect("profiled stderr state mutex poisoned")
            .clone()
    }

    fn finish(mut self) -> ProfiledStderrState {
        self.reader
            .take()
            .expect("profiled stderr reader exists")
            .join()
            .expect("profiled stderr reader panicked");
        self.capture()
    }
}

impl Read for ProfiledStderrDrain {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if !self.diagnostic_snapshot_loaded {
            self.diagnostic_snapshot =
                Cursor::new(self.capture().tail.into_iter().collect::<Vec<_>>());
            self.diagnostic_snapshot_loaded = true;
        }
        self.diagnostic_snapshot.read(buffer)
    }
}

fn mcp_server_command(
    root: &std::path::Path,
    mode: &str,
    extra_args: &[&str],
) -> common::ignore_home::IsolatedCommand {
    let request_budget = FUNCTIONAL_TEST_MCP_REQUEST_BUDGET_SECS.to_string();
    common::ignore_home::IsolatedCommand::new(common::mcp_server::mcp_server_command(
        common::mcp_server::mcp_server_binary(),
        root,
        mode,
        extra_args,
        &[(MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV, &request_budget)],
    ))
}

/// Bound execution in functional tests independently of preparation, which
/// the transport helper retries. The held-lock golden pins cold responses.
fn apply_test_request_budget(command: &mut Command) {
    command.env(
        MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV,
        FUNCTIONAL_TEST_MCP_REQUEST_BUDGET_SECS.to_string(),
    );
}

/// Issue #1491: the benchmark's transport-phase profile contract in
/// `src/benchmark/mcp_iteration.rs` requires all four `mcp_request.*` phases
/// (`queue_wait`, `execution`, `response_queue_wait`, `writer_delivery`) in
/// the stderr trace of a profiled RMCP session. The transport wrapper emits
/// the delivery phases. The wire assertion protects the benchmark contract.
#[test]
#[hardwon("#1491: profiled MCP tool calls omitted one or more transport lifecycle phases")]
fn profiled_tool_calls_emit_all_transport_phases() {
    let workspace = InlineTestProject::new()
        .file(
            "Example.java",
            "public class Example { public void execute() {} }\n",
        )
        .build();
    let mut child = mcp_server_command(workspace.root(), "searchtools", &[])
        .env("BIFROST_TIMING", "1")
        .spawn()
        .expect("spawn profiled bifrost");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = ProfiledStderrDrain::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "search_symbols",
                "arguments": { "patterns": ["Example"] }
            }
        }),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    // The delivery phases reach stderr only after the response is on stdout.
    // A second round trip serializes behind that delivery, and waiting for
    // process exit below guarantees stderr is complete before it is read.
    let list = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({ "jsonrpc": "2.0", "id": 42, "method": "tools/list" }),
    );
    assert!(list["result"]["tools"].is_array(), "{list}");

    drop(stdin);
    let status = child.wait().expect("bifrost exits after stdin closes");
    let capture = stderr.finish();
    assert!(status.success(), "{}", capture.diagnostics());
    assert!(capture.read_error.is_none(), "{}", capture.diagnostics());
    for phase in PROFILED_PHASES {
        assert!(
            capture.observed_phase(phase),
            "stderr trace omitted transport phase `{phase}`:\n{}",
            capture.diagnostics()
        );
    }
}

/// A lightweight lookup on the same connection must overtake a long usage
/// scan instead of serializing behind it.
///
/// Two regressions are pinned here. First, `call_tool` once kept the
/// connection's workspace preparation guard alive in a maybe-moved binding
/// (`if serial { state } else { None }`) for the whole non-serial call, so
/// every tool call held the lock through analyzer execution and responses
/// could only arrive in request order. Second, the scan's rayon fan-out ran
/// on the global pool, so a concurrent request whose resolution injects
/// nested parallel work parked until the scan finished. The `mcp_fairness`
/// scenario in benchmark/interactive-latency.toml gates the same overlap
/// against a five-second budget; this is its fast in-repo counterpart.
#[test]
#[hardwon("#1722: serialized MCP tool calls starved a light lookup behind a long usage scan")]
fn light_lookup_overtakes_long_usage_scan() {
    let mut project = InlineTestProject::with_language(Language::Rust).file(
        "hot.rs",
        "pub struct Hot;\npub fn touch(_value: Hot) -> Hot {\n    Hot\n}\n",
    );
    // Enough referencing files that the scan's per-candidate work reliably
    // outlasts one warmed single-symbol lookup by orders of magnitude, while
    // staying quick to write and index.
    for index in 0..300 {
        project = project.file(
            format!("user_{index}.rs"),
            format!(
                "pub fn user_{index}() {{\n    let value = crate::hot::Hot;\n    let _ = crate::hot::touch(value);\n}}\n"
            ),
        );
    }
    let workspace = project.build();
    // This test asserts request ordering, not cold-start latency. Spawn at the
    // production budget ladder instead of this file's 60-second benchmark
    // budget: the measured calls below keep their production interactive
    // budgets. Under concurrent suites the benchmark budget expired during
    // the warm-up (#10711).
    let mut child =
        common::ignore_home::IsolatedCommand::new(common::mcp_server::mcp_server_command(
            common::mcp_server::mcp_server_binary(),
            workspace.root(),
            "searchtools",
            &[],
            &[],
        ))
        .env_remove(MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV)
        .spawn()
        .expect("spawn bifrost");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    // `get_active_workspace` observes the deferred build without waiting
    // (#13618), so poll it until the build installs the session. This setup
    // gets its own budget rather than the shared 120 s hang detector: the
    // 301 loose .rs files become 301 detached crate roots, which the analyzer
    // derives one at a time; `.cargo/config.toml` also pins analyzer
    // parallelism to one. The build measured 42.2 s and 101.9 s on the
    // release-gate legs and 267.1 s under heavy host load (#10711), so a
    // 120 s cap measured the host rather than the ordering (#13982). The
    // profile's 600 s terminate-after remains the hang detector.
    //
    // #20768 moved the whole-workspace Rust crate reconciliation out of that
    // cold build and into the first resolution-consuming request. For these
    // 301 detached crate roots the reconciliation takes 60-130 s, so the
    // first warm-up request below can outlive the server's production 60 s
    // interactive budget. Its resolution flight is keyed to the session build
    // token and keeps running after a request deadline, so the warm-up retries
    // within this same setup budget and joins the flight. The measured
    // ordering calls keep their production budgets.
    const COLD_WORKSPACE_SETUP_BUDGET: Duration = Duration::from_secs(480);
    let ready = common::mcp_wire::round_trip_when_ready_with_watchdog(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 59,
            "method": "tools/call",
            "params": {
                "name": "get_active_workspace",
                "arguments": {}
            }
        }),
        COLD_WORKSPACE_SETUP_BUDGET,
    );
    assert_eq!(ready["result"]["isError"], false, "{ready}");

    // Warm the lookup until its first-touch hydration settles, so the measured
    // run is dispatch plus a cache hit, not cold workspace readiness or
    // first-touch hydration.
    let warm_deadline = std::time::Instant::now() + COLD_WORKSPACE_SETUP_BUDGET;
    let warm = loop {
        let warm = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0",
                "id": 60,
                "method": "tools/call",
                "params": {
                    "name": "get_symbol_sources",
                    "arguments": { "symbols": ["hot.rs#Hot"] }
                }
            }),
        );
        let retry = warm["result"]["isError"] == true
            && warm["result"]["_meta"]["io.bifrost/incomplete"]["completion"]["reasons"]
                .as_array()
                .is_some_and(|reasons| reasons.iter().any(|reason| reason == "deadline_exceeded"));
        if !retry {
            break warm;
        }
        assert!(
            std::time::Instant::now() < warm_deadline,
            "first-touch Rust resolution did not settle within {COLD_WORKSPACE_SETUP_BUDGET:?}: {warm}"
        );
    };
    assert_eq!(warm["result"]["isError"], false, "{warm}");

    // Heavy first on the wire, light second. With fair scheduling the light
    // response overtakes; a serialized host can only answer in request order.
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "tools/call",
            "params": {
                "name": "scan_usages_by_location",
                "arguments": {
                    "targets": [{ "path": "hot.rs", "line": 1, "symbol": "Hot" }],
                    "include_tests": true,
                    "include_same_owner": true
                }
            }
        }),
    );
    write_line(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 62,
            "method": "tools/call",
            "params": {
                "name": "get_symbol_sources",
                "arguments": { "symbols": ["hot.rs#Hot"] }
            }
        }),
    );
    let first = read_line(&mut reader, &mut stderr);
    assert_eq!(
        first["id"], 62,
        "the light lookup must answer while the scan is still running: {first}"
    );
    let second = read_line(&mut reader, &mut stderr);
    assert_eq!(second["id"], 61, "{second}");
    assert_eq!(second["result"]["isError"], false, "{second}");

    drop(stdin);
    let _ = child.wait();
}

fn spawn_rootless_server(cwd: &std::path::Path, mode: &str) -> common::ignore_home::IsolatedChild {
    let mut command = common::ignore_home::IsolatedCommand::new(Command::new(
        common::mcp_server::mcp_server_binary(),
    ));
    // See `apply_test_request_budget`: a wire test asserts protocol behavior,
    // not cold-start latency.
    apply_test_request_budget(&mut command);
    command
        .arg("--mcp")
        .arg(mode)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rootless bifrost")
}

fn spawn_server_no_args(cwd: &std::path::Path) -> common::ignore_home::IsolatedChild {
    // No mode: the compatibility contract is MCP searchtools. No --root: the
    // server must default its root to the working directory.
    let mut command = common::ignore_home::IsolatedCommand::new(Command::new(
        common::mcp_server::mcp_server_binary(),
    ));
    // See `apply_test_request_budget`: a wire test asserts protocol behavior,
    // not cold-start latency.
    apply_test_request_budget(&mut command);
    command
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bifrost")
}

#[path = "server/measured_progress.rs"]
mod measured_progress;

#[path = "server/activation_reuse.rs"]
mod activation_reuse;

#[path = "../../../test-support/git.rs"]
mod test_git;

#[path = "server/manual_update_incomplete_diff.rs"]
mod manual_update_incomplete_diff;

#[path = "server/update_to_revision.rs"]
mod update_to_revision;

#[path = "bifrost_mcp_declared_storage.rs"]
mod bifrost_mcp_declared_storage;

#[path = "bifrost_mcp_policy_substrate_p0.rs"]
mod bifrost_mcp_policy_substrate_p0;

#[test]
fn bifrost_mcp_cli_mode_is_rejected() {
    let fixture_root = TempDir::new().expect("temp dir");

    for mode in ["cli", "symbol|cli"] {
        let mut child = spawn_server(fixture_root.path(), mode, &[]);
        let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
        let status = child.wait().expect("wait bifrost");
        assert!(
            !status.success(),
            "bifrost --mcp {mode} should fail to start: {status}"
        );
        let mut stderr_text = String::new();
        stderr
            .read_to_string(&mut stderr_text)
            .expect("read stderr");
        assert!(
            stderr_text.contains("classify_test_files"),
            "stderr should name classify_test_files for mode {mode}: {stderr_text}"
        );
        assert!(
            stderr_text.contains("--tool classify_test_files"),
            "stderr should point at the --tool path for mode {mode}: {stderr_text}"
        );
    }
}

#[test]
fn mcp_tasks_unknown_ids_fail_safely() {
    let workspace = InlineTestProject::new()
        .file("Anything.java", "class Anything {}\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    discover_tasks_server(&mut stdin, &mut reader, &mut stderr);

    for (id, method) in [(1, "tasks/get"), (2, "tasks/update"), (3, "tasks/cancel")] {
        let mut params = json!({ "taskId": "no-such-task" });
        if method == "tasks/update" {
            params["inputResponses"] = json!({});
        }
        let refused = round_trip(&mut stdin, &mut reader, &mut stderr, {
            params["_meta"] = common::mcp_server::stateless_tasks_meta();
            json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
        });
        assert!(
            !refused["error"].is_null(),
            "{method} with an unknown id must fail safely: {refused}"
        );
    }

    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn profiled_stderr_capture_bounds_tail_and_transport_evidence() {
    let mut state = ProfiledStderrState::default();
    state.push(&vec![b'x'; PROFILED_STDERR_TAIL_BYTES + 1]);
    assert_eq!(state.tail.len(), PROFILED_STDERR_TAIL_BYTES);
    assert!(state.tail_truncated);

    for phase in PROFILED_PHASES {
        state.push(
            format!("[bifrost-timing] mcp_request.{phase}[search_symbols] (1 ms)\n").as_bytes(),
        );
    }
    assert!(
        PROFILED_PHASES
            .into_iter()
            .all(|phase| state.observed_phase(phase))
    );
}

#[test]
fn legacy_semantic_model_evidence_accepts_semver_and_reports_invalid_versions() {
    let project = InlineTestProject::new()
        .file("Main.java", PACK_ACTIVATION_JAVA)
        .build();
    install_pack_activation_fixture(project.root());
    let catalog = project.root().join(".bifrost/packs-catalog");
    let evidence = |version: &str| {
        json!([{
            "language": "java", "ecosystem": "jdk",
            "package": {"name": "fixture.jdk", "version": version},
            "module": {"name": "java.base", "version": version},
            "toolchain": {"name": "jdk", "version": version}
        }])
        .to_string()
    };
    for (version, expected_error) in [("21.0.2", false), ("not-a-version", true)] {
        let mut child = mcp_server_command(project.root(), "searchtools", &[])
            .env("BIFROST_SEMANTIC_PACK_CATALOG", &catalog)
            .env("BIFROST_SEMANTIC_PACK_EVIDENCE", evidence(version))
            .spawn()
            .expect("spawn configured server");
        let mut stdin = child.stdin.take().expect("stdin");
        let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
        let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
        initialize_session(&mut stdin, &mut reader, &mut stderr);
        // Semantic-pack activation runs in the background, so the configured
        // evidence is judged only once the overlay leaves `pending`. Asserting
        // on the first response would race it, and for the valid version the
        // absence check would pass before activation had run at all.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let mut id = 1;
        let response = loop {
            let response = round_trip(
                &mut stdin,
                &mut reader,
                &mut stderr,
                json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": "get_active_workspace", "arguments": {}}
                }),
            );
            let workspace: serde_json::Value = response["result"]["content"][0]["text"]
                .as_str()
                .and_then(|text| serde_json::from_str(text).ok())
                .unwrap_or_default();
            if workspace["semantic_model_overlay"]["state"] != "pending" {
                break response;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "semantic-pack activation stayed pending: {response}"
            );
            id += 1;
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        let body = response.to_string();
        if expected_error {
            assert!(
                body.contains("invalid configured semantic-pack version"),
                "{body}"
            );
        } else {
            assert_eq!(response["result"]["isError"], false, "{body}");
            assert!(
                !body.contains("invalid configured semantic-pack version"),
                "{body}"
            );
        }
        drop(stdin);
        assert!(child.wait().expect("wait bifrost").success());
    }
}

#[test]
fn semantic_model_configuration_rejects_empty_values_and_accepts_multiple_records() {
    let project = InlineTestProject::new()
        .file("Main.java", PACK_ACTIVATION_JAVA)
        .build();
    install_pack_activation_fixture(project.root());
    let catalog = project.root().join(".bifrost/packs-catalog");
    let homes = TempDir::new().expect("fake JDK home root");
    let java_home = fake_jdk_home(homes.path(), "21.0.2");
    // The fixture shard requires both the JDK toolchain and the JVM target.
    let record = json!({
        "language": "java", "ecosystem": "jdk",
        "package": {"name": "fixture.jdk", "version": "21.0.2"},
        "module": {"name": "java.base", "version": "21.0.2"},
        "toolchain": {"name": "jdk", "version": "21.0.2"},
        "target": "jvm"
    });
    for (setting, evidence, expected_state) in [
        (Some(""), None, "unavailable"),
        // The declared fake JDK has no compatible installed pack and no runtime.
        (Some("off"), None, "unavailable"),
        (None, Some("[]".to_owned()), "unavailable"),
        (None, Some(json!([record.clone()]).to_string()), "ready"),
        (
            None,
            Some(json!([record.clone(), record]).to_string()),
            "ready",
        ),
    ] {
        let mut command = mcp_server_command(project.root(), "searchtools", &[]);
        command.env("JAVA_HOME", &java_home);
        command.env_remove("BIFROST_OPEN_PACKS_DISABLE");
        command.env("BIFROST_WORKSPACE_SEMANTIC_MODELS", setting.unwrap_or("on"));
        if let Some(evidence) = evidence {
            command.env("BIFROST_SEMANTIC_PACK_CATALOG", &catalog);
            command.env("BIFROST_SEMANTIC_PACK_EVIDENCE", evidence);
        }
        let mut child = command.spawn().expect("spawn configured server");
        let mut stdin = child.stdin.take().expect("stdin");
        let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
        let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
        initialize_session(&mut stdin, &mut reader, &mut stderr);
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        let mut id = 1;
        loop {
            let response = round_trip(
                &mut stdin,
                &mut reader,
                &mut stderr,
                json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": "get_active_workspace", "arguments": {}}
                }),
            );
            assert_eq!(response["result"]["isError"], false, "{response}");
            let workspace: Value = serde_json::from_str(
                response["result"]["content"][0]["text"]
                    .as_str()
                    .expect("workspace text"),
            )
            .expect("valid workspace JSON");
            let state = workspace["semantic_model_overlay"]["state"]
                .as_str()
                .unwrap_or("");
            if state != "pending" {
                if expected_state == "ready" {
                    assert_eq!(state, expected_state, "{response}");
                    assert_eq!(workspace["semantic_packs_ready"], true, "{response}");
                } else {
                    assert_eq!(state, expected_state, "{response}");
                }
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "activation stayed pending: {response}"
            );
            id += 1;
            thread::sleep(Duration::from_millis(100));
        }
        drop(stdin);
        assert!(child.wait().expect("wait server").success());
    }
}

#[test]
fn explain_policy_requires_one_question_and_one_policy() {
    let project = InlineTestProject::new()
        .file("app.py", MCP_POLICY_APP)
        .file("policies/dynamic-eval.rqlp", MCP_DYNAMIC_EVAL_POLICY)
        .build();
    let mut child = spawn_server(project.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    for (id, arguments) in [
        (
            1,
            json!({"policy_files": ["policies/dynamic-eval.rqlp"],
            "candidate": {"path": "app.py", "byte_start": 0},
            "near_misses": {"candidates": [{"path": "app.py", "byte_start": 0}]}}),
        ),
        (2, json!({"candidate": {"path": "app.py", "byte_start": 0}})),
    ] {
        let response = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": "explain_policy", "arguments": arguments}
            }),
        );
        assert_eq!(response["error"]["code"], -32602, "{response}");
    }
    let single_target = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "explain_policy", "arguments": {
                "policy_files": ["policies/dynamic-eval.rqlp"],
                "candidate": {"path": "app.py", "byte_start": 0}
            }}
        }),
    );
    assert_eq!(single_target["result"]["isError"], false, "{single_target}");
    assert_eq!(
        single_target["result"]["structuredContent"]["explanation"]["question"], "why_not",
        "{single_target}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait server").success());
}

#[test]
fn explain_policy_accepts_a_policy_path_longer_than_a_selector() {
    let directory = format!("policies/{}/{}", "a".repeat(145), "b".repeat(145));
    let path = format!("{directory}/dynamic-eval.rqlp");
    assert!(path.len() > 256 && path.len() < 1024);
    let project = InlineTestProject::new()
        .file("app.py", MCP_POLICY_APP)
        .file(path.clone(), MCP_DYNAMIC_EVAL_POLICY)
        .build();
    let mut child = spawn_server(project.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "explain_policy", "arguments": {
                "policy_files": [path],
                "candidate": {"path": "app.py", "byte_start": 0}
            }}
        }),
    );
    assert!(response["error"].is_null(), "{response}");
    drop(stdin);
    assert!(child.wait().expect("wait server").success());
}

#[test]
fn symbol_sources_rejects_responses_over_source_budget() {
    let root = TempDir::new().expect("workspace");
    let mut symbols = Vec::new();
    for index in 0..18 {
        let name = format!("Budget{index}");
        let source = format!(
            "class {name} {{\n/*{}*/\n}}\n",
            format!("{}\n", "x".repeat(70)).repeat(13_900)
        );
        fs::write(root.path().join(format!("{name}.java")), source).expect("write source");
        symbols.push(format!("{name}.java#{name}"));
    }
    let mut child = spawn_server(root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let call = |id, names: Vec<String>, stdin: &mut _, reader: &mut _, stderr: &mut _| {
        round_trip(
            stdin,
            reader,
            stderr,
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": "get_symbol_sources", "arguments": {"symbols": names}}
            }),
        )
    };
    let small = call(
        1,
        vec![symbols[0].clone()],
        &mut stdin,
        &mut reader,
        &mut stderr,
    );
    assert_eq!(small["result"]["isError"], false, "{small}");
    assert!(
        small["result"]["structuredContent"]["sources"]
            .as_array()
            .is_some_and(|sources| !sources.is_empty()),
        "{small}"
    );
    let large = call(2, symbols, &mut stdin, &mut reader, &mut stderr);
    assert_eq!(large["error"]["code"], -32602, "{large}");
    let message = large.to_string();
    assert!(message.contains("response budget"), "{message}");
    assert!(message.contains("narrower symbols"), "{message}");
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn guidance_list_advertises_public_cache_hints() {
    let workspace = InlineTestProject::new()
        .file("Guide.java", "class Guide {}\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "server/discover",
            "params": {"_meta": common::mcp_server::stateless_meta()}
        }),
    );
    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "resources/list",
            "params": {"_meta": common::mcp_server::stateless_meta()}
        }),
    );
    assert_eq!(listed["result"]["ttlMs"], 3_600_000, "{listed}");
    assert_eq!(listed["result"]["cacheScope"], "public", "{listed}");
    assert_eq!(
        listed["result"]["resources"][0]["uri"], "bifrost://agent-guidance/agents.md",
        "{listed}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn policy_catalog_accepts_omitted_arguments() {
    let workspace = InlineTestProject::new()
        .file("Empty.java", "class Empty {}\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "list_policies"}
        }),
    );
    assert_eq!(listed["result"]["isError"], false, "{listed}");
    assert!(
        listed["result"]["structuredContent"]["packs"].is_array(),
        "{listed}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn stateless_roots_activation_nonces_are_single_use_and_evict_oldest() {
    let plugin = TempDir::new().expect("plugin dir");
    let workspace = InlineTestProject::new()
        .file("NonceWorkspace.java", "class NonceWorkspace {}\n")
        .build();
    let mut child = spawn_rootless_server(plugin.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let discover = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"server/discover",
            "params":{"_meta":common::mcp_server::stateless_meta()}}),
    );
    assert!(
        discover["result"]["supportedVersions"].is_array(),
        "{discover}"
    );

    let mut nonces = Vec::new();
    for id in 2..=34 {
        let response = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            common::stateless_search_symbols_call(id, "NonceWorkspace"),
        );
        assert_eq!(
            response["result"]["resultType"], "input_required",
            "{response}"
        );
        nonces.push(
            response["result"]["requestState"]
                .as_str()
                .expect("nonce")
                .to_owned(),
        );
    }
    let uri = url::Url::from_directory_path(workspace.root())
        .expect("file URI")
        .to_string();
    let mut retry = |id: i64, nonce: &str, root_uri: &str| {
        let mut request = common::stateless_search_symbols_call(id, "NonceWorkspace");
        request["params"]["requestState"] = json!(nonce);
        request["params"]["inputResponses"] = json!({"roots":{"roots":[{"uri":root_uri}]}});
        round_trip(&mut stdin, &mut reader, &mut stderr, request)
    };
    // At capacity 32, only the oldest of 33 activations is displaced.
    let oldest = retry(35, &nonces[0], &uri);
    assert!(oldest["error"].is_object(), "{oldest}");
    // A malformed roots answer consumes its nonce but leaves the server unbound.
    let refused = retry(36, &nonces[1], "relative");
    assert!(refused["error"].is_object(), "{refused}");
    let replay = retry(37, &nonces[1], &uri);
    assert!(replay["error"].is_object(), "{replay}");
    let newest = retry(38, &nonces[31], &uri);
    assert_eq!(newest["result"]["resultType"], "complete", "{newest}");
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn stateless_roots_activation_keeps_nonce_above_half_capacity() {
    let plugin = TempDir::new().expect("plugin dir");
    let workspace = InlineTestProject::new()
        .file("CapacityWorkspace.java", "class CapacityWorkspace {}\n")
        .build();
    let mut child = spawn_rootless_server(plugin.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let discover = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"server/discover",
            "params":{"_meta":common::mcp_server::stateless_meta()}}),
    );
    assert!(
        discover["result"]["supportedVersions"].is_array(),
        "{discover}"
    );
    let mut oldest = None;
    for id in 2..=18 {
        let response = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            common::stateless_search_symbols_call(id, "CapacityWorkspace"),
        );
        assert_eq!(
            response["result"]["resultType"], "input_required",
            "{response}"
        );
        if oldest.is_none() {
            oldest = Some(
                response["result"]["requestState"]
                    .as_str()
                    .expect("nonce")
                    .to_owned(),
            );
        }
    }
    let uri = url::Url::from_directory_path(workspace.root())
        .expect("file URI")
        .to_string();
    let mut retry = common::stateless_search_symbols_call(19, "CapacityWorkspace");
    retry["params"]["requestState"] = json!(oldest.expect("oldest nonce"));
    retry["params"]["inputResponses"] = json!({"roots":{"roots":[{"uri":uri}]}});
    let bound = round_trip(&mut stdin, &mut reader, &mut stderr, retry);
    assert_eq!(bound["result"]["resultType"], "complete", "{bound}");
    assert!(bound.to_string().contains("CapacityWorkspace"), "{bound}");
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn rootless_mcp_uses_second_root_when_first_is_unusable() {
    let plugin = TempDir::new().expect("plugin dir");
    let workspace = InlineTestProject::new()
        .file("SecondRoot.java", "class SecondRoot {}\n")
        .build();
    let mut child = spawn_rootless_server(plugin.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25",
                "capabilities":{"roots":{"listChanged":true}},
                "clientInfo":{"name":"roots-client","version":"1"}}}),
    );
    assert_eq!(initialize["result"]["serverInfo"]["name"], "bifrost");
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    );
    let uri = url::Url::from_directory_path(workspace.root())
        .expect("file URI")
        .to_string();
    let result = call_tool_answering_roots(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"search_symbols","arguments":{"patterns":["SecondRoot"]}}}),
        json!({"roots":[{"uri":"relative"},{"uri":uri}]}),
    );
    assert_eq!(result["result"]["isError"], false, "{result}");
    assert!(result.to_string().contains("SecondRoot"), "{result}");
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
fn explicit_root_mcp_watches_source_edits() {
    let workspace = InlineTestProject::new()
        .file("Watched.java", "class BeforeEdit {}\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let search = |id: i64, pattern: &str| {
        json!({
            "jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"search_symbols","arguments":{"patterns":[pattern]}}
        })
    };
    let baseline = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        search(100, "BeforeEdit"),
    );
    assert_eq!(baseline["result"]["isError"], false, "{baseline}");
    // Every response echoes its patterns, so only the structured symbol shows
    // what the index holds.
    let first_class = |result: &Value| {
        result["result"]["structuredContent"]["files"][0]["classes"][0]["symbol"].clone()
    };
    assert_eq!(first_class(&baseline), "BeforeEdit", "{baseline}");
    fs::write(
        workspace.root().join("Watched.java"),
        "class AfterEdit {}\n",
    )
    .expect("edit source");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut id = 101;
    loop {
        let updated = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            search(id, "AfterEdit"),
        );
        assert_eq!(updated["result"]["isError"], false, "{updated}");
        if first_class(&updated) == "AfterEdit" {
            let old = round_trip(
                &mut stdin,
                &mut reader,
                &mut stderr,
                search(id + 1, "BeforeEdit"),
            );
            assert_eq!(
                old["result"]["structuredContent"]["files"],
                json!([]),
                "{old}"
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "watcher did not index edit: {updated}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
        id += 2;
    }
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn client_roots_scope_ignores_codex_sandbox_on_later_calls() {
    let plugin = TempDir::new().expect("plugin dir");
    let root = InlineTestProject::new()
        .file("RootsOnly.java", "class RootsOnly {}\n")
        .build();
    let sandbox = InlineTestProject::new()
        .file("SandboxOnly.java", "class SandboxOnly {}\n")
        .build();
    let mut child = spawn_rootless_server(plugin.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let initialize = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25",
                "capabilities":{},
                "clientInfo":{"name":"roots-client","version":"1"}}}),
    );
    assert_eq!(initialize["result"]["serverInfo"]["name"], "bifrost");
    write_line(
        &mut stdin,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    );
    let root_uri = url::Url::from_directory_path(root.root())
        .expect("file URI")
        .to_string();
    let activation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(2, "RootsOnly"),
    );
    assert_eq!(
        activation["result"]["resultType"], "input_required",
        "{activation}"
    );
    let mut retry = common::stateless_search_symbols_call(3, "RootsOnly");
    retry["params"]["requestState"] = activation["result"]["requestState"].clone();
    retry["params"]["inputResponses"] = json!({"roots":{"roots":[{"uri":root_uri}]}});
    let bound = round_trip(&mut stdin, &mut reader, &mut stderr, retry);
    assert_eq!(
        bound["result"]["isError"], false,
        "{bound}; activation={activation}"
    );
    let mut sandbox_call = common::stateless_search_symbols_call(4, "SandboxOnly");
    sandbox_call["params"]["_meta"]["codex/sandbox-state-meta"] =
        codex_sandbox_metadata(sandbox.root(), "roots-conflict")["codex/sandbox-state-meta"]
            .clone();
    sandbox_call["params"]["_meta"]["threadId"] = json!("roots-conflict");
    let sandbox_search = round_trip(&mut stdin, &mut reader, &mut stderr, sandbox_call);
    assert_eq!(
        sandbox_search["result"]["structuredContent"]["files"],
        json!([]),
        "{sandbox_search}"
    );
    let roots_search = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(5, "RootsOnly"),
    );
    assert!(
        !roots_search["result"]["structuredContent"]["files"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{roots_search}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn legacy_request_metadata_cannot_authorize_rootless_workspace() {
    let plugin = TempDir::new().expect("plugin dir");
    let sandbox = InlineTestProject::new()
        .file("LegacySandbox.java", "class LegacySandbox {}\n")
        .build();
    let mut child = spawn_rootless_server(plugin.path(), "workspace|symbol");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    let discover = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"server/discover",
            "params":{"_meta":common::mcp_server::stateless_meta()}}),
    );
    assert!(
        discover["result"]["supportedVersions"].is_array(),
        "{discover}"
    );
    let mut call = codex_search_symbols_call(2, sandbox.root(), "legacy-request", "LegacySandbox");
    call["params"]["requestState"] = json!("unsolicited");
    call["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2025-11-25");
    call["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({});
    let refused = round_trip(&mut stdin, &mut reader, &mut stderr, call);
    assert!(refused["error"].is_object(), "{refused}");
    assert!(!refused.to_string().contains("LegacySandbox"), "{refused}");
    assert!(
        !sandbox
            .root()
            .join(".bifrost/cache")
            .join(brokk_bifrost_analysis::cache_db::cache_db_file_name())
            .exists()
    );
    let activation = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(3, "LegacySandbox"),
    );
    assert_eq!(
        activation["result"]["resultType"], "input_required",
        "{activation}"
    );
    let uri = url::Url::from_directory_path(sandbox.root())
        .expect("file URI")
        .to_string();
    let mut retry = common::stateless_search_symbols_call(4, "LegacySandbox");
    retry["params"]["requestState"] = activation["result"]["requestState"].clone();
    retry["params"]["inputResponses"] = json!({"roots":{"roots":[{"uri":uri}]}});
    let bound = round_trip(&mut stdin, &mut reader, &mut stderr, retry);
    assert_eq!(bound["result"]["resultType"], "complete", "{bound}");
    assert!(
        !bound["result"]["structuredContent"]["files"]
            .as_array()
            .expect("search files")
            .is_empty(),
        "{bound}"
    );

    let mut legacy =
        codex_search_symbols_call(5, sandbox.root(), "legacy-request", "LegacySandbox");
    legacy["params"]["requestState"] = json!("unsolicited");
    legacy["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2025-11-25");
    legacy["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({});
    let refused_while_bound = round_trip(&mut stdin, &mut reader, &mut stderr, legacy);
    assert!(
        refused_while_bound["error"].is_object(),
        "{refused_while_bound}"
    );
    let still_bound = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        common::stateless_search_symbols_call(6, "LegacySandbox"),
    );
    assert_eq!(
        still_bound["result"]["resultType"], "complete",
        "{still_bound}"
    );
    assert!(
        !still_bound["result"]["structuredContent"]["files"]
            .as_array()
            .expect("search files")
            .is_empty(),
        "{still_bound}"
    );
    drop(stdin);
    child.wait().expect("wait bifrost");
}

#[test]
fn usage_scans_reject_malformed_scope_arguments() {
    use brokk_bifrost_mcp::searchtools_service::{SearchToolsService, SearchToolsServiceErrorCode};

    let _ignore_home = common::ignore_home::IsolatedIgnoreHome::new();
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", "pub struct Target;\n")
        .build();
    let service = SearchToolsService::new_manual_persisted(project.root().to_path_buf())
        .expect("build workspace");
    for (id, name, arguments) in [
        (
            1,
            "scan_usages_by_reference",
            json!({"symbols": ["main.rs#Target", " "]}),
        ),
        (
            2,
            "scan_usages_by_location",
            json!({"targets": [{"path": "main.rs", "line": 1}], "max_duration_secs": "bad"}),
        ),
        (
            3,
            "scan_usages_by_reference",
            json!({"symbols": ["main.rs#Target"], "include_tests": "yes"}),
        ),
    ] {
        let error = service
            .call_tool_value(name, arguments.clone())
            .expect_err("malformed scope must be rejected by the service");
        assert_eq!(error.code, SearchToolsServiceErrorCode::InvalidParams);
        let extra_args: &[&str] = if name == "scan_usages_by_reference" {
            &["--no-line-numbers"]
        } else {
            &[]
        };
        let mut child = spawn_server(project.root(), "searchtools", extra_args);
        let mut stdin = child.stdin.take().expect("stdin");
        let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
        let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
        initialize_session(&mut stdin, &mut reader, &mut stderr);
        let response = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}
            }),
        );
        assert_eq!(response["error"]["code"], -32602, "{response}");
        drop(stdin);
        assert!(child.wait().expect("wait bifrost").success());
    }
}

#[test]
fn symbol_locations_accepts_legacy_kind_filter() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", "pub struct Target;\n")
        .build();
    let mut child = spawn_server(project.root(), "searchtools", &["--no-line-numbers"]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "get_symbol_locations",
                          "arguments": {"symbols": ["main.rs#Target"], "kind_filter": "class"}}}),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn symbol_sources_accepts_output_between_half_and_full_budget() {
    let root = TempDir::new().expect("workspace");
    let mut symbols = Vec::new();
    for index in 0..10 {
        let name = format!("Source{index}");
        let source = format!(
            "class {name} {{\n/*{}*/\n}}\n",
            format!("{}\n", "x".repeat(70)).repeat(13_000)
        );
        fs::write(root.path().join(format!("{name}.java")), source).expect("write source");
        symbols.push(format!("{name}.java#{name}"));
    }
    let mut child = spawn_server(root.path(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "get_symbol_sources", "arguments": {"symbols": symbols}}}),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_eq!(
        response["result"]["structuredContent"]["sources"]
            .as_array()
            .map(Vec::len),
        Some(10),
        "{response}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
fn active_workspace_reports_unavailable_semantic_activation() {
    let project = InlineTestProject::new()
        .file("Main.java", "class Main {}\n")
        .build();
    install_pack_activation_fixture(project.root());
    let catalog = project.root().join(".bifrost/packs-catalog");
    let evidence = json!([{
        "language": "java", "ecosystem": "jdk",
        "package": {"name": "fixture.jdk", "version": "not-a-version"},
        "module": {"name": "java.base", "version": "not-a-version"},
        "toolchain": {"name": "jdk", "version": "not-a-version"}
    }]);
    let mut child = mcp_server_command(project.root(), "searchtools", &[])
        .env("BIFROST_SEMANTIC_PACK_CATALOG", &catalog)
        .env("BIFROST_SEMANTIC_PACK_EVIDENCE", evidence.to_string())
        .spawn()
        .expect("spawn configured server");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let mut id = 1;
    loop {
        let response = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                   "params": {"name": "get_active_workspace", "arguments": {}}}),
        );
        let workspace: Value = response["result"]["content"][0]["text"]
            .as_str()
            .and_then(|text| serde_json::from_str(text).ok())
            .expect("workspace JSON");
        let state = &workspace["semantic_model_overlay"]["state"];
        if state != "pending" {
            assert_eq!(state, "unavailable", "{response}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "activation stayed pending: {response}"
        );
        id += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

#[test]
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
fn symbol_sources_accepts_exact_source_byte_budget() {
    use brokk_bifrost_mcp::searchtools_service::SearchToolsService;

    let _ignore_home = common::ignore_home::IsolatedIgnoreHome::new();
    let root = TempDir::new().expect("workspace");
    let mut symbols = Vec::new();
    for index in 0..16 {
        let name = format!("Boundary{index}");
        let prefix = format!("class {name} {{\n/*");
        let suffix = "*/\n}";
        let comment = format!("{}\n", "x".repeat(70)).repeat(15_000);
        let source = format!(
            "{prefix}{}{suffix}",
            &comment[..1024 * 1024 - prefix.len() - suffix.len()]
        );
        fs::write(root.path().join(format!("{name}.java")), source).expect("write source");
        symbols.push(format!("{name}.java#{name}"));
    }
    let service = SearchToolsService::new_manual_persisted(root.path().to_path_buf())
        .expect("build workspace");
    let output = service
        .call_tool_value("get_symbol_sources", json!({"symbols": symbols}))
        .expect("exact byte budget must be admitted");
    let sources = output["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 16);
    assert_eq!(
        sources
            .iter()
            .map(|source| source["text"].as_str().expect("source text").len())
            .sum::<usize>(),
        16 * 1024 * 1024,
        "boundary fixture must reach the exact budget"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21537: list_function_sources failed the whole request with -32603 when any requested path was deterministically refused for an overlong line"
)]
fn list_function_sources_reports_refused_file() {
    let minified = (0..900)
        .map(|n| format!("function f{n}(a,b){{return a*{n}+b}}"))
        .collect::<Vec<_>>()
        .join(";");
    let workspace = InlineTestProject::new()
        .file("a.js", "export function alpha(x) { return x + 1; }\n")
        .file("dist/b-min.js", &minified)
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = DrainedStderr::spawn(child.stderr.take().unwrap());
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0", "id":1, "method":"tools/list", "params":{}}),
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    for (id, args, records, skipped) in [
        (2, json!({"paths":["a.js"]}), 1, 0),
        (3, json!({"paths":["dist/b-min.js"]}), 0, 1),
        (4, json!({"paths":["a.js", "dist/b-min.js"]}), 1, 1),
        (5, json!({}), 1, 1),
    ] {
        let response = call_tool(
            &mut stdin,
            &mut reader,
            &mut stderr,
            id,
            "list_function_sources",
            args,
        );
        assert!(response.get("error").is_none(), "{response}");
        let result = &response["result"]["structuredContent"];
        assert_eq!(result["summary"]["record_count"], records, "{response}");
        assert_eq!(result["summary"]["file_count"], records, "{response}");
        assert_eq!(
            result["records"].as_array().unwrap().len(),
            records as usize,
            "{response}"
        );
        assert_eq!(
            result["summary"]["skipped_files"].as_array().unwrap().len(),
            skipped,
            "{response}"
        );
        assert!(
            result
                .get("incomplete")
                .is_none_or(|v| v.as_array().unwrap().is_empty()),
            "{response}"
        );
        if records == 1 {
            assert_eq!(result["records"][0]["name"], "alpha");
        }
        if skipped == 1 {
            assert_eq!(
                result["summary"]["skipped_files"][0]["rel_path"],
                "dist/b-min.js"
            );
            assert_eq!(
                result["summary"]["skipped_files"][0]["reason"],
                "source_admission_refused: structural_line"
            );
        }
        assert_structured_content_matches_advertised_schema(
            tools,
            "list_function_sources",
            &response,
        );
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
#[hardwon("#12772: annotated Java bounds crashed indexing before MCP source requests")]
fn list_function_sources_with_annotated_java_bound() {
    let workspace = InlineTestProject::with_language(Language::Java)
        .file("Minimal.java", "class C<T extends @Nullable Object> {}\n")
        .file("Source.java", "class Source { void found() {} }\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let response = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        1,
        "list_function_sources",
        json!({"paths": ["Source.java"]}),
    );
    assert_eq!(
        response["result"]["structuredContent"]["summary"]["record_count"], 1,
        "{response}"
    );
    assert_eq!(
        response["result"]["structuredContent"]["records"][0]["name"], "found",
        "{response}"
    );
    drop(stdin);
    assert!(child.wait().expect("wait bifrost").success());
}

const RESIDENT_RUST_OWNER_CARGO_TOML: &str = r#"[package]
name = "owner-index"
version = "0.1.0"
edition = "2024"
"#;

const RESIDENT_RUST_OWNER_LIB_RS: &str = r#"mod pricing;
mod taxes;

pub struct PriceCalculator {
    pub subtotal: u64,
}
"#;

const RESIDENT_RUST_OWNER_PRICING_RS: &str = r#"use super::PriceCalculator;

impl PriceCalculator {
    pub fn total() -> u64 {
        10
    }
}
"#;

const RESIDENT_RUST_OWNER_TAXES_RS: &str = r#"use super::PriceCalculator;

impl PriceCalculator {
    pub fn total_tax() -> u64 {
        2
    }
}
"#;

const RESIDENT_RUST_OWNER_POLICY: &str = r#"(policy
  :schema-version 1
  :id "test.resident.price-methods"
  :name "PriceCalculator methods"
  :message "matched PriceCalculator method"
  :severity warning
  :analysis (analysis
    :type match
    :selector (rql :schema-version 1
      (language rust
        (inside-decl
          (class :name "PriceCalculator" :capture "owner" :has (declaration :name "subtotal"))
          (method))))))
"#;

const RESIDENT_PY_EVAL_POLICY: &str = r#"(policy
  :schema-version 1
  :id "test.resident.py-eval"
  :name "Python eval"
  :message "matched python eval"
  :severity warning
  :analysis (analysis
    :type match
    :selector (rql :schema-version 1
      (language python
        (call :name "eval")))))
"#;

fn init_committed_git_repo(root: &std::path::Path) {
    let repo = Repository::init(root).expect("init fixture git repo");
    let mut index = repo.index().expect("fixture git index");
    index
        .add_all(["*"].iter(), IndexAddOption::DEFAULT, None)
        .expect("stage fixture files");
    index.write().expect("write fixture index");
    let tree_id = index.write_tree().expect("write fixture tree");
    let tree = repo.find_tree(tree_id).expect("find fixture tree");
    let sig = Signature::now("Test User", "test@example.com").expect("git signature");
    repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
        .expect("initial commit");
}

fn spawn_watched_resident_server(
    root: &std::path::Path,
    cache_root: &std::path::Path,
) -> (
    common::ignore_home::IsolatedChild,
    std::process::ChildStdin,
    BufReader<std::process::ChildStdout>,
    DrainedStderr,
) {
    spawn_watched_resident_server_with_env(root, cache_root, &[])
}

fn spawn_watched_resident_server_with_env(
    root: &std::path::Path,
    cache_root: &std::path::Path,
    env: &[(&str, &str)],
) -> (
    common::ignore_home::IsolatedChild,
    std::process::ChildStdin,
    BufReader<std::process::ChildStdout>,
    DrainedStderr,
) {
    let mut command = mcp_server_command(root, "searchtools", &[]);
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command
        .env("BIFROST_MCP_FILE_WATCHER", "on")
        .env("BIFROST_TIMING", "1")
        .env("BIFROST_CACHE_ROOT", cache_root)
        .spawn()
        .expect("spawn watched resident mcp server");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    (child, stdin, reader, stderr)
}

fn sorted_projected_findings_json(report: &Value, seed_path: Option<&str>) -> String {
    let mut findings: Vec<Value> = report["runs"][0]["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|finding| match seed_path {
            Some(path) => finding["primary"]["path"].as_str() == Some(path),
            None => true,
        })
        .cloned()
        .collect();
    findings.sort_by(|left, right| {
        left["id"]
            .as_str()
            .unwrap_or_default()
            .cmp(right["id"].as_str().unwrap_or_default())
    });
    serde_json::to_string(&findings).expect("serialize findings")
}

#[test]
#[hardwon(
    "#14240: a warm scoped Rust policy lost its crate-root owner outside the selected sources"
)]
fn resident_selected_roots_rust_nonlexical_owner_and_warm_sequence() {
    let fixture = TempDir::new().expect("fixture dir");
    let root = fixture.path();
    fs::create_dir_all(root.join("src")).expect("src dir");
    fs::create_dir_all(root.join("policies")).expect("policies dir");
    fs::write(root.join("Cargo.toml"), RESIDENT_RUST_OWNER_CARGO_TOML).expect("Cargo.toml");
    fs::write(root.join("src/lib.rs"), RESIDENT_RUST_OWNER_LIB_RS).expect("lib.rs");
    fs::write(root.join("src/pricing.rs"), RESIDENT_RUST_OWNER_PRICING_RS).expect("pricing.rs");
    fs::write(root.join("src/taxes.rs"), RESIDENT_RUST_OWNER_TAXES_RS).expect("taxes.rs");
    fs::write(
        root.join("policies/price-methods.rqlp"),
        RESIDENT_RUST_OWNER_POLICY,
    )
    .expect("policy");
    init_committed_git_repo(root);

    // Independent fresh whole-U reference with its own cache and incremental: false.
    let oracle_cache = TempDir::new().expect("oracle cache");
    let (mut oracle_child, mut oracle_in, mut oracle_out, mut oracle_err) =
        spawn_watched_resident_server(root, oracle_cache.path());
    let oracle_reply = call_tool(
        &mut oracle_in,
        &mut oracle_out,
        &mut oracle_err,
        1,
        "run_policy",
        json!({
            "policy_files": ["policies/price-methods.rqlp"],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning",
            "incremental": false
        }),
    );
    assert_eq!(oracle_reply["result"]["isError"], false, "{oracle_reply}");
    let oracle_content = &oracle_reply["result"]["structuredContent"];
    assert_eq!(oracle_content["status"], "finding", "{oracle_reply}");
    assert_eq!(oracle_content["exit_status"], 1, "{oracle_reply}");
    assert_eq!(
        oracle_content["report"]["runs"][0]["completion"]["type"], "complete",
        "{oracle_reply}"
    );
    assert_eq!(
        oracle_content["report"]["runs"][0]["findings"]
            .as_array()
            .expect("oracle findings")
            .len(),
        2,
        "{oracle_reply}"
    );
    drop(oracle_in);
    assert!(oracle_child.wait().expect("wait oracle").success());

    // Warm resident server: S1 -> disjoint S2 -> whole.
    let resident_cache = TempDir::new().expect("resident cache");
    let (mut child, mut stdin, mut reader, mut stderr) =
        spawn_watched_resident_server(root, resident_cache.path());
    let pid = child.id();
    let warm = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        1,
        "search_symbols",
        json!({"patterns": ["PriceCalculator"]}),
    );
    assert_eq!(warm["result"]["isError"], false, "{warm}");
    assert!(
        warm.to_string().contains("PriceCalculator"),
        "lib.rs must be indexed in resident: {warm}"
    );
    let builds_after_startup = stderr
        .text_so_far()
        .matches("WorkspaceAnalyzer::build")
        .count();
    assert!(
        builds_after_startup >= 1,
        "positive control: startup build must appear in timed stderr"
    );

    // S1: [Cargo.toml, src/pricing.rs] (excluding src/lib.rs).
    let s1 = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        2,
        "run_policy",
        json!({
            "policy_files": ["policies/price-methods.rqlp"],
            "selected_roots": ["Cargo.toml", "src/pricing.rs"],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning"
        }),
    );
    assert_eq!(s1["result"]["isError"], false, "{s1}");
    let s1_content = &s1["result"]["structuredContent"];
    assert_eq!(s1_content["status"], "finding", "{s1}");
    assert_eq!(s1_content["exit_status"], 1, "{s1}");
    assert_eq!(
        s1_content["report"]["runs"][0]["completion"]["type"], "complete",
        "{s1}"
    );
    assert_eq!(
        s1_content["report"]["runs"][0]["scope"]["kind"], "selected-roots",
        "{s1}"
    );
    assert_eq!(
        s1_content["report"]["runs"][0]["scope"]["seed_files"],
        json!(["Cargo.toml", "src/pricing.rs"]),
        "{s1}"
    );
    assert_eq!(
        s1_content["report"]["runs"][0]["diagnostics"]
            .as_array()
            .expect("s1 diagnostics")
            .len(),
        0,
        "{s1}"
    );
    assert_eq!(
        sorted_projected_findings_json(&s1_content["report"], None),
        sorted_projected_findings_json(&oracle_content["report"], Some("src/pricing.rs")),
        "S1 findings/evidence must match fresh whole-U projection byte-for-byte"
    );
    assert_eq!(child.id(), pid);
    assert_eq!(
        stderr
            .text_so_far()
            .matches("WorkspaceAnalyzer::build")
            .count(),
        builds_after_startup,
        "S1 must execute on the resident analyzer without nested scoped builds"
    );

    // Disjoint S2: [Cargo.toml, src/taxes.rs] (excluding src/lib.rs).
    let s2 = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        3,
        "run_policy",
        json!({
            "policy_files": ["policies/price-methods.rqlp"],
            "selected_roots": ["Cargo.toml", "src/taxes.rs"],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning"
        }),
    );
    assert_eq!(s2["result"]["isError"], false, "{s2}");
    let s2_content = &s2["result"]["structuredContent"];
    assert_eq!(s2_content["status"], "finding", "{s2}");
    assert_eq!(s2_content["exit_status"], 1, "{s2}");
    assert_eq!(
        s2_content["report"]["runs"][0]["completion"]["type"], "complete",
        "{s2}"
    );
    assert_eq!(
        s2_content["report"]["runs"][0]["scope"]["kind"], "selected-roots",
        "{s2}"
    );
    assert_eq!(
        s2_content["report"]["runs"][0]["scope"]["seed_files"],
        json!(["Cargo.toml", "src/taxes.rs"]),
        "{s2}"
    );
    assert_eq!(
        s2_content["report"]["runs"][0]["diagnostics"]
            .as_array()
            .expect("s2 diagnostics")
            .len(),
        0,
        "{s2}"
    );
    assert_eq!(
        sorted_projected_findings_json(&s2_content["report"], None),
        sorted_projected_findings_json(&oracle_content["report"], Some("src/taxes.rs")),
        "S2 findings/evidence must match fresh whole-U projection byte-for-byte"
    );
    assert_eq!(child.id(), pid);
    assert_eq!(
        stderr
            .text_so_far()
            .matches("WorkspaceAnalyzer::build")
            .count(),
        builds_after_startup,
        "S2 must execute on the resident analyzer without nested scoped builds"
    );

    // Whole run (absent selected_roots) on the same warm resident server.
    let whole = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        4,
        "run_policy",
        json!({
            "policy_files": ["policies/price-methods.rqlp"],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning"
        }),
    );
    assert_eq!(whole["result"]["isError"], false, "{whole}");
    let whole_content = &whole["result"]["structuredContent"];
    assert_eq!(whole_content["status"], "finding", "{whole}");
    assert_eq!(whole_content["exit_status"], 1, "{whole}");
    assert_eq!(
        whole_content["report"]["runs"][0]["completion"]["type"], "complete",
        "{whole}"
    );
    assert!(
        whole_content["report"]["runs"][0].get("scope").is_none()
            || whole_content["report"]["runs"][0]["scope"].is_null(),
        "absent selected_roots keeps legacy whole-workspace scope: {whole}"
    );
    assert_eq!(
        sorted_projected_findings_json(&whole_content["report"], None),
        sorted_projected_findings_json(&oracle_content["report"], None),
        "warm whole run must match fresh whole-U reference byte-for-byte"
    );
    assert_eq!(child.id(), pid);
    assert_eq!(
        stderr
            .text_so_far()
            .matches("WorkspaceAnalyzer::build")
            .count(),
        builds_after_startup,
        "warm whole run must reuse the resident analyzer"
    );

    drop(stdin);
    assert!(child.wait().expect("wait resident").success());
}

#[test]
fn resident_selected_roots_unrelated_refusal_does_not_block_while_selected_refusal_is_incomplete() {
    let fixture = TempDir::new().expect("fixture dir");
    let root = fixture.path();
    fs::create_dir_all(root.join("src")).expect("src dir");
    fs::create_dir_all(root.join("policies")).expect("policies dir");
    fs::write(root.join("Cargo.toml"), RESIDENT_RUST_OWNER_CARGO_TOML).expect("Cargo.toml");
    fs::write(root.join("src/lib.rs"), RESIDENT_RUST_OWNER_LIB_RS).expect("lib.rs");
    fs::write(root.join("src/pricing.rs"), RESIDENT_RUST_OWNER_PRICING_RS).expect("pricing.rs");
    fs::write(root.join("src/taxes.rs"), RESIDENT_RUST_OWNER_TAXES_RS).expect("taxes.rs");
    // Stable binary-refused Python file elsewhere in the workspace.
    fs::write(
        root.join("broken.py"),
        b"\xff\xfe\x00def broken(x):\n    eval(x)\n",
    )
    .expect("broken.py");
    fs::write(
        root.join("policies/price-methods.rqlp"),
        RESIDENT_RUST_OWNER_POLICY,
    )
    .expect("rust policy");
    fs::write(root.join("policies/py-eval.rqlp"), RESIDENT_PY_EVAL_POLICY).expect("py policy");
    init_committed_git_repo(root);

    let cache = TempDir::new().expect("cache root");
    let (mut child, mut stdin, mut reader, mut stderr) =
        spawn_watched_resident_server(root, cache.path());
    let pid = child.id();
    let warm = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        1,
        "search_symbols",
        json!({"patterns": ["PriceCalculator"]}),
    );
    assert_eq!(warm["result"]["isError"], false, "{warm}");
    let builds_after_startup = stderr
        .text_so_far()
        .matches("WorkspaceAnalyzer::build")
        .count();
    assert!(builds_after_startup >= 1);

    // Unrelated binary-refused Python file must NOT block a selected Rust run.
    let rust_selected = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        2,
        "run_policy",
        json!({
            "policy_files": ["policies/price-methods.rqlp"],
            "selected_roots": ["Cargo.toml", "src/pricing.rs"],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning"
        }),
    );
    assert_eq!(rust_selected["result"]["isError"], false, "{rust_selected}");
    let rust_content = &rust_selected["result"]["structuredContent"];
    assert_eq!(rust_content["status"], "finding", "{rust_selected}");
    assert_eq!(rust_content["exit_status"], 1, "{rust_selected}");
    assert_eq!(
        rust_content["report"]["runs"][0]["completion"]["type"], "complete",
        "{rust_selected}"
    );
    assert_eq!(
        rust_content["report"]["runs"][0]["scope"]["seed_files"],
        json!(["Cargo.toml", "src/pricing.rs"]),
        "{rust_selected}"
    );
    assert_eq!(
        rust_content["report"]["runs"][0]["findings"]
            .as_array()
            .expect("findings")
            .len(),
        1,
        "{rust_selected}"
    );

    // Selecting the refused Python file itself must yield typed incompleteness.
    let py_refused = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        3,
        "run_policy",
        json!({
            "policy_files": ["policies/py-eval.rqlp"],
            "selected_roots": ["broken.py"],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning"
        }),
    );
    assert_eq!(py_refused["result"]["isError"], false, "{py_refused}");
    let py_content = &py_refused["result"]["structuredContent"];
    assert_eq!(py_content["status"], "inconclusive", "{py_refused}");
    assert_eq!(
        py_content["report"]["runs"][0]["completion"]["type"], "inconclusive",
        "refused selected file must yield typed incompleteness: {py_refused}"
    );
    assert!(
        !py_content["report"]["runs"][0]["diagnostics"]
            .as_array()
            .expect("py_refused diagnostics")
            .is_empty(),
        "refused selected file must carry a typed diagnostic: {py_refused}"
    );
    assert_eq!(
        py_content["report"]["runs"][0]["scope"]["kind"], "selected-roots",
        "{py_refused}"
    );
    assert_eq!(
        py_content["report"]["runs"][0]["scope"]["seed_files"],
        json!(["broken.py"]),
        "{py_refused}"
    );
    assert_eq!(child.id(), pid);
    assert_eq!(
        stderr
            .text_so_far()
            .matches("WorkspaceAnalyzer::build")
            .count(),
        builds_after_startup,
        "neither call may build a nested scoped analyzer"
    );

    drop(stdin);
    assert!(child.wait().expect("wait resident").success());
}

#[test]
fn resident_selected_roots_rejects_diff_scoped_and_distinguishes_absent_from_empty() {
    let fixture = TempDir::new().expect("fixture dir");
    let root = fixture.path();
    fs::create_dir_all(root.join("src")).expect("src dir");
    fs::create_dir_all(root.join("policies")).expect("policies dir");
    fs::write(root.join("Cargo.toml"), RESIDENT_RUST_OWNER_CARGO_TOML).expect("Cargo.toml");
    fs::write(root.join("src/lib.rs"), RESIDENT_RUST_OWNER_LIB_RS).expect("lib.rs");
    fs::write(root.join("src/pricing.rs"), RESIDENT_RUST_OWNER_PRICING_RS).expect("pricing.rs");
    fs::write(root.join("src/taxes.rs"), RESIDENT_RUST_OWNER_TAXES_RS).expect("taxes.rs");
    fs::write(
        root.join("policies/price-methods.rqlp"),
        RESIDENT_RUST_OWNER_POLICY,
    )
    .expect("policy");
    init_committed_git_repo(root);

    let cache = TempDir::new().expect("cache root");
    let (mut child, mut stdin, mut reader, mut stderr) =
        spawn_watched_resident_server(root, cache.path());
    let pid = child.id();
    let warm = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        1,
        "search_symbols",
        json!({"patterns": ["PriceCalculator"]}),
    );
    assert_eq!(warm["result"]["isError"], false, "{warm}");
    let builds_after_startup = stderr
        .text_so_far()
        .matches("WorkspaceAnalyzer::build")
        .count();
    assert!(builds_after_startup >= 1);

    // selected_roots + diff_scoped rejected as invalid_params (-32602).
    let mixed_diff_scoped = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "run_policy",
                "arguments": {
                    "policy_files": ["policies/price-methods.rqlp"],
                    "selected_roots": ["src/pricing.rs"],
                    "diff_base": "HEAD",
                    "diff_scoped": true,
                    "evaluation_date": "2026-11-19"
                }
            }
        }),
    );
    assert_eq!(
        mixed_diff_scoped["error"]["code"], -32602,
        "{mixed_diff_scoped}"
    );

    // selected_roots + sources (non-empty AND explicit empty []) rejected as invalid_params (-32602).
    for (id, sources_val) in [(3, json!(["src/pricing.rs"])), (9, json!([]))] {
        let mixed_sources = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "run_policy",
                    "arguments": {
                        "policy_files": ["policies/price-methods.rqlp"],
                        "selected_roots": ["src/pricing.rs"],
                        "sources": sources_val,
                        "evaluation_date": "2026-11-19"
                    }
                }
            }),
        );
        assert_eq!(mixed_sources["error"]["code"], -32602, "{mixed_sources}");
    }

    // Outside workspace / directory / trailing slash / missing from generation rejected as invalid_params (-32602).
    for (id, bad_path) in [
        (4, "../outside.rs"),
        (5, "src"),
        (6, "src/missing.rs"),
        (10, "src/pricing.rs/"),
    ] {
        let rejected = round_trip(
            &mut stdin,
            &mut reader,
            &mut stderr,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "run_policy",
                    "arguments": {
                        "policy_files": ["policies/price-methods.rqlp"],
                        "selected_roots": [bad_path],
                        "evaluation_date": "2026-11-19"
                    }
                }
            }),
        );
        assert_eq!(
            rejected["error"]["code"], -32602,
            "expected invalid_params for {bad_path}: {rejected}"
        );
    }

    // Present-empty selected_roots: [] -> Complete with 0 findings and explicit empty seed_files.
    let empty_selected = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        7,
        "run_policy",
        json!({
            "policy_files": ["policies/price-methods.rqlp"],
            "selected_roots": [],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning"
        }),
    );
    assert_eq!(
        empty_selected["result"]["isError"], false,
        "{empty_selected}"
    );
    let empty_content = &empty_selected["result"]["structuredContent"];
    assert_eq!(empty_content["status"], "clean", "{empty_selected}");
    assert_eq!(empty_content["exit_status"], 0, "{empty_selected}");
    assert_eq!(
        empty_content["report"]["runs"][0]["completion"]["type"], "complete",
        "{empty_selected}"
    );
    assert_eq!(
        empty_content["report"]["runs"][0]["scope"]["kind"], "selected-roots",
        "{empty_selected}"
    );
    assert_eq!(
        empty_content["report"]["runs"][0]["scope"]["seed_files"],
        json!([]),
        "{empty_selected}"
    );
    assert_eq!(
        empty_content["report"]["runs"][0]["findings"]
            .as_array()
            .expect("empty findings")
            .len(),
        0,
        "{empty_selected}"
    );

    // Absent selected_roots -> whole workspace (2 findings, no selected-roots scope).
    let absent_selected = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        8,
        "run_policy",
        json!({
            "policy_files": ["policies/price-methods.rqlp"],
            "evaluation_date": "2026-11-19",
            "fail_on": "warning"
        }),
    );
    assert_eq!(
        absent_selected["result"]["isError"], false,
        "{absent_selected}"
    );
    let absent_content = &absent_selected["result"]["structuredContent"];
    assert_eq!(absent_content["status"], "finding", "{absent_selected}");
    assert_eq!(absent_content["exit_status"], 1, "{absent_selected}");
    assert_eq!(
        absent_content["report"]["runs"][0]["findings"]
            .as_array()
            .expect("whole findings")
            .len(),
        2,
        "{absent_selected}"
    );
    assert!(
        absent_content["report"]["runs"][0].get("scope").is_none()
            || absent_content["report"]["runs"][0]["scope"].is_null(),
        "{absent_selected}"
    );

    assert_eq!(child.id(), pid);
    assert_eq!(
        stderr
            .text_so_far()
            .matches("WorkspaceAnalyzer::build")
            .count(),
        builds_after_startup,
        "no nested scoped analyzer may be built"
    );

    drop(stdin);
    assert!(child.wait().expect("wait resident").success());
}

// Hard-won: #16935: whole-workspace fallback leaked findings outside selected roots.
#[test]
fn resident_selected_roots_fences_fallbacks_but_preserves_workspace_truth() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("policies")).unwrap();
    fs::write(root.join("Cargo.toml"), RESIDENT_RUST_OWNER_CARGO_TOML).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "mod cycle;\nfn dangerous() {}\npub fn entry() { dangerous(); }\n",
    )
    .unwrap();
    // The rewrite-cycle assertion anchors to this unselected file.
    fs::write(
        root.join("src/cycle.rs"),
        "use a as c;\nuse c as a;\npub fn use_root_cycle() { let _x = a::Bar; let _y = c::Foo; }\n",
    )
    .unwrap();
    fs::write(root.join("app.properties"), "debug=true\n").unwrap();
    fs::write(
        root.join("outside.js"),
        "function dangerous() {}\ndangerous();\n",
    )
    .unwrap();
    fs::write(
        root.join("Outside.java"),
        "class Outside { void dangerous() {} void entry() { dangerous(); } }\n",
    )
    .unwrap();
    fs::write(
        root.join("Outside.cs"),
        "class Outside { void dangerous() {} void entry() { dangerous(); } }\n",
    )
    .unwrap();

    // Nested difference forces the whole-workspace evaluator for each language.
    for (language, id) in [("javascript", "js"), ("java", "java"), ("csharp", "cs")] {
        let policy = format!(
            r#"(policy :schema-version 1 :id "test.fallback-{id}" :name "Fallback" :message "call" :severity warning
          :analysis (analysis :type match :selector (rql :schema-version 1
            (except (language {language} (call :callee (name "dangerous")))
              (except (language {language} (call :callee (name "excluded")))
                      (language {language} (call :callee (name "other"))))))))"#
        );
        fs::write(root.join(format!("policies/{id}.rqlp")), policy).unwrap();
    }
    fs::write(root.join("policies/ts.rqlp"), r#"(policy :schema-version 1 :id "test.fallback-ts" :name "Fallback TS" :message "call" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except (language typescript (call :callee (name "dangerous")))
          (except (language typescript (call :callee (name "excluded")))
                  (language typescript (call :callee (name "other"))))))))"#).unwrap();
    // A grouped assertion models the relevant first-contributor primary:
    // it groups by the use but the first joined row comes from the check.
    // Toy helpers and relations keep this a test-only policy.
    fs::write(
        root.join("race.js"),
        "function toyCheck() {} function toyUse() {}\ntoyCheck(); toyUse();\n",
    )
    .unwrap();
    fs::write(root.join("policies/grouped.rqlp"), r#"(policy :schema-version 1 :id "test.grouped" :name "Grouped" :message "group" :severity warning
      :analysis (analysis :type assertion
        (bind :name checks :query (rql :schema-version 1 (language javascript (call :callee (name "toyCheck")))))
        (bind :name uses :query (rql :schema-version 1 (language javascript (call :callee (name "toyUse")))))
        (bind :name reaches :query (rql :schema-version 1 (language javascript (call :callee (name "toyCheck")))))
        (join :left checks :right uses :on ((kind kind)))
        (join :left checks :right reaches :on ((id id)))
        (group :name by-use :by (uses.id)
          (aggregate :name matched :op count :where ((reaches.kind eq uses.kind))))
        (assert :group by-use :value matched :cardinality (exactly 0))))"#).unwrap();
    fs::write(
        root.join("policies/both.rqlp"),
        r#"(policy :schema-version 1 :id "test.both" :name "Both" :message "both" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (require-both :code (language rust (call :callee (name "dangerous")))
          :configuration (configuration-facts :format properties)))))"#,
    )
    .unwrap();
    fs::write(root.join("policies/files.rqlp"), r#"(policy :schema-version 1 :id "test.files" :name "Files" :message "files" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1 (identifier :text/regex "^use_root_cycle$" :capture "site"))
        :asserts [(assert-rewrite-termination :id term :domain rust-import-alias)]))"#).unwrap();
    init_committed_git_repo(root);
    let cache = TempDir::new().unwrap();
    let (mut child, mut stdin, mut reader, mut stderr) =
        spawn_watched_resident_server(root, cache.path());
    let policies = json!([
        "policies/js.rqlp",
        "policies/java.rqlp",
        "policies/cs.rqlp",
        "policies/ts.rqlp",
        "policies/grouped.rqlp",
        "policies/both.rqlp",
        "policies/files.rqlp"
    ]);
    let mut request = json!({"policy_files": policies, "evaluation_date": "2026-11-19"});
    let mut run = |id, args: Value| {
        let reply = call_tool(&mut stdin, &mut reader, &mut stderr, id, "run_policy", args);
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        reply["result"]["structuredContent"]["report"]["runs"]
            .as_array()
            .unwrap()
            .clone()
    };
    let mut initial_selection = request.clone();
    initial_selection["selected_roots"] = json!(["src/lib.rs"]);
    let initial_disjoint = run(0, initial_selection);
    let whole = run(1, request.clone());
    let find = |runs: &Vec<Value>, id: &str| -> Value {
        runs.iter()
            .find(|r| r["policy_id"] == id)
            .unwrap_or_else(|| panic!("missing {id}: {runs:?}"))
            .clone()
    };
    for id in [
        "test.fallback-js",
        "test.fallback-java",
        "test.fallback-cs",
        "test.grouped",
    ] {
        let r = find(&initial_disjoint, id);
        assert_eq!(r["completion"]["type"], "complete", "{r}");
        assert_eq!(r["work"]["scanned_files"], 0, "{r}");
        assert_eq!(r["work"]["pipeline_rows"], 0, "{r}");
    }
    for id in [
        "test.fallback-js",
        "test.fallback-java",
        "test.fallback-cs",
        "test.grouped",
        "test.both",
    ] {
        let r = find(&whole, id);
        assert_eq!(r["completion"]["type"], "complete", "{r}");
        assert!(
            !r["findings"].as_array().unwrap().is_empty(),
            "whole positive control: {r}"
        );
    }
    let grouped = find(&whole, "test.grouped");
    let grouped_finding = &grouped["findings"].as_array().unwrap()[0];
    assert_eq!(
        grouped_finding["primary"]["path"], "race.js",
        "{grouped_finding}"
    );
    let check_offset = fs::read_to_string(root.join("race.js"))
        .unwrap()
        .find("toyCheck();")
        .unwrap();
    assert_eq!(
        grouped_finding["primary"]["byte_span"]["start"], check_offset,
        "group primary must be the first check contributor: {grouped_finding}"
    );
    let whole_files = find(&whole, "test.files");
    assert_eq!(
        whole_files["completion"]["type"], "complete",
        "{whole_files}"
    );
    let file_findings = whole_files["findings"].as_array().unwrap();
    assert!(
        !file_findings.is_empty(),
        "cycle positive control: {whole_files}"
    );
    assert!(
        file_findings
            .iter()
            .all(|finding| finding["primary"]["path"] == "src/cycle.rs"),
        "cycle must anchor outside selection: {whole_files}"
    );
    request["selected_roots"] = json!(["src/lib.rs"]);
    let rust = run(2, request.clone());
    for id in [
        "test.fallback-js",
        "test.fallback-java",
        "test.fallback-cs",
        "test.fallback-ts",
        "test.grouped",
    ] {
        let r = find(&rust, id);
        assert_eq!(r["scope"]["kind"], "selected-roots", "{r}");
        assert_eq!(r["scope"]["seed_files"], json!(["src/lib.rs"]), "{r}");
        assert_eq!(r["completion"]["type"], "complete", "{r}");
        assert!(r["findings"].as_array().unwrap().is_empty(), "{r}");
        assert_eq!(
            r["work"]["scanned_files"], 0,
            "disjoint policy scanned files: {r}"
        );
        assert_eq!(
            r["work"]["pipeline_rows"], 0,
            "disjoint policy produced rows: {r}"
        );
        let positive = find(&whole, id);
        if id != "test.fallback-ts" {
            assert!(
                positive["work"]["scanned_files"].as_u64().unwrap() > 0,
                "whole positive scan control: {positive}"
            );
            assert!(
                positive["work"]["pipeline_rows"].as_u64().unwrap() > 0,
                "whole positive row control: {positive}"
            );
        }
    }
    let both = find(&rust, "test.both");
    assert_eq!(both["scope"]["kind"], "selected-roots", "{both}");
    assert_eq!(both["scope"]["seed_files"], json!(["src/lib.rs"]), "{both}");
    let whole_both = find(&whole, "test.both");
    let whole_both_findings = whole_both["findings"].as_array().unwrap();
    for path in ["src/lib.rs", "app.properties"] {
        assert!(
            whole_both_findings
                .iter()
                .any(|finding| finding["primary"]["path"] == path),
            "whole require-both must include {path}: {whole_both}"
        );
    }
    let selected_both: Vec<Value> = whole_both_findings
        .iter()
        .filter(|finding| finding["primary"]["path"] == "src/lib.rs")
        .cloned()
        .collect();
    assert_eq!(
        both["findings"],
        json!(selected_both),
        "cross-file operand remains visible while output is fenced"
    );
    let files = find(&rust, "test.files");
    assert_eq!(files["scope"]["kind"], "workspace", "{files}");
    assert_eq!(
        files["scope"]["fallback_origin"], "resident-selected-roots",
        "{files}"
    );
    assert_eq!(files["findings"], find(&whole, "test.files")["findings"]);

    request["selected_roots"] = json!(["outside.js", "src/lib.rs"]);
    let mixed = run(3, request.clone());
    let js = find(&mixed, "test.fallback-js");
    assert_eq!(js["scope"]["kind"], "selected-roots", "{js}");
    assert_eq!(
        js["scope"]["seed_files"],
        json!(["outside.js", "src/lib.rs"]),
        "{js}"
    );
    assert_eq!(
        js["findings"],
        find(&whole, "test.fallback-js")["findings"],
        "selected finding and evidence must survive"
    );
    for id in ["test.fallback-java", "test.fallback-cs"] {
        let r = find(&mixed, id);
        assert_eq!(r["scope"]["kind"], "selected-roots", "{r}");
        assert_eq!(
            r["scope"]["seed_files"],
            json!(["outside.js", "src/lib.rs"]),
            "{r}"
        );
        assert_eq!(r["completion"]["type"], "complete", "{r}");
        assert!(r["findings"].as_array().unwrap().is_empty(), "{r}");
    }
    // Every language has a positive overlapping control, including the grouped
    // assertion; selected output retains its unrestricted evidence.
    for (n, path, id) in [
        (4, "Outside.java", "test.fallback-java"),
        (5, "Outside.cs", "test.fallback-cs"),
        (6, "race.js", "test.grouped"),
    ] {
        request["selected_roots"] = json!([path]);
        let overlap = find(&run(n, request.clone()), id);
        assert_eq!(
            overlap["findings"],
            find(&whole, id)["findings"],
            "overlap {id}: {overlap}"
        );
        assert!(
            !overlap["findings"].as_array().unwrap().is_empty(),
            "overlap positive control: {overlap}"
        );
        assert!(
            overlap["work"]["scanned_files"].as_u64().unwrap() > 0,
            "overlap must evaluate: {overlap}"
        );
    }
    // Repeating unrestricted after disjoint selection must preserve findings.
    request.as_object_mut().unwrap().remove("selected_roots");
    let whole_again = run(9, request.clone());
    for id in [
        "test.fallback-js",
        "test.fallback-java",
        "test.fallback-cs",
        "test.grouped",
        "test.both",
        "test.files",
    ] {
        assert_eq!(
            find(&whole_again, id)["findings"],
            find(&whole, id)["findings"],
            "warm whole result changed for {id}"
        );
    }
    request["selected_roots"] = json!([]);
    let empty = run(10, request);
    for id in [
        "test.fallback-js",
        "test.fallback-java",
        "test.fallback-cs",
        "test.fallback-ts",
        "test.grouped",
        "test.both",
    ] {
        let r = find(&empty, id);
        assert_eq!(r["scope"]["kind"], "selected-roots", "{r}");
        assert_eq!(r["scope"]["seed_files"], json!([]), "{r}");
        assert!(r["findings"].as_array().unwrap().is_empty(), "{r}");
    }
    let files = find(&empty, "test.files");
    assert_eq!(files["scope"]["kind"], "workspace", "{files}");
    assert_eq!(
        files["scope"]["fallback_origin"], "resident-selected-roots",
        "{files}"
    );
    assert_eq!(
        files["findings"], whole_files["findings"],
        "file-set finding survives empty selection"
    );
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

// A selected template can contain either language even though its host suffix
// is neither .js nor .ts. Incomplete template support is itself a valid result;
// the invariant is that the evaluator is reached, not a fabricated Complete.
#[test]
fn resident_selected_roots_embedded_hosts_do_not_certify_disjoint() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path();
    fs::write(
        root.join("Widget.vue"),
        "<script>function dangerous() {} dangerous();</script>\n",
    )
    .unwrap();
    fs::write(
        root.join("Typed.vue"),
        "<script lang=\"ts\">function dangerous() {} dangerous();</script>\n",
    )
    .unwrap();
    fs::write(
        root.join("outside.js"),
        "function dangerous() {} dangerous();\n",
    )
    .unwrap();
    fs::write(
        root.join("outside.ts"),
        "function dangerous() {} dangerous();\n",
    )
    .unwrap();
    for (language, id) in [("javascript", "js"), ("typescript", "ts")] {
        let policy = format!(
            r#"(policy :schema-version 1 :id "test.embedded-{id}" :name "Embedded" :message "call" :severity warning
          :analysis (analysis :type match :selector (rql :schema-version 1
            (except (language {language} (call :callee (name "dangerous")))
              (except (language {language} (call :callee (name "excluded")))
                      (language {language} (call :callee (name "other"))))))))"#
        );
        fs::write(root.join(format!("{id}.rqlp")), policy).unwrap();
    }
    init_committed_git_repo(root);
    let cache = TempDir::new().unwrap();
    let (mut child, mut stdin, mut reader, mut stderr) =
        spawn_watched_resident_server(root, cache.path());
    for (n, path, id) in [(1, "Widget.vue", "js"), (2, "Typed.vue", "ts")] {
        let args = json!({"selected_roots": [path], "policy_files": [format!("{id}.rqlp")], "evaluation_date": "2026-11-19"});
        let reply = call_tool(&mut stdin, &mut reader, &mut stderr, n, "run_policy", args);
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        let run = &reply["result"]["structuredContent"]["report"]["runs"][0];
        assert!(
            run["work"]["scanned_files"].as_u64().unwrap() > 0,
            "selected embedded host must reach the evaluator: {run}"
        );
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

// Compare every value in the policy tables, not just counts: equal counts can
// hide replacement of a cached unit, read coordinate, or published snapshot.
#[cfg(feature = "test-support")]
fn policy_store_contents(
    cache_root: &std::path::Path,
) -> std::collections::BTreeMap<String, Vec<String>> {
    fn databases(dir: &std::path::Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                databases(&path, found);
            } else if path.file_name()
                == Some(std::ffi::OsStr::new(
                    brokk_bifrost_core::cache_db::cache_db_file_name(),
                ))
            {
                found.push(path);
            }
        }
    }
    let mut dbs = Vec::new();
    databases(cache_root, &mut dbs);
    assert_eq!(dbs.len(), 1, "expected one workspace database: {dbs:?}");
    let db =
        rusqlite::Connection::open_with_flags(&dbs[0], rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut names = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name LIKE 'policy_%' ORDER BY name").unwrap();
    let names: Vec<String> = names
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(names.iter().any(|name| name == "policy_units"));
    assert!(names.iter().any(|name| name == "policy_evaluations"));
    assert!(names.iter().any(|name| name == "policy_unit_snapshots"));
    names
        .into_iter()
        .map(|name| {
            // Names come from SQLite's own schema, and are quoted as identifiers.
            let sql = format!("SELECT * FROM \"{}\"", name.replace('\"', "\"\""));
            let mut statement = db.prepare(&sql).unwrap();
            let count = statement.column_count();
            let mut rows: Vec<String> = statement
                .query_map([], |row| {
                    let values: rusqlite::Result<Vec<rusqlite::types::Value>> =
                        (0..count).map(|i| row.get(i)).collect();
                    Ok(format!("{:?}", values?))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            rows.sort();
            (name, rows)
        })
        .collect()
}

// Report only a bounded sample of changed rows, but compare the entire sorted
// row vectors exactly. The key prefix identifies the row and the digest makes
// distinct large values distinguishable without dumping policy payloads.
#[cfg(feature = "test-support")]
fn policy_store_diff(
    before: &std::collections::BTreeMap<String, Vec<String>>,
    after: &std::collections::BTreeMap<String, Vec<String>>,
) -> Option<String> {
    use sha2::{Digest, Sha256};
    if before == after {
        return None;
    }
    let mut output = String::new();
    let names: std::collections::BTreeSet<_> = before.keys().chain(after.keys()).collect();
    let mut changed = 0;
    for name in names {
        let old = before.get(name).map(Vec::as_slice).unwrap_or_default();
        let new = after.get(name).map(Vec::as_slice).unwrap_or_default();
        if old == new {
            continue;
        }
        changed += 1;
        if changed > 12 {
            continue;
        }
        output.push_str(&format!(
            "\n{name}: before={} after={}",
            old.len(),
            new.len()
        ));
        let (mut i, mut j, mut shown) = (0, 0, 0);
        while (i < old.len() || j < new.len()) && shown < 8 {
            let (side, row) = match (old.get(i), new.get(j)) {
                (Some(a), Some(b)) if a == b => {
                    i += 1;
                    j += 1;
                    continue;
                }
                (Some(a), Some(b)) if a < b => {
                    i += 1;
                    ("before", a)
                }
                (Some(_), Some(b)) => {
                    j += 1;
                    ("after", b)
                }
                (Some(a), None) => {
                    i += 1;
                    ("before", a)
                }
                (None, Some(b)) => {
                    j += 1;
                    ("after", b)
                }
                (None, None) => break,
            };
            let key: String = row
                .split(", ")
                .take(2)
                .collect::<Vec<_>>()
                .join(", ")
                .chars()
                .take(120)
                .collect();
            use std::fmt::Write as _;
            let mut digest = String::with_capacity(64);
            for byte in Sha256::digest(row.as_bytes()) {
                write!(&mut digest, "{byte:02x}").unwrap();
            }
            output.push_str(&format!("\n  {side} key={key} sha256={digest}"));
            shown += 1;
        }
        if i < old.len() || j < new.len() {
            output.push_str("\n  ... remaining rows omitted");
        }
    }
    if changed > 12 {
        output.push_str(&format!("\n... {} more tables omitted", changed - 12));
    }
    Some(output)
}

// Identical copies of a primed store let the legacy fallback and the certified
// path start from the same persisted state. The former may legitimately admit
// units; the latter must not change even a single persisted policy value.
#[cfg(feature = "test-support")]
#[test]
fn resident_selected_roots_budgeted_disjoint_does_not_publish_policy_state() {
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let source = entry.path();
            let destination = to.join(entry.file_name());
            if source.is_dir() {
                copy_tree(&source, &destination);
            } else {
                fs::copy(source, destination).unwrap();
            }
        }
    }
    let fixture = TempDir::new().unwrap();
    let root = fixture.path();
    fs::write(root.join("selected.rs"), "fn selected() {}\n").unwrap();
    for name in ["a.js", "b.js", "c.js"] {
        fs::write(root.join(name), "function dangerous() {} dangerous();\n").unwrap();
    }
    fs::write(root.join("policy.rqlp"), r#"(policy :schema-version 1 :id "test.budget-disjoint" :name "Budget" :message "call" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except (language javascript (call :callee (name "dangerous")))
          (except (language javascript (call :callee (name "excluded")))
                  (language javascript (call :callee (name "other"))))))))"#).unwrap();
    init_committed_git_repo(root);
    let cache = TempDir::new().unwrap();
    let selected = json!({"selected_roots": ["selected.rs"], "policy_files": ["policy.rqlp"], "evaluation_date": "2026-11-19"});
    let (mut prime, mut prime_in, mut prime_out, mut prime_err) =
        spawn_watched_resident_server(root, cache.path());
    let whole = call_tool(
        &mut prime_in,
        &mut prime_out,
        &mut prime_err,
        1,
        "run_policy",
        json!({"policy_files": ["policy.rqlp"], "evaluation_date": "2026-11-19"}),
    );
    assert_eq!(whole["result"]["isError"], false, "{whole}");
    let whole_run = &whole["result"]["structuredContent"]["report"]["runs"][0];
    assert_eq!(whole_run["completion"]["type"], "complete", "{whole_run}");
    assert!(
        !whole_run["findings"].as_array().unwrap().is_empty(),
        "{whole_run}"
    );
    drop(prime_in);
    assert!(prime.wait().unwrap().success());
    let primed = policy_store_contents(cache.path());
    assert!(
        primed.values().any(|rows| !rows.is_empty()),
        "whole evaluation must populate policy state"
    );
    let baseline_cache = TempDir::new().unwrap();
    let certified_cache = TempDir::new().unwrap();
    copy_tree(cache.path(), baseline_cache.path());
    copy_tree(cache.path(), certified_cache.path());
    for copy in [&baseline_cache, &certified_cache] {
        if let Some(diff) = policy_store_diff(&primed, &policy_store_contents(copy.path())) {
            panic!("copied primed policy state differs: {diff}");
        }
    }
    let mut startup_states = Vec::new();
    for (disabled, expected, cache) in [
        (true, "inconclusive", &baseline_cache),
        (false, "complete", &certified_cache),
    ] {
        let env = if disabled {
            vec![
                ("BIFROST_TEST_POLICY_MAX_SCANNED_FILES", "1"),
                ("BIFROST_TEST_DISABLE_CERTIFIED_DISJOINT", "1"),
            ]
        } else {
            vec![("BIFROST_TEST_POLICY_MAX_SCANNED_FILES", "1")]
        };
        let (mut child, mut stdin, mut reader, mut stderr) =
            spawn_watched_resident_server_with_env(root, cache.path(), &env);
        // Make snapshot construction and startup effects observable separately
        // from each selected request.
        let ready = call_tool(
            &mut stdin,
            &mut reader,
            &mut stderr,
            1,
            "get_summaries",
            json!({"targets": ["selected.rs"]}),
        );
        assert_eq!(ready["result"]["isError"], false, "{ready}");
        let mut before = policy_store_contents(cache.path());
        startup_states.push(before.clone());
        for request_id in [2, 3] {
            let response = call_tool(
                &mut stdin,
                &mut reader,
                &mut stderr,
                request_id,
                "run_policy",
                selected.clone(),
            );
            assert_eq!(response["result"]["isError"], false, "{response}");
            let report = &response["result"]["structuredContent"]["report"];
            assert_eq!(
                report["evaluation"]["budget"]["effective_grant"]["query.max_scanned_files"], 1,
                "test scan cap must be effective: {report}"
            );
            let run = &report["runs"][0];
            assert_eq!(run["completion"]["type"], expected, "{run}");
            assert_eq!(run["scope"]["kind"], "selected-roots", "{run}");
            assert_eq!(run["scope"]["seed_files"], json!(["selected.rs"]), "{run}");
            if disabled {
                assert!(
                    run["budget_refusals"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|lane| lane == "query/scanned_files"),
                    "control must stop on the scan budget: {run}"
                );
            } else {
                assert!(run["findings"].as_array().unwrap().is_empty(), "{run}");
                assert_eq!(run["work"]["scanned_files"], 0, "{run}");
                assert_eq!(run["work"]["pipeline_rows"], 0, "{run}");
            }
            let after = policy_store_contents(cache.path());
            if let Some(diff) = policy_store_diff(&before, &after) {
                if disabled {
                    eprintln!("legacy fallback request {request_id} changed policy state: {diff}");
                } else {
                    panic!("certified request {request_id} changed policy state: {diff}");
                }
            }
            before = after;
        }
        drop(stdin);
        assert!(child.wait().unwrap().success());
    }
    if let Some(diff) = policy_store_diff(&startup_states[0], &startup_states[1]) {
        eprintln!("server startup policy state differed between copies: {diff}");
    }
}

// A skipped disjoint policy must not invent the workspace vacuity advisory
// produced by evaluating its empty group, even on the same warm resident.
#[test]
fn resident_certified_disjoint_omits_workspace_vacuity_note() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path();
    fs::write(root.join("selected.rs"), "fn selected() {}\n").unwrap();
    fs::write(root.join("outside.js"), "function clean() {}\n").unwrap();
    fs::write(root.join("vacuity.rqlp"), r#"(policy :schema-version 1 :id "test.vacuity" :name "Vacuity" :message "condition" :severity warning
      :analysis (analysis :type assertion
        (bind :name site :query (rql :schema-version 1 (language javascript (if))))
        (group :name per-row :by (site.id) (aggregate :name n :op count))
        (assert :group per-row :value n :cardinality (exactly 0))))"#).unwrap();
    init_committed_git_repo(root);
    let cache = TempDir::new().unwrap();
    let (mut child, mut stdin, mut reader, mut stderr) =
        spawn_watched_resident_server(root, cache.path());
    let mut request = json!({"policy_files": ["vacuity.rqlp"], "evaluation_date": "2026-11-19"});
    for (id, selected) in [(1, false), (2, true)] {
        if selected {
            request["selected_roots"] = json!(["selected.rs"]);
        }
        let reply = call_tool(
            &mut stdin,
            &mut reader,
            &mut stderr,
            id,
            "run_policy",
            request.clone(),
        );
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        let run = &reply["result"]["structuredContent"]["report"]["runs"][0];
        assert_eq!(run["completion"]["type"], "complete", "{run}");
        assert!(run["findings"].as_array().unwrap().is_empty(), "{run}");
        let has_vacuity = run["diagnostic_causes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cause| cause["code"] == "empty_selection");
        assert_eq!(
            has_vacuity, !selected,
            "workspace evaluation alone reports vacuity: {run}"
        );
        if selected {
            assert_eq!(run["scope"]["kind"], "selected-roots", "{run}");
            assert_eq!(run["work"]["scanned_files"], 0, "{run}");
            assert_eq!(run["work"]["pipeline_rows"], 0, "{run}");
        }
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn function_sources_body_count_schema_and_null_contract() {
    let workspace = InlineTestProject::new()
        .file("body.go", "package body\nfunc empty() {}\n")
        .file("test.py", "def f():\n    return 1\n")
        .file("test.rb", "def ruby_function()\n  1\nend\n")
        .build();
    let mut child = spawn_server(workspace.root(), "searchtools", &[]);
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = DrainedStderr::spawn(child.stderr.take().unwrap());
    initialize_session(&mut stdin, &mut reader, &mut stderr);
    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0", "id":1, "method":"tools/list", "params":{}}),
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert!(
        advertised_output_schema(tools, "list_function_sources")
            .to_string()
            .contains("body_normalized_token_count")
    );
    for (id, path, expected) in [
        (2, "body.go", json!(0)),
        (3, "test.py", json!(2)),
        (4, "test.rb", Value::Null),
    ] {
        let response = call_tool(
            &mut stdin,
            &mut reader,
            &mut stderr,
            id,
            "list_function_sources",
            json!({"paths":[path]}),
        );
        let record = &response["result"]["structuredContent"]["records"][0];
        assert_eq!(
            record.get("body_normalized_token_count"),
            Some(&expected),
            "{response}"
        );
        assert_structured_content_matches_advertised_schema(
            tools,
            "list_function_sources",
            &response,
        );
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
}
