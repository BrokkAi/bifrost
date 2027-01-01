use super::*;
use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
use brokk_bifrost_analysis::analyzer::semantic_model::runtime::activation_reuse_counts;
use brokk_bifrost_mcp::SearchToolsService;
use brokk_bifrost_test_macros::hardwon;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{ChildStdin, ChildStdout};

const ACTIVATION_POLICY: &str = r#"(policy
  :id "test.m8.activation-reuse"
  :name "M8 Activation Reuse"
  :message "Observed target function"
  :severity warning
  :analysis (analysis
    :type match
    :selector (rql (language rust (function :name "flagged_target")))))"#;

struct TimedMcpSession {
    child: crate::common::ignore_home::IsolatedChild,
    stdin: Option<ChildStdin>,
    reader: BufReader<ChildStdout>,
    stderr: DrainedStderr,
    next_id: i64,
    _cache_root: TempDir,
    _xdg_root: TempDir,
}

impl Drop for TimedMcpSession {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl TimedMcpSession {
    fn spawn(workspace_root: &Path) -> Self {
        let mut session = Self::spawn_unready(workspace_root);
        session.wait_until_ready();
        session
    }

    /// Spawn with a pre-settled private `$HOME` and wait for the workspace
    /// build to finish before the first readiness probe.
    ///
    /// The ignore-input receipt records a directory proxy for `$HOME`, and a
    /// home created at spawn is still inside the racy window, so the first
    /// listings would each make a confirmation walk of their own. A readiness
    /// probe also lists the workspace on its own thread, so polling during
    /// `WorkspaceAnalyzer::build` adds collections that belong to the probe.
    /// The wait covers both: the fixture's own directories settle in the same
    /// pause.
    fn spawn_after_build(workspace_root: &Path) -> Self {
        let cache_root = TempDir::new().expect("private cache root");
        let xdg_root = TempDir::new().expect("private xdg cache root");
        let ignore_home = common::ignore_home::IsolatedChildIgnoreHome::new();
        // The Go commands the child runs build with their own HOME, and the
        // telemetry check would create `$HOME/.config` on its first run. Pin
        // that mode file before the pause so discovery does not move the home
        // directory proxy.
        let telemetry = ignore_home.home().join(".config/go/telemetry");
        std::fs::create_dir_all(&telemetry).expect("create Go telemetry directory");
        std::fs::write(telemetry.join("mode"), "off").expect("disable Go telemetry");
        std::thread::sleep(std::time::Duration::from_millis(2200));
        let mut command = common::mcp_server::mcp_server_command(
            common::mcp_server::mcp_server_binary(),
            workspace_root,
            "searchtools",
            &[],
            &[],
        );
        // `go env` and `go list` write their build cache below `$HOME` by
        // default, which would move the ignore-input home proxy during
        // discovery and make the after-observation confirm its listing again.
        let go_cache = cache_root.path().join("go-build");
        std::fs::create_dir_all(&go_cache).expect("create private Go cache");
        command
            .env("BIFROST_MCP_FILE_WATCHER", "off")
            .env("BIFROST_TIMING", "1")
            .env("BIFROST_CACHE_ROOT", cache_root.path())
            .env("XDG_CACHE_HOME", xdg_root.path())
            .env("GOCACHE", go_cache);
        apply_test_request_budget(&mut command);
        let child = ignore_home
            .wrap(command)
            .spawn()
            .expect("spawn timed mcp server");
        let mut session = Self::from_child(child, cache_root, xdg_root);
        session.stderr.wait_for(
            "END WorkspaceAnalyzer::build (",
            std::time::Duration::from_secs(120),
        );
        session.wait_until_ready();
        session
    }

    fn spawn_unready(workspace_root: &Path) -> Self {
        let cache_root = TempDir::new().expect("private cache root");
        let xdg_root = TempDir::new().expect("private xdg cache root");
        let child = mcp_server_command(workspace_root, "searchtools", &[])
            .env("BIFROST_MCP_FILE_WATCHER", "off")
            .env("BIFROST_TIMING", "1")
            .env("BIFROST_CACHE_ROOT", cache_root.path())
            .env("XDG_CACHE_HOME", xdg_root.path())
            .spawn()
            .expect("spawn timed mcp server");
        Self::from_child(child, cache_root, xdg_root)
    }

    fn from_child(
        mut child: common::ignore_home::IsolatedChild,
        cache_root: TempDir,
        xdg_root: TempDir,
    ) -> Self {
        let mut stdin = child.stdin.take().expect("stdin");
        let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
        let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("stderr"));
        initialize_session(&mut stdin, &mut reader, &mut stderr);
        Self {
            child,
            stdin: Some(stdin),
            reader,
            stderr,
            next_id: 1,
            _cache_root: cache_root,
            _xdg_root: xdg_root,
        }
    }

    fn call(&mut self, name: &str, arguments: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        call_tool(
            self.stdin.as_mut().expect("active mcp stdin"),
            &mut self.reader,
            &mut self.stderr,
            id,
            name,
            arguments,
        )
    }

    fn wait_until_ready(&mut self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let response = self.call("get_active_workspace", json!({}));
            let content = &response["result"]["structuredContent"];
            if content["analyzer_ready"] == true && content["semantic_packs_ready"] == true {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "workspace did not become ready in time: {response}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn run_policy(&mut self, policy_path: &str) -> Value {
        let response = self.call(
            "run_policy",
            json!({
                "policy_files": [policy_path],
                "evaluation_date": "2026-11-21"
            }),
        );
        assert_eq!(
            response["result"]["isError"], false,
            "run_policy failed: {response}"
        );
        response["result"]["structuredContent"].clone()
    }

    fn update_paths(&mut self, paths: &[&str]) -> Value {
        let response = self.call("update_paths", json!({ "paths": paths }));
        assert_eq!(
            response["result"]["isError"], false,
            "update_paths failed: {response}"
        );
        response["result"]["structuredContent"].clone()
    }

    fn finish_and_read_stderr(mut self) -> String {
        self.stdin.take();
        let _ = self.child.wait();
        let mut text = String::new();
        let _ = self.stderr.read_to_string(&mut text);
        text
    }
}

fn cold_run_policy(workspace_root: &Path, policy_path: &str) -> Value {
    let mut session = TimedMcpSession::spawn(workspace_root);
    let result = session.run_policy(policy_path);
    let _ = session.finish_and_read_stderr();
    result
}

/// Extract each `policy.registration.workspace_activation` span slice from
/// `BIFROST_TIMING=1` stderr output in execution order.
fn activation_span_slices(stderr: &str) -> Vec<String> {
    let mut slices = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if trimmed.contains("[bifrost-timing]")
            && trimmed.contains("BEGIN policy.registration.workspace_activation")
        {
            current = Some(vec![line]);
        } else if let Some(buf) = current.as_mut() {
            buf.push(line);
            if trimmed.contains("[bifrost-timing]")
                && trimmed.contains("END policy.registration.workspace_activation")
            {
                slices.push(buf.join("\n"));
                current = None;
            }
        }
    }
    slices
}

fn count_scope_begins(slice: &str, prefix: &str) -> usize {
    let needle = format!("BEGIN {prefix}");
    slice
        .lines()
        .filter(|line| line.contains("[bifrost-timing]") && line.contains(&needle))
        .count()
}

/// Return the portion of `stderr` strictly after the `completed_index`-th
/// `END policy.registration.workspace_activation` line (0-indexed), capturing
/// both background refresh work triggered by `update_paths` and subsequent
/// `run_policy` activations regardless of which acquires the owner lock first.
fn stderr_after_activation_end(stderr: &str, completed_index: usize) -> &str {
    let mut seen = 0usize;
    let mut offset = 0usize;
    for line in stderr.split_inclusive('\n') {
        offset += line.len();
        if line.contains("[bifrost-timing]")
            && line.contains("END policy.registration.workspace_activation")
        {
            if seen == completed_index {
                return &stderr[offset..];
            }
            seen += 1;
        }
    }
    panic!(
        "expected at least {} activation END markers:\n{stderr}",
        completed_index + 1
    );
}

fn assert_zero_activation_work(slice: &str, context: &str) {
    assert!(
        slice.contains("NOTE semantic_pack.reuse tier=1"),
        "{context}: expected Tier 1 activation reuse note:\n{slice}"
    );
    for scope in [
        "semantic_pack.discover",
        "semantic_pack.prepare",
        "semantic_pack.acquire_active",
        "semantic_pack.publish_overlay",
    ] {
        assert_eq!(
            count_scope_begins(slice, scope),
            0,
            "{context}: expected 0 `{scope}` spans on warm reuse:\n{slice}"
        );
    }
}

fn policy_findings(structured: &Value) -> &Vec<Value> {
    structured["report"]["runs"][0]["findings"]
        .as_array()
        .expect("run_policy report.runs[0].findings array")
}

fn normalized_policy_result(structured: &Value) -> (Value, Value, Value) {
    (
        structured["report"]["runs"][0]["findings"].clone(),
        structured["report"]["runs"][0]["completion"].clone(),
        structured["report"]["diagnostics"].clone(),
    )
}

fn rust_policy_project(lib_rs: &str) -> common::BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname = \"m8_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", lib_rs)
        .file("policies/check.rqlp", ACTIVATION_POLICY)
        .build()
}

#[test]
#[hardwon(
    "#14705: HostSession run_policy must reuse settled activation across a .rs comment edit via update_paths"
)]
fn t1_source_only_update_paths_reuses_activation() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    let mut session = TimedMcpSession::spawn(project.root());

    let first = session.run_policy("policies/check.rqlp");
    std::fs::write(
        project.root().join("src/lib.rs"),
        "pub fn flagged_target() -> i32 { 1 }\n// comment-only edit\n",
    )
    .expect("edit src/lib.rs");
    session.update_paths(&["src/lib.rs"]);
    let second = session.run_policy("policies/check.rqlp");

    let stderr = session.finish_and_read_stderr();
    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        2,
        "expected two policy.registration.workspace_activation spans:\n{stderr}"
    );
    assert_zero_activation_work(&slices[1], "T1 second run_policy after .rs comment edit");
    assert_eq!(
        normalized_policy_result(&first),
        normalized_policy_result(&second),
        "T1 findings and diagnostics must match across comment-only edit"
    );
}

#[test]
fn t2_cargo_dependency_edit_rediscovers_once_and_matches_cold() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    let mut session = TimedMcpSession::spawn(project.root());

    let _first = session.run_policy("policies/check.rqlp");
    std::fs::write(
        project.root().join("Cargo.toml"),
        "[package]\nname = \"m8_fixture\"\nversion = \"0.1.1\"\nedition = \"2021\"\n\n[dependencies]\n",
    )
    .expect("edit Cargo.toml");
    session.update_paths(&["Cargo.toml"]);
    let warm_after_edit = session.run_policy("policies/check.rqlp");

    let stderr = session.finish_and_read_stderr();
    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        2,
        "expected two policy.registration.workspace_activation spans:\n{stderr}"
    );
    let after_first = stderr_after_activation_end(&stderr, 0);
    assert_eq!(
        count_scope_begins(after_first, "semantic_pack.discover[cargo]"),
        1,
        "T2 must rediscover Cargo exactly once after Cargo.toml edit:\n{after_first}"
    );

    let cold_after_edit = cold_run_policy(project.root(), "policies/check.rqlp");
    assert_eq!(
        normalized_policy_result(&warm_after_edit),
        normalized_policy_result(&cold_after_edit),
        "T2 warm run_policy after Cargo.toml edit must match cold run_policy"
    );
}

#[test]
fn t3_edited_workspace_warm_policy_matches_cold() {
    let project = rust_policy_project("pub fn safe_helper() -> i32 { 1 }\n");
    let mut session = TimedMcpSession::spawn(project.root());

    let before = session.run_policy("policies/check.rqlp");
    assert_eq!(
        policy_findings(&before).len(),
        0,
        "initial fixture must have 0 findings: {before}"
    );

    std::fs::write(
        project.root().join("src/lib.rs"),
        "pub fn safe_helper() -> i32 { 1 }\npub fn flagged_target() -> i32 { 2 }\n",
    )
    .expect("introduce finding in src/lib.rs");
    session.update_paths(&["src/lib.rs"]);
    let warm_after = session.run_policy("policies/check.rqlp");
    let _ = session.finish_and_read_stderr();

    let cold_after = cold_run_policy(project.root(), "policies/check.rqlp");
    assert_eq!(
        policy_findings(&warm_after).len(),
        1,
        "edited fixture must report 1 finding: {warm_after}"
    );
    assert_eq!(
        normalized_policy_result(&warm_after),
        normalized_policy_result(&cold_after),
        "T3 warm run_policy after source edit must match cold run_policy"
    );
}

#[test]
#[hardwon(
    "#14705: same-generation list_function_sources must not evict retained activation before the next run_policy"
)]
fn t7_listing_function_sources_does_not_evict_retained_activation() {
    // Part B runs discovery in this process, and Cargo discovery records `HOME`
    // as an external read. Sibling tests swap the process-wide `HOME`, so hold
    // a private one for the whole test: replay must see the `HOME` it recorded.
    let _ignore_home = crate::common::ignore_home::IsolatedIgnoreHome::new();
    let project = rust_policy_project(
        "pub fn flagged_target() -> i32 { 1 }\npub fn helper() -> i32 { flagged_target() }\n",
    );

    // Part A: real MCP server process — run_policy -> list_function_sources -> run_policy.
    let mut session = TimedMcpSession::spawn(project.root());
    let first = session.run_policy("policies/check.rqlp");
    let listed = session.call("list_function_sources", json!({ "paths": ["src/lib.rs"] }));
    assert_eq!(
        listed["result"]["isError"], false,
        "list_function_sources failed: {listed}"
    );
    let second = session.run_policy("policies/check.rqlp");
    let stderr = session.finish_and_read_stderr();

    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        2,
        "expected two policy.registration.workspace_activation spans:\n{stderr}"
    );
    assert_zero_activation_work(
        &slices[1],
        "T7 second run_policy after list_function_sources",
    );
    assert_eq!(
        normalized_policy_result(&first),
        normalized_policy_result(&second),
        "T7 findings must match across list_function_sources"
    );

    // Part B: in-process SearchToolsService — verify retained activation charge
    // and reuse across session Full -> run_policy -> session Full.
    let service = SearchToolsService::new_manual_persisted_for_project(
        project.project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("build manual persisted SearchToolsService");
    let before_counts = activation_reuse_counts(project.root());
    let policy_first = service
        .call_tool_value(
            "run_policy",
            json!({ "policy_files": ["policies/check.rqlp"], "evaluation_date": "2026-11-21" }),
        )
        .expect("in-process run_policy 1");
    let _ = service
        .call_tool_value("list_function_sources", json!({ "paths": ["src/lib.rs"] }))
        .expect("in-process list_function_sources");
    let policy_second = service
        .call_tool_value(
            "run_policy",
            json!({ "policy_files": ["policies/check.rqlp"], "evaluation_date": "2026-11-21" }),
        )
        .expect("in-process run_policy 2");
    let after_counts = activation_reuse_counts(project.root());
    assert_eq!(
        normalized_policy_result(&policy_first),
        normalized_policy_result(&policy_second),
        "in-process T7 findings must match"
    );
    assert!(
        after_counts.0 > before_counts.0,
        "expected at least one Tier 1 activation replay across same-generation run_policy calls: before={before_counts:?} after={after_counts:?}"
    );
    assert_eq!(
        after_counts.1, before_counts.1,
        "expected no extra republication across same-generation run_policy calls: before={before_counts:?} after={after_counts:?}"
    );
}

fn commit_all(repo: &git2::Repository, message: &str) -> git2::Oid {
    let mut index = repo.index().expect("repo index");
    index
        .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
        .expect("index add_all");
    index.write().expect("index write");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let sig = git2::Signature::now("Bifrost Test", "test@bifrost.local").expect("signature");
    let parents: Vec<git2::Commit<'_>> = repo
        .head()
        .ok()
        .and_then(|head| head.peel_to_commit().ok())
        .into_iter()
        .collect();
    let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
    repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parent_refs)
        .expect("git commit")
}

fn diff_changed_paths(repo: &git2::Repository, from: git2::Oid, to: git2::Oid) -> Vec<String> {
    let from_tree = repo
        .find_commit(from)
        .expect("from commit")
        .tree()
        .expect("from tree");
    let to_tree = repo
        .find_commit(to)
        .expect("to commit")
        .tree()
        .expect("to tree");
    let diff = repo
        .diff_tree_to_tree(Some(&from_tree), Some(&to_tree), None)
        .expect("diff trees");
    let mut paths = BTreeSet::new();
    for delta in diff.deltas() {
        if let Some(path) = delta.new_file().path().and_then(|p| p.to_str()) {
            paths.insert(path.to_owned());
        }
        if let Some(path) = delta.old_file().path().and_then(|p| p.to_str()) {
            paths.insert(path.to_owned());
        }
    }
    paths.into_iter().collect()
}

fn checkout_commit(repo: &git2::Repository, oid: git2::Oid) {
    let workdir = repo.workdir().expect("repo workdir");
    let status = std::process::Command::new("git")
        .current_dir(workdir)
        .args(["checkout", "--force", &oid.to_string()])
        .status()
        .expect("run git checkout");
    assert!(status.success(), "git checkout {oid} failed: {status}");
    // Avoid racy-git-index timestamp refusal: ensure .git/index mtime is
    // strictly older than the current second when update_paths checks it.
    std::thread::sleep(std::time::Duration::from_millis(1200));
}

#[test]
#[hardwon(
    "#14705: hosted git checkout + update_paths diff must reuse activation for .rs-only commits and rediscover for Cargo.toml commits"
)]
fn t8_commit_checkout_update_paths_reuses_source_activation() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    let repo = git2::Repository::open(project.root()).expect("open git repo");

    // Commit 1: initial tree.
    let commit1 = commit_all(&repo, "commit 1: initial");

    // Commit 2: .rs-only change.
    std::fs::write(
        project.root().join("src/lib.rs"),
        "// commit 2 comment\npub fn flagged_target() -> i32 { 2 }\n",
    )
    .expect("write commit 2 src/lib.rs");
    let commit2 = commit_all(&repo, "commit 2: rs-only");

    // Commit 3: Cargo.toml change.
    std::fs::write(
        project.root().join("Cargo.toml"),
        "[package]\nname = \"m8_fixture\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
    )
    .expect("write commit 3 Cargo.toml");
    let commit3 = commit_all(&repo, "commit 3: cargo.toml");

    // Start warm session on Commit 1.
    checkout_commit(&repo, commit1);
    let mut session = TimedMcpSession::spawn(project.root());
    let _warm1 = session.run_policy("policies/check.rqlp");

    // Checkout Commit 2 and feed exact git diff to update_paths.
    checkout_commit(&repo, commit2);
    let diff_1_2 = diff_changed_paths(&repo, commit1, commit2);
    assert_eq!(diff_1_2, vec!["src/lib.rs".to_owned()]);
    let diff_1_2_refs: Vec<&str> = diff_1_2.iter().map(String::as_str).collect();
    session.update_paths(&diff_1_2_refs);
    let warm2 = session.run_policy("policies/check.rqlp");
    let cold2 = cold_run_policy(project.root(), "policies/check.rqlp");
    assert_eq!(
        normalized_policy_result(&warm2),
        normalized_policy_result(&cold2),
        "T8 Commit 2 warm run_policy must match cold"
    );

    // Checkout Commit 3 and feed exact git diff to update_paths.
    checkout_commit(&repo, commit3);
    let diff_2_3 = diff_changed_paths(&repo, commit2, commit3);
    assert_eq!(diff_2_3, vec!["Cargo.toml".to_owned()]);
    let diff_2_3_refs: Vec<&str> = diff_2_3.iter().map(String::as_str).collect();
    session.update_paths(&diff_2_3_refs);
    let warm3 = session.run_policy("policies/check.rqlp");
    let stderr = session.finish_and_read_stderr();
    let cold3 = cold_run_policy(project.root(), "policies/check.rqlp");
    assert_eq!(
        normalized_policy_result(&warm3),
        normalized_policy_result(&cold3),
        "T8 Commit 3 warm run_policy must match cold"
    );

    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        3,
        "expected three policy.registration.workspace_activation spans:\n{stderr}"
    );
    assert_zero_activation_work(&slices[1], "T8 Commit 2 (.rs-only)");
    let after_second = stderr_after_activation_end(&stderr, 1);
    assert_eq!(
        count_scope_begins(after_second, "semantic_pack.discover[cargo]"),
        1,
        "T8 Commit 3 (Cargo.toml) must rediscover Cargo exactly once:\n{after_second}"
    );
}

#[test]
#[hardwon(
    "#14705: source-only update_paths with stale non-Rust ecosystems must skip interim activate_installed and reuse via Tier 2 with zero acquire_active/publish_overlay"
)]
fn t14_source_only_update_paths_with_stale_non_rust_reuses_via_tier2() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    // Add a minimal C++ file so a non-Rust ecosystem with refused external
    // reads participates alongside Cargo and is marked stale on update_paths.
    std::fs::write(
        project.root().join("helper.cpp"),
        "int helper() { return 1; }\n",
    )
    .expect("write helper.cpp");

    let mut session = TimedMcpSession::spawn(project.root());
    let _warm1 = session.run_policy("policies/check.rqlp");

    // Edit only src/lib.rs and call update_paths.
    std::fs::write(
        project.root().join("src/lib.rs"),
        "// source-only edit\npub fn flagged_target() -> i32 { 2 }\n",
    )
    .expect("write updated src/lib.rs");
    session.update_paths(&["src/lib.rs"]);
    let warm2 = session.run_policy("policies/check.rqlp");
    let stderr = session.finish_and_read_stderr();
    let cold2 = cold_run_policy(project.root(), "policies/check.rqlp");
    assert_eq!(
        normalized_policy_result(&warm2),
        normalized_policy_result(&cold2),
        "warm run_policy after .rs-only update_paths must match cold"
    );

    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        2,
        "expected two policy.registration.workspace_activation spans:\n{stderr}"
    );
    assert_eq!(
        count_scope_begins(&slices[1], "semantic_pack.acquire_active"),
        0,
        "run_policy #2 must not run acquire_active:\n{}",
        slices[1]
    );
    assert_eq!(
        count_scope_begins(&slices[1], "semantic_pack.publish_overlay"),
        0,
        "run_policy #2 must not run publish_overlay:\n{}",
        slices[1]
    );
    assert_eq!(
        count_scope_begins(&slices[1], "semantic_pack.discover[cargo]"),
        0,
        "run_policy #2 must reuse Cargo after Subset Tier 2 promotion:\n{}",
        slices[1]
    );
}

#[test]
#[hardwon(
    "#14705: queued Subset refresh must not clobber a Full activation already settled on the same generation"
)]
fn t15_queued_subset_refresh_preserves_full_activation_on_same_generation() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    std::fs::write(
        project.root().join("helper.cpp"),
        "int helper() { return 1; }\n",
    )
    .expect("write helper.cpp");

    let mut session = TimedMcpSession::spawn(project.root());
    let warm1 = session.run_policy("policies/check.rqlp");
    // A second run_policy on the same generation after startup/background
    // Subset refresh must still reuse with zero acquire_active/publish_overlay.
    let warm2 = session.run_policy("policies/check.rqlp");
    let stderr = session.finish_and_read_stderr();
    assert_eq!(
        normalized_policy_result(&warm1),
        normalized_policy_result(&warm2),
        "repeated run_policy on same generation must match"
    );

    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        2,
        "expected two policy.registration.workspace_activation spans:\n{stderr}"
    );
    assert_eq!(
        count_scope_begins(&slices[1], "semantic_pack.acquire_active"),
        0,
        "same-generation run_policy #2 must not run acquire_active:\n{}",
        slices[1]
    );
    assert_eq!(
        count_scope_begins(&slices[1], "semantic_pack.publish_overlay"),
        0,
        "same-generation run_policy #2 must not run publish_overlay:\n{}",
        slices[1]
    );
}

#[test]
#[hardwon(
    "#14705: mixed Rust+Go repo must reuse Go via Tier 1 across .rs edits and .rs add/remove, and rediscover Go on go.mod edit"
)]
fn t16_mixed_rust_go_rs_edit_and_add_remove_reuses_go_tier1_and_go_mod_rediscovers() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    std::fs::write(
        project.root().join("go.mod"),
        "module example.com/mixed\n\ngo 1.23\n",
    )
    .expect("write go.mod");
    std::fs::write(
        project.root().join("main.go"),
        "package main\n\nfunc main() {}\n",
    )
    .expect("write main.go");

    let mut session = TimedMcpSession::spawn(project.root());
    let _warm1 = session.run_policy("policies/check.rqlp");

    // 1. In-place .rs edit + adding a new .rs file: Go must NOT rediscover.
    std::fs::write(
        project.root().join("src/lib.rs"),
        "// edit\npub fn flagged_target() -> i32 { 2 }\n",
    )
    .expect("edit src/lib.rs");
    std::fs::write(
        project.root().join("src/extra.rs"),
        "pub fn extra_helper() -> i32 { 3 }\n",
    )
    .expect("add src/extra.rs");
    session.update_paths(&["src/lib.rs", "src/extra.rs"]);
    let _warm2 = session.run_policy("policies/check.rqlp");

    // 2. Removing the added .rs file: Go must NOT rediscover.
    std::fs::remove_file(project.root().join("src/extra.rs")).expect("remove src/extra.rs");
    session.update_paths(&["src/extra.rs"]);
    let _warm3 = session.run_policy("policies/check.rqlp");

    // 3. Editing go.mod: Go MUST rediscover once.
    std::fs::write(
        project.root().join("go.mod"),
        "module example.com/mixed\n\ngo 1.23\n// touched\n",
    )
    .expect("edit go.mod");
    session.update_paths(&["go.mod"]);
    let _warm4 = session.run_policy("policies/check.rqlp");

    // 4. Adding/editing go.sum: Go MUST rediscover once.
    std::fs::write(project.root().join("go.sum"), "").expect("write go.sum");
    session.update_paths(&["go.sum"]);
    let _warm5 = session.run_policy("policies/check.rqlp");

    let stderr = session.finish_and_read_stderr();
    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        5,
        "expected five policy.registration.workspace_activation spans:\n{stderr}"
    );
    assert_eq!(
        count_scope_begins(&slices[1], "semantic_pack.discover[go]"),
        0,
        "run_policy #2 (.rs edit + add) must reuse Go without rediscovery:\n{}",
        slices[1]
    );
    assert_eq!(
        count_scope_begins(&slices[2], "semantic_pack.discover[go]"),
        0,
        "run_policy #3 (.rs remove) must reuse Go without rediscovery:\n{}",
        slices[2]
    );
    for slice in [&slices[1], &slices[2]] {
        assert_eq!(
            count_scope_begins(slice, "semantic_pack.prepare[go"),
            0,
            "{slice}"
        );
    }
    let after_third = stderr_after_activation_end(&stderr, 2);
    assert!(
        count_scope_begins(after_third, "semantic_pack.prepare[go") >= 2,
        "go.mod/go.sum edits must refresh Go inputs:\n{after_third}"
    );
    let after_fourth = stderr_after_activation_end(&stderr, 3);
    assert_eq!(
        count_scope_begins(after_fourth, "semantic_pack.prepare[go"),
        1,
        "go.sum edit must refresh Go inputs exactly once:\n{after_fourth}"
    );
    assert_eq!(
        count_scope_begins(&slices[3], "semantic_pack.discover[go]"),
        0
    );
    assert_eq!(
        count_scope_begins(&slices[4], "semantic_pack.discover[go]"),
        0
    );
}

#[test]
#[hardwon("#14705: Cargo manifest changes invalidate activation after Subset Tier 2 promotion")]
fn t17_subset_tier2_promotion_does_not_hide_real_cargo_toml_change() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    std::fs::write(
        project.root().join("helper.cpp"),
        "int helper() { return 1; }\n",
    )
    .unwrap();
    std::fs::create_dir_all(project.root().join("helper_dep/src")).unwrap();
    std::fs::write(
        project.root().join("helper_dep/Cargo.toml"),
        "[package]\nname = \"helper_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        project.root().join("helper_dep/src/lib.rs"),
        "pub fn value() -> i32 { 1 }\n",
    )
    .unwrap();
    // Pre-populate Cargo.lock once before spawn and never modify it so the
    // manifest update below isolates Cargo.toml invalidation from lockfile churn
    // while still resolving `missing_ext_dep` into a real overlay change.
    std::fs::write(
        project.root().join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"m8_fixture\"\nversion = \"0.1.0\"\ndependencies = [\n \"helper_dep\",\n \"missing_ext_dep\",\n]\n\n[[package]]\nname = \"helper_dep\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"missing_ext_dep\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    let mut session = TimedMcpSession::spawn(project.root());
    let _warm1 = session.run_policy("policies/check.rqlp");

    std::fs::write(
        project.root().join("src/lib.rs"),
        "// edit\npub fn flagged_target() -> i32 { 2 }\n",
    )
    .unwrap();
    session.update_paths(&["src/lib.rs"]);
    let _warm2 = session.run_policy("policies/check.rqlp");

    std::fs::write(
        project.root().join("src/lib.rs"),
        "// dependency edit\npub fn flagged_target() -> i32 { 3 }\n",
    )
    .unwrap();
    std::fs::write(
        project.root().join("Cargo.toml"),
        "[package]\nname = \"m8_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nhelper_dep = { path = \"helper_dep\" }\nmissing_ext_dep = \"0.1.0\"\n",
    )
    .unwrap();
    session.update_paths(&["src/lib.rs", "Cargo.toml"]);
    let warm3 = session.run_policy("policies/check.rqlp");
    let cold3 = cold_run_policy(project.root(), "policies/check.rqlp");
    // Restore clean Cargo.toml (leaving Cargo.lock untouched) and verify recovery back to Tier 1.
    std::fs::write(
        project.root().join("Cargo.toml"),
        "[package]\nname = \"m8_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    session.update_paths(&["Cargo.toml"]);
    let _warm3b = session.run_policy("policies/check.rqlp");
    std::fs::write(
        project.root().join("src/lib.rs"),
        "// recovery\npub fn flagged_target() -> i32 { 4 }\n",
    )
    .unwrap();
    session.update_paths(&["src/lib.rs"]);
    let _warm4 = session.run_policy("policies/check.rqlp");
    let stderr = session.finish_and_read_stderr();
    assert_eq!(
        normalized_policy_result(&warm3),
        normalized_policy_result(&cold3)
    );
    let slices = activation_span_slices(&stderr);
    assert_eq!(slices.len(), 5, "{stderr}");
    for scope in [
        "semantic_pack.discover[cargo]",
        "semantic_pack.prepare[cargo",
        "semantic_pack.acquire_active",
        "semantic_pack.publish_overlay",
    ] {
        assert_eq!(
            count_scope_begins(&slices[1], scope),
            0,
            "{scope}: {}",
            slices[1]
        );
    }
    let changed = stderr_after_activation_end(&stderr, 1);
    let changed_end = changed
        .find("END policy.registration.workspace_activation")
        .expect("run_policy #3 activation end");
    let changed_window = &changed[..changed_end];
    for scope in [
        "semantic_pack.discover[cargo]",
        "semantic_pack.prepare[cargo",
        "semantic_pack.publish_overlay",
    ] {
        assert!(
            count_scope_begins(changed_window, scope) >= 1,
            "{scope}: {changed_window}"
        );
    }
    for scope in [
        "semantic_pack.discover[cargo]",
        "semantic_pack.prepare[cargo",
        "semantic_pack.acquire_active",
        "semantic_pack.publish_overlay",
    ] {
        assert_eq!(
            count_scope_begins(&slices[4], scope),
            0,
            "{scope}: {}",
            slices[4]
        );
    }
}

/// A root Go module plus `modules` loose standalone modules, each with its own
/// `go.mod` and one tiny source file, and no `go.work`. Every manifest is its
/// own discovery domain, which is the shape that repeated the whole-workspace
/// observation.
fn loose_go_module_project(modules: usize) -> common::BuiltInlineTestProject {
    let mut project = InlineTestProject::new()
        .file("go.mod", "module example.com/loose-root\n\ngo 1.23\n")
        .file(
            "main.go",
            "package main\n\nfunc main() { _ = rootHelper() }\n\nfunc rootHelper() int { return 1 }\n",
        );
    for index in 0..modules {
        project = project
            .file(
                format!("mods/case{index}/go.mod"),
                format!("module example.com/loose-root/case{index}\n\ngo 1.23\n"),
            )
            .file(
                format!("mods/case{index}/case.go"),
                format!("package case{index}\n\nfunc Case{index}() int {{ return {index} }}\n"),
            );
    }
    project.build()
}

struct TimingSpan<'a> {
    label: &'a str,
    begin: usize,
    end: usize,
}

/// Pair every `BEGIN`/`END` label in `BIFROST_TIMING=1` output with line
/// numbers instead of indentation, because a worker thread's thread-local
/// profiling depth restarts at zero.
fn timing_spans(stderr: &str) -> Vec<TimingSpan<'_>> {
    let mut spans = Vec::new();
    let mut open: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    for (index, line) in stderr.lines().enumerate() {
        let Some(timing) = line.split("[bifrost-timing]").nth(1) else {
            continue;
        };
        let timing = timing.trim();
        if let Some(label) = timing.strip_prefix("BEGIN ") {
            open.entry(label).or_default().push(index);
        } else if let Some(rest) = timing.strip_prefix("END ") {
            let label = rest.rsplit_once(" (").map_or(rest, |(label, _)| label);
            if let Some(begin) = open.get_mut(label).and_then(Vec::pop) {
                spans.push(TimingSpan {
                    label,
                    begin,
                    end: index,
                });
            }
        }
    }
    spans
}

/// How many `project::collect_workspace_files` spans open with `scope` as
/// their innermost enclosing timing span. A concurrent `get_active_workspace`
/// request issued while the workspace builds lists the workspace on its own
/// thread; containment alone would count it inside the build.
fn count_collects_in_scope(stderr: &str, scope: &str) -> usize {
    let spans = timing_spans(stderr);
    stderr
        .lines()
        .enumerate()
        .filter(|(index, line)| {
            let Some(timing) = line.split("[bifrost-timing]").nth(1) else {
                return false;
            };
            if timing.trim() != "BEGIN project::collect_workspace_files" {
                return false;
            }
            spans
                .iter()
                .filter(|span| span.begin < *index && *index < span.end)
                .max_by_key(|span| span.begin)
                .is_some_and(|span| span.label == scope)
        })
        .count()
}

/// The Go context identities the build published, in publication order.
fn published_go_contexts(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter_map(|line| {
            line.split_once("go.native_context published=")
                .map(|(_, identity)| identity.trim().to_owned())
        })
        .collect()
}

#[test]
#[hardwon("#17206: Go reconciliation re-listed the workspace once per discovery domain")]
fn t18_go_reconciliation_observes_the_workspace_once_per_stage() {
    let mut runs = Vec::new();
    for modules in [3usize, 6] {
        let project = loose_go_module_project(modules);
        let mut session = TimedMcpSession::spawn_after_build(project.root());
        let answer = session.call(
            "get_definitions_by_location",
            json!({"references": [{"path": "main.go", "line": 3, "column": 19}]}),
        );
        assert_eq!(
            answer["result"]["isError"], false,
            "K={modules}: definition lookup failed: {answer}"
        );
        let module_answer = session.call(
            "get_definitions_by_location",
            json!({"references": [{"path": "mods/case0/case.go", "line": 3, "column": 6}]}),
        );
        assert_eq!(
            module_answer["result"]["isError"], false,
            "K={modules}: loose module definition lookup failed: {module_answer}"
        );
        let stderr = session.finish_and_read_stderr();
        let build_collects = count_collects_in_scope(&stderr, "WorkspaceAnalyzer::build");
        let discover_collects = count_collects_in_scope(&stderr, "semantic_pack.discover[go]");
        runs.push((
            modules,
            build_collects,
            discover_collects,
            published_go_contexts(&stderr),
            answer["result"]["structuredContent"].clone(),
            module_answer["result"]["structuredContent"].clone(),
            stderr,
        ));
    }
    // #17206 is about growth with the number of discovery domains: the build
    // performs one before and one after observation, so a per-domain
    // re-listing would make K=6 count far more than K=3. macOS performs one
    // additional constant listing inside the build (observed at K=3 and K=6
    // across five release-gate runs); it does not scale with K.
    let build_counts = runs
        .iter()
        .map(|(modules, build_collects, ..)| (*modules, *build_collects))
        .collect::<Vec<_>>();
    assert_eq!(
        build_counts[0].1, build_counts[1].1,
        "WorkspaceAnalyzer::build must not list the workspace once per discovery domain: \
         K=3 vs K=6 counts {build_counts:?}"
    );
    for (modules, build_collects, discover_collects, published, answer, module_answer, stderr) in
        &runs
    {
        assert!(
            *build_collects <= 3,
            "K={modules}: WorkspaceAnalyzer::build must list the workspace once before and once \
             after its domain workers, plus at most one constant platform listing:\n{stderr}"
        );
        assert_eq!(
            *discover_collects, 0,
            "K={modules}: activation must consume the build discovery instead of reconciling again:\n{stderr}"
        );
        assert_eq!(
            published.len(),
            modules + 1,
            "K={modules}: one published context per discovery domain:\n{stderr}"
        );
        assert_eq!(
            published.iter().collect::<BTreeSet<_>>().len(),
            modules + 1,
            "K={modules}: the published contexts must be distinct:\n{stderr}"
        );
        let result = &answer["results"][0];
        assert_eq!(result["status"], "resolved", "K={modules}: {answer}");
        assert!(
            result["definitions"]
                .as_array()
                .is_some_and(|definitions| definitions
                    .iter()
                    .any(|definition| definition["path"] == "main.go")),
            "K={modules}: the root module's definition must still resolve: {answer}"
        );
        let module_result = &module_answer["results"][0];
        assert_eq!(
            module_result["status"], "resolved",
            "K={modules}: {module_answer}"
        );
        assert!(
            module_result["definitions"]
                .as_array()
                .is_some_and(|definitions| definitions
                    .iter()
                    .any(|definition| definition["path"] == "mods/case0/case.go")),
            "K={modules}: the loose module's definition must still resolve: {module_answer}"
        );
    }
    assert_eq!(
        runs[0].4, runs[1].4,
        "the root definition answer must not depend on the number of loose modules"
    );
}

#[test]
#[hardwon(
    "#23305: a non-absolute PATH entry after the found go refused Go discovery receipts, so every .rs edit rediscovered Go"
)]
fn t19_trailing_empty_path_entry_keeps_go_tier1_reuse_across_rs_edits() {
    let project = rust_policy_project("pub fn flagged_target() -> i32 { 1 }\n");
    std::fs::write(
        project.root().join("go.mod"),
        "module example.com/mixed\n\ngo 1.23\n",
    )
    .expect("write go.mod");
    std::fs::write(
        project.root().join("main.go"),
        "package main\n\nfunc main() {}\n",
    )
    .expect("write main.go");

    // The search finds go in an absolute entry before the trailing empty
    // entry, which would otherwise resolve against the child's working
    // directory. Non-absolute host entries are dropped so that only the
    // trailing one is exercised.
    let mut entries = std::env::split_paths(&std::env::var_os("PATH").expect("PATH is set"))
        .filter(|entry| entry.is_absolute())
        .collect::<Vec<_>>();
    entries.push(std::path::PathBuf::new());
    let path = std::env::join_paths(entries).expect("join PATH");
    let cache_root = TempDir::new().expect("private cache root");
    let xdg_root = TempDir::new().expect("private xdg cache root");
    let child = mcp_server_command(project.root(), "searchtools", &[])
        .env("BIFROST_MCP_FILE_WATCHER", "off")
        .env("BIFROST_TIMING", "1")
        .env("BIFROST_CACHE_ROOT", cache_root.path())
        .env("XDG_CACHE_HOME", xdg_root.path())
        .env("PATH", &path)
        .spawn()
        .expect("spawn timed mcp server");
    let mut session = TimedMcpSession::from_child(child, cache_root, xdg_root);
    session.wait_until_ready();
    let _warm1 = session.run_policy("policies/check.rqlp");

    std::fs::write(
        project.root().join("src/lib.rs"),
        "// edit\npub fn flagged_target() -> i32 { 2 }\n",
    )
    .expect("edit src/lib.rs");
    session.update_paths(&["src/lib.rs"]);
    let _warm2 = session.run_policy("policies/check.rqlp");

    let stderr = session.finish_and_read_stderr();
    // The build discovered Go and activation prepared its pack, so the reuse
    // below is not vacuous.
    assert!(
        !published_go_contexts(&stderr).is_empty()
            && count_scope_begins(&stderr, "semantic_pack.prepare[go,") > 0,
        "Go discovery and activation must run:\n{stderr}"
    );
    let slices = activation_span_slices(&stderr);
    assert_eq!(
        slices.len(),
        2,
        "expected two policy.registration.workspace_activation spans:\n{stderr}"
    );
    assert!(
        !slices[1].contains("reason=external_reads"),
        "Go discovery receipts must stay carry-eligible:\n{}",
        slices[1]
    );
    assert_eq!(
        count_scope_begins(&slices[1], "semantic_pack.discover[go]"),
        0,
        "run_policy #2 (.rs edit) must reuse Go without rediscovery:\n{}",
        slices[1]
    );
}
