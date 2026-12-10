import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  COMPONENTS,
  SCHEMA_VERSION,
  changedPathsFromPullRequestGit,
  classifyChangeSet,
} from "./ci-impact.mjs";

function fixture(name) {
  return readFileSync(new URL(`../fixtures/ci-impact/${name}.txt`, import.meta.url), "utf8")
    .split(/\r?\n/u)
    .filter(Boolean);
}

function selected(decision) {
  return [...decision.selected].sort();
}

test("impact schema version tracks the exported component contract", () => {
  assert.equal(SCHEMA_VERSION, "4");
});

test("unmapped paths conservatively select the full matrix", () => {
  const decision = classifyChangeSet({ eventName: "pull_request", changedPaths: fixture("unknown") });
  assert.equal(decision.mode, "full");
  assert.deepEqual(selected(decision), [...COMPONENTS].sort());
});

test("build, packaging, dependency, and workflow changes conservatively select the full matrix", () => {
  for (const changedPaths of [
    fixture("cargo"),
    ["crates/bifrost-analysis/Cargo.toml"],
    ["crates/bifrost-flow/Cargo.toml"],
    ["crates/bifrost-analysis/resources/treesitter/java/definitions.scm"],
    ["schemas/semantic-model-pack-v3.schema.json"],
    ["crates/bifrost-jvm/Cargo.toml"],
    ["crates/bifrost-js-ts/Cargo.toml"],
    ["crates/bifrost-python/Cargo.toml"],
    ["crates/bifrost-rust/Cargo.toml"],
    ["crates/bifrost-semantic-packs/Cargo.toml"],
    ["pyproject.toml"],
    ["uv.lock"],
    ["build.rs"],
    [".github/workflows/ci.yml"],
  ]) {
    const decision = classifyChangeSet({ eventName: "pull_request", changedPaths });
    assert.equal(decision.mode, "full");
  }
});

test("documentation-only changes select the docs baseline", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: [
      ".agents/plans/example-plan.md",
      ".agents/records/example-topic/investigation.md",
      "docs/src/content/docs/antigravity.md",
      "plugins/bifrost-agent/README.md",
    ],
  });
  assert.equal(decision.mode, "docs");
  assert.deepEqual(selected(decision), []);
});

test("pull request paths exclude changes added only to a diverged base branch", () => {
  const repository = mkdtempSync(join(tmpdir(), "bifrost-ci-impact-"));
  const git = (...args) =>
    execFileSync("git", args, {
      cwd: repository,
      encoding: "utf8",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "CI impact test",
        GIT_AUTHOR_EMAIL: "ci-impact@example.invalid",
        GIT_COMMITTER_NAME: "CI impact test",
        GIT_COMMITTER_EMAIL: "ci-impact@example.invalid",
      },
    }).trim();

  try {
    git("init", "-q", "-b", "master");
    git("config", "commit.gpgsign", "false");
    writeFileSync(join(repository, "README.md"), "base\n");
    git("add", "README.md");
    git("commit", "-q", "-m", "base");
    git("switch", "-q", "-c", "docs");
    writeFileSync(join(repository, "guide.md"), "documentation\n");
    git("add", "guide.md");
    git("commit", "-q", "-m", "docs");
    const head = git("rev-parse", "HEAD");

    git("switch", "-q", "master");
    writeFileSync(join(repository, "source.rs"), "fn added_on_base() {}\n");
    git("add", "source.rs");
    git("commit", "-q", "-m", "base branch source change");
    const base = git("rev-parse", "HEAD");

    assert.deepEqual(changedPathsFromPullRequestGit(base, head, repository), {
      changedPaths: ["guide.md"],
      diffFailed: false,
    });
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("documentation mixed with component changes retains component validation", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: ["docs/src/content/docs/antigravity.md", "plugins/bifrost-agent/package.json"],
  });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), ["agent_plugin", "pi_package"]);
});

test("RQL changes select runtime, host, and policy-pack coverage", () => {
  const decision = classifyChangeSet({ eventName: "pull_request", changedPaths: fixture("rql") });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), [
    "lsp_contract",
    "mcp_contract",
    "policy_pack",
    "rql_runtime",
    "rust",
  ]);
});

test("flow changes select query, host, policy, and Rust coverage", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: ["crates/bifrost-flow/src/value_flow/client.rs"],
  });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), [
    "lsp_contract",
    "mcp_contract",
    "policy_pack",
    "rql_runtime",
    "rust",
  ]);
});

test("rql-api source changes retain targeted RQL CI coverage", () => {
  const rqlDecision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: ["crates/bifrost-rql/src/lib.rs"],
  });
  const apiDecision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: ["crates/bifrost-rql-api/src/query/domain.rs"],
  });
  assert.equal(apiDecision.mode, "impact");
  assert.deepEqual(selected(apiDecision), selected(rqlDecision));
});

test("policy-api source changes retain targeted policy CI coverage", () => {
  const policyDecision = classifyChangeSet({
    eventName: "pull_request", changedPaths: ["crates/bifrost-policy/src/lib.rs"],
  });
  const apiDecision = classifyChangeSet({
    eventName: "pull_request", changedPaths: ["crates/bifrost-policy-api/src/lib.rs"],
  });
  assert.equal(apiDecision.mode, "impact");
  assert.deepEqual(selected(apiDecision), selected(policyDecision));
});

test("runtime and individual host paths select their contracts", () => {
  assert.deepEqual(
    selected(classifyChangeSet({ eventName: "pull_request", changedPaths: fixture("runtime") })),
    ["lsp_contract", "mcp_contract", "rql_runtime"],
  );
  for (const path of [
    "crates/bifrost-mcp/src/mcp_extended.rs",
    "crates/bifrost-tools/src/searchtools/mod.rs",
  ]) {
    assert.deepEqual(
      selected(classifyChangeSet({ eventName: "pull_request", changedPaths: [path] })),
      ["mcp_contract", "rql_runtime"],
    );
  }
});

test("ordinary analyzer and test changes select the Rust matrix only", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: [
      "crates/bifrost-analysis/src/analyzer/javascript/semantic.rs",
      "crates/bifrost-semantic-api/src/analyzer/semantic/ids.rs",
      "crates/bifrost-tools/src/relevance.rs",
      "crates/bifrost-test-macros/src/lib.rs",
      "tests/fixtures/testcode-js/FeaturesTest.jsx",
      "tests/suite_analyzers/language_behavior.rs",
    ],
  });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), ["rust"]);
});

test("CSMI paths retain their existing components and select focused validation", () => {
  for (const [changedPath, components] of [
    [
      "crates/bifrost-analysis/src/analyzer/semantic_model/csmi/validate.rs",
      [
        "csmi",
        "rust",
        "semantic_pack_jvm",
        "semantic_pack_python",
        "semantic_pack_rust",
        "semantic_pack_typescript",
      ],
    ],
    [
      "crates/bifrost-semantic-api/src/analyzer/semantic_model/csmi/model.rs",
      ["csmi", "rust", "semantic_pack_jvm", "semantic_pack_python", "semantic_pack_rust", "semantic_pack_typescript"],
    ],
    ["schemas/csmi/0.1/schema.json", ["csmi"]],
    ["schemas/csmi/0.2/schema.json", ["csmi"]],
    [
      "crates/bifrost-semantic-packs/src/bin/bifrost-semantic-pack.rs",
      [
        "csmi",
        "rust",
        "semantic_pack_jvm",
        "semantic_pack_python",
        "semantic_pack_rust",
        "semantic_pack_typescript",
      ],
    ],
    ["crates/bifrost-semantic-packs/tests/authoring_cli.rs", ["csmi", "rust"]],
  ]) {
    const decision = classifyChangeSet({ eventName: "pull_request", changedPaths: [changedPath] });
    assert.equal(decision.mode, "impact", changedPath);
    assert.deepEqual(selected(decision), components, changedPath);
  }
});

test("unrelated Rust, documentation, and plugin paths do not select CSMI", () => {
  for (const changedPaths of [
    ["crates/bifrost-analysis/src/analyzer/javascript/semantic.rs"],
    ["docs/src/content/docs/antigravity.md"],
    ["plugins/bifrost-agent/package.json"],
  ]) {
    const decision = classifyChangeSet({ eventName: "pull_request", changedPaths });
    assert.equal(decision.selected.has("csmi"), false, changedPaths[0]);
  }
});

test("semantic-pack compiler source selects every semantic-pack lane", () => {
  assert.deepEqual(
    selected(
      classifyChangeSet({
        eventName: "pull_request",
        changedPaths: ["crates/bifrost-semantic-packs/src/release_bundle.rs"],
      }),
    ),
    ["rust", "semantic_pack_jvm", "semantic_pack_python", "semantic_pack_rust", "semantic_pack_typescript"],
  );
});

test("extracted language crates select Rust and their matching pinned pack lane", () => {
  for (const [changedPath, components] of [
    ["crates/bifrost-jvm/src/java/declarations.rs", ["rust", "semantic_pack_jvm"]],
    ["crates/bifrost-jvm/resources/treesitter/java/definitions.scm", ["rust", "semantic_pack_jvm"]],
    ["crates/bifrost-js-ts/src/typescript.rs", ["rust", "semantic_pack_typescript"]],
    ["crates/bifrost-js-ts/resources/treesitter/typescript/definitions.scm", ["rust", "semantic_pack_typescript"]],
    ["crates/bifrost-python/src/declarations.rs", ["rust", "semantic_pack_python"]],
    ["crates/bifrost-python/resources/treesitter/python/definitions.scm", ["rust", "semantic_pack_python"]],
    ["crates/bifrost-rust/src/declarations.rs", ["rust", "semantic_pack_rust"]],
    ["crates/bifrost-rust/resources/treesitter/rust/definitions.scm", ["rust", "semantic_pack_rust"]],
  ]) {
    assert.deepEqual(
      selected(classifyChangeSet({ eventName: "pull_request", changedPaths: [changedPath] })),
      components,
      changedPath,
    );
  }

  for (const language of ["cpp", "csharp", "go", "php", "ruby"]) {
    assert.deepEqual(
      selected(
        classifyChangeSet({
          eventName: "pull_request",
          changedPaths: [`crates/bifrost-${language}/src/lib.rs`],
        }),
      ),
      ["rust"],
      language,
    );
  }
});

test("legacy analyzer producer paths select their matching pinned pack lanes", () => {
  for (const [changedPath, components] of [
    [
      "crates/bifrost-analysis/src/analyzer/semantic_model/catalog/mod.rs",
      ["rust", "semantic_pack_jvm", "semantic_pack_python", "semantic_pack_rust", "semantic_pack_typescript"],
    ],
    [
      "crates/bifrost-semantic-model/src/analyzer/semantic_model/catalog/db.rs",
      ["rust", "semantic_pack_jvm", "semantic_pack_python", "semantic_pack_rust", "semantic_pack_typescript"],
    ],
    [
      "crates/bifrost-semantic-api/src/analyzer/semantic_model/model.rs",
      ["rust", "semantic_pack_jvm", "semantic_pack_python", "semantic_pack_rust", "semantic_pack_typescript"],
    ],
    ["crates/bifrost-analysis/src/analyzer/jvm/jmod_artifact.rs", ["rust", "semantic_pack_jvm"]],
    ["crates/bifrost-analysis/src/analyzer/js_ts/external.rs", ["rust", "semantic_pack_typescript"]],
    ["crates/bifrost-analysis/src/analyzer/python/external.rs", ["rust", "semantic_pack_python"]],
    ["crates/bifrost-analysis/src/analyzer/rust/rustdoc_artifact.rs", ["rust", "semantic_pack_rust"]],
  ]) {
    assert.deepEqual(
      selected(classifyChangeSet({ eventName: "pull_request", changedPaths: [changedPath] })),
      components,
      changedPath,
    );
  }
});

test("Python package changes select Python validation without unrelated lanes", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: [
      "bifrost_searchtools/client.py",
      "bifrost_searchtools/models.py",
      "python_tests/test_searchtools_client.py",
    ],
  });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), ["python"]);

  assert.deepEqual(
    selected(
      classifyChangeSet({
        eventName: "pull_request",
        changedPaths: ["crates/bifrost-python-ext/src/lib.rs"],
      }),
    ),
    ["python", "rust"],
  );
});

test("external fixture changes retain provenance and Rust validation", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: [
      "scripts/public/verify-java-class-fixture.sh",
      "tests/fixtures/testcode-java/A.java",
    ],
  });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), ["external_fixture", "rust"]);
});

test("broad analyzer PRs avoid unrelated packaging and plugin lanes", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: [
      ".agents/plans/example-analysis-plan.md",
      "bifrost_searchtools/client.py",
      "crates/bifrost-flow/src/taint/client.rs",
      "crates/bifrost-policy/src/taint_policy.rs",
      "crates/bifrost-mcp/src/mcp_extended.rs",
      "crates/bifrost-runtime/src/code_intelligence.rs",
      "docs/src/content/docs/code-querying.md",
      "tests/fixtures/policies/dynamic-eval.normalized.json",
      "tests/suite_bench_policy/taint_policy_adapter.rs",
      "tests/suite_cross_language/code_query_docs.rs",
      "tests/suite_mcp_cli/bifrost_tool_cli.rs",
    ],
  });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), [
    "lsp_contract",
    "mcp_contract",
    "policy_pack",
    "python",
    "rql_runtime",
    "rust",
  ]);
});

test("plugin changes select Node checks", () => {
  assert.deepEqual(
    selected(classifyChangeSet({ eventName: "pull_request", changedPaths: fixture("plugin") })),
    ["agent_plugin", "pi_package"],
  );
});

test("public release contract fixtures retain their host and package checks", () => {
  assert.deepEqual(
    selected(
      classifyChangeSet({
        eventName: "pull_request",
        changedPaths: ["scripts/fixtures/policy-report/v5-one-finding.json"],
      }),
    ),
    ["lsp_contract", "mcp_contract", "policy_pack", "rql_runtime", "rust"],
  );
  assert.deepEqual(
    selected(
      classifyChangeSet({
        eventName: "pull_request",
        changedPaths: ["scripts/fixtures/mcp/codex-sandbox-state-handshake.json"],
      }),
    ),
    ["agent_plugin", "mcp_contract", "rql_runtime", "rust"],
  );
});

test("combined paths union selected checks", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: ["crates/bifrost-ruby/src/lib.rs", ...fixture("plugin")],
  });
  assert.deepEqual(selected(decision), ["agent_plugin", "pi_package", "rust"]);
});

test("deleted paths use the same conservative mapping as changed paths", () => {
  const decision = classifyChangeSet({
    eventName: "pull_request",
    changedPaths: [
      "crates/bifrost-policy/policy-packs/bifrost.code-smells/policies/removed-rule.rqlp",
    ],
  });
  assert.deepEqual(selected(decision), ["lsp_contract", "mcp_contract", "policy_pack", "rql_runtime"]);
});

test("failed diffs select the full matrix rather than skipping validation", () => {
  const decision = classifyChangeSet({ eventName: "pull_request", diffFailed: true });
  assert.equal(decision.mode, "full");
  assert.deepEqual(selected(decision), [...COMPONENTS].sort());
});

test("merge groups and master pushes always select the full matrix", () => {
  for (const context of [
    { eventName: "merge_group", ref: "refs/heads/gh-readonly-queue/master/pr-1" },
    { eventName: "push", ref: "refs/heads/master" },
  ]) {
    const decision = classifyChangeSet(context);
    assert.equal(decision.schemaVersion, SCHEMA_VERSION);
    assert.equal(decision.mode, "full");
    assert.deepEqual(selected(decision), [...COMPONENTS].sort());
  }
});

test("version RC pushes select the full matrix for changed, empty, or failed diffs", () => {
  const contexts = [
    {
      eventName: "push",
      ref: "refs/heads/dave/v0.12.0-rc",
      changedPaths: ["docs/src/content/docs/release.md"],
    },
    {
      eventName: "push",
      ref: "refs/heads/dave/v1.2.3-rc",
      changedPaths: [],
      diffFailed: true,
    },
    {
      eventName: "push",
      ref: "refs/heads/dave/v2.0.0-rc",
      changedPaths: [],
    },
  ];

  for (const context of contexts) {
    const decision = classifyChangeSet(context);
    assert.equal(decision.mode, "full");
    assert.deepEqual(selected(decision), [...COMPONENTS].sort());
    assert.match(decision.reasons[0], /release-candidate push/u);
  }
});

test("a single checksum-correction commit on an RC runs only the plugin legs", () => {
  const checksumPaths = ["plugins/bifrost-agent/bifrost-release.json", "plugins/bifrost-dsh/bifrost-release.json"];
  const decision = classifyChangeSet({
    eventName: "push",
    ref: "refs/heads/candidate/v1.2.3-rc",
    changedPaths: checksumPaths,
    singleCommit: true,
  });
  assert.equal(decision.mode, "checksum");
  assert.deepEqual(selected(decision), ["agent_plugin", "pi_package"]);

  // Several commits, a failed diff, or any other path keep the full matrix.
  for (const context of [
    { changedPaths: checksumPaths, singleCommit: false },
    { changedPaths: checksumPaths, singleCommit: true, diffFailed: true },
    { changedPaths: [...checksumPaths, "Cargo.toml"], singleCommit: true },
  ]) {
    const full = classifyChangeSet({ eventName: "push", ref: "refs/heads/candidate/v1.2.3-rc", ...context });
    assert.equal(full.mode, "full");
  }
  const master = classifyChangeSet({ eventName: "push", ref: "refs/heads/master", changedPaths: checksumPaths, singleCommit: true });
  assert.equal(master.mode, "full");
});

test("manual RC CI selects the full matrix without a push before-SHA", () => {
  const directory = mkdtempSync(join(tmpdir(), "bifrost-ci-impact-dispatch-"));
  const output = join(directory, "output.txt");
  const summary = join(directory, "summary.md");

  try {
    execFileSync(
      process.execPath,
      [
        new URL("./ci-impact.mjs", import.meta.url).pathname,
        "--event",
        "workflow_dispatch",
        "--ref",
        "refs/heads/dave/v0.12.0-rc",
        "--base",
        "",
        "--head",
        "a".repeat(40),
        "--output",
        output,
        "--summary",
        summary,
      ],
      { encoding: "utf8" },
    );

    const result = readFileSync(output, "utf8");
    assert.match(result, /^mode=full$/mu);
    for (const component of COMPONENTS) {
      assert.match(result, new RegExp(`^${component}=true$`, "mu"));
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("an empty pull request retains the always-on baseline", () => {
  const decision = classifyChangeSet({ eventName: "pull_request" });
  assert.equal(decision.mode, "impact");
  assert.deepEqual(selected(decision), []);
});
