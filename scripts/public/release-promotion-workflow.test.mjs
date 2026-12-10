import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { PLATFORMS as NPM_PLATFORMS } from "../../npm/scripts/package-release.mjs";

const release = readFileSync(
  new URL("../../.github/workflows/release.yml", import.meta.url),
  "utf8",
);
const releaseContext = readFileSync(
  new URL("../../.github/workflows/release-context.yml", import.meta.url),
  "utf8",
);
const cratePublisher = readFileSync(
  new URL("../../.github/workflows/publish-crate.yml", import.meta.url),
  "utf8",
);
const qualifiedCratePublisher = readFileSync(
  new URL("./publish-qualified-crate.mjs", import.meta.url),
  "utf8",
);
const publishNpm = readFileSync(
  new URL("../../.github/workflows/publish-npm.yml", import.meta.url),
  "utf8",
);
const wheelBuilder = readFileSync(
  new URL("../../.github/workflows/build-wheels.yml", import.meta.url),
  "utf8",
);
const tagVerifier = readFileSync(
  new URL("./verify-release-tag-commit.sh", import.meta.url),
  "utf8",
);
const agentPluginSmoke = readFileSync(
  new URL("./smoke-agent-plugin-release.mjs", import.meta.url),
  "utf8",
);
const contributing = readFileSync(
  new URL("../../CONTRIBUTING.md", import.meta.url),
  "utf8",
);
const uvCliManifest = readFileSync(
  new URL("../../packaging/bifrost-cli/pyproject.toml", import.meta.url),
  "utf8",
);
const uvCliPreparer = readFileSync(
  new URL("./prepare-uv-cli-package.mjs", import.meta.url),
  "utf8",
);
const readinessPath = fileURLToPath(new URL("../../.github/workflows/release-readiness.yml", import.meta.url));
const readiness = existsSync(readinessPath) ? readFileSync(readinessPath, "utf8") : null;
const offlinePackAcceptance = readFileSync(
  new URL("./accept-offline-semantic-pack-install.sh", import.meta.url),
  "utf8",
);
const postReleaseSmoke = readFileSync(
  new URL("../../.github/workflows/post-release-smoke.yml", import.meta.url),
  "utf8",
);

function readinessTest(name, body) {
  test(name, { skip: readiness === null ? "release-readiness.yml is not present yet" : false }, body);
}

function jobBlock(workflow, job) {
  const jobStart = new RegExp(`^  ${job}:\\n`, "mu");
  const start = workflow.search(jobStart);
  assert.notEqual(start, -1, `expected ${job} job`);
  const afterStart = workflow.slice(start + workflow.slice(start).indexOf("\n") + 1);
  const nextJob = afterStart.search(/^  [a-z][a-z0-9-]*:\n/mu);
  return nextJob === -1 ? afterStart : afterStart.slice(0, nextJob);
}

function stepBlocks(job) {
  const starts = [...job.matchAll(/^      - name: [^\n]+$/gmu)].map((match) => match.index);
  return starts.map((start, index) => job.slice(start, starts[index + 1] ?? job.length));
}

readinessTest("every staged Python wheel is installed and exercised before upload", () => {
  for (const [jobName, kind] of [["python-wheels", "client"], ["uv-wheels", "cli"]]) {
    const job = jobBlock(readiness, jobName);
    const smoke = job.indexOf(`--kind ${kind}`);
    assert.ok(smoke > 0, `${jobName} must exercise its installed staged wheel`);
    assert.match(job, /python-version: ['"]?3\.12/u);
    assert.ok(smoke < job.indexOf("- name: Upload exact"), `${jobName} smoke must precede upload`);
  }
});

test("release triggers stay independent from source projection", () => {
  assert.match(release, /^  push:\n    tags:/mu);
  assert.match(release, /^  workflow_dispatch:/mu);
  assert.doesNotMatch(release, /^  workflow_run:/mu);
  assert.doesNotMatch(release, /^  repository_dispatch:/mu);
  assert.doesNotMatch(release, /^    branches:/mu);
  assert.match(
    jobBlock(release, "release-context"),
    /^    if: \$\{\{ github\.repository == 'BrokkAi\/bifrost' && github\.event\.repository\.private == false \}\}$/mu,
  );
  for (const publisher of [cratePublisher, wheelBuilder]) {
    assert.match(publisher, /^  workflow_call:/mu);
    assert.doesNotMatch(publisher, /^  push:/mu);
    assert.doesNotMatch(publisher, /^  workflow_dispatch:/mu);
  }
});

test("uv CLI package exposes bifrost through its package name", () => {
  assert.match(uvCliManifest, /^name = "brokk-bifrost"$/mu);
  assert.match(uvCliManifest, /^dynamic = \["version"\]$/mu);
  assert.match(uvCliManifest, /^bindings = "bin"$/mu);
  assert.match(uvCliManifest, /^manifest-path = "\.\.\/\.\.\/Cargo\.toml"$/mu);
  assert.match(
    uvCliManifest,
    /^targets = \[\{ name = "bifrost", kind = "bin" \}\]$/mu,
  );
  // The bifrost and brokk-bifrost commands come from the launcher that
  // compress-python-wheel.py adds (#8288), not from maturin's data scripts.
  assert.doesNotMatch(uvCliManifest, /^data = /mu);
  assert.match(uvCliManifest, /^license-files = \["\.generated-licenses\/\*"\]$/mu);
  for (const license of [
    "LICENSE.md",
    "SUPPLEMENTAL_THIRD_PARTY_NOTICES.txt",
    "THIRD_PARTY_LICENSES.html",
  ]) {
    assert.ok(uvCliPreparer.includes(license));
  }
  // Bifrost is Apache-2.0 and no dependency imposes a GPLv3 or LGPLv3
  // obligation, so the retained GNU v3 texts must not reappear in any wheel.
  // libgit2's GPL-2.0 and winhttp's LGPL-2.1 are discharged by the
  // supplemental notices, which carry those texts verbatim.
  for (const stale of ["GPL-3.0.md", "LGPL-3.0.md"]) {
    assert.ok(!uvCliPreparer.includes(stale));
  }
  assert.match(wheelBuilder, /node scripts\/public\/prepare-uv-cli-package\.mjs/u);
});

test("release context captures a commit and every called workflow receives it", () => {
  assert.match(releaseContext, /^      commit:/mu);
  assert.match(releaseContext, /git rev-parse HEAD/u);
  assert.match(releaseContext, /ref: refs\/tags\/\$\{\{ inputs\.tag \}\}/u);
  assert.match(releaseContext, /refs\/tags\/\$\{RELEASE_TAG\}\^\{commit\}/u);
  assert.doesNotMatch(release, /validation_ref/u);
  assert.doesNotMatch(
    release,
    /ref: \$\{\{ needs\.release-context\.outputs\.tag \}\}/u,
  );
  for (const workflow of [cratePublisher]) {
    assert.match(workflow, /^      commit:/mu);
  }
  assert.match(release, /commit: \$\{\{ needs\.release-context\.outputs\.commit \}\}/u);
});

test("publish actions fail closed if the remote tag no longer selects the validated commit", () => {
  assert.match(tagVerifier, /git ls-remote --tags origin/u);
  assert.match(tagVerifier, /"\$\{tag_ref\}\*"/u);
  assert.match(tagVerifier, /refs\/tags\/\$\{release_tag\}/u);
  assert.match(tagVerifier, /test "\$actual_commit" = "\$expected_commit"/u);
  for (const workflow of [release]) {
    assert.match(workflow, /git ls-remote --tags origin/u);
    assert.match(workflow, /test "\$actual_commit" = "\$RELEASE_COMMIT"/u);
  }
  assert.match(release, /needs\.release-context\.outputs\.commit/u);
});

test("release selects exactly one qualified run for the tag commit and version", () => {
  assert.match(release, /^  push:\n    tags:/mu);
  assert.match(release, /^  workflow_dispatch:/mu);
  assert.match(release, /qualification_run_id/iu);
  assert.match(
    release,
    /qualification_run_id:[\s\S]{0,300}?type:\s*string/iu,
  );
  assert.match(release, /release-qualification\.mjs/iu);
  assert.match(release, /select-run/iu);
  assert.match(release, /workflow_runs/iu);
  assert.match(release, /artifacts/iu);
  assert.match(release, /head_sha/iu);
  assert.match(release, /run_attempt/iu);
  assert.match(release, /needs\.release-context\.outputs\.commit/u);
  assert.match(release, /needs\.release-context\.outputs\.version/u);

  const releaseJobNames = new Set(
    [...release.matchAll(/^  ([a-z][a-z0-9-]*):$/gmu)].map((match) => match[1]),
  );
  for (const obsoleteJob of [
    "crate-package",
    "semantic-pack-bundle",
    "build-wheels",
    "build",
    "agent-plugin-package",
    "agent-plugin-prepublish-smoke",
    "pi-package",
    "promotion-evidence",
  ]) {
    assert.equal(releaseJobNames.has(obsoleteJob), false, `obsolete job remains: ${obsoleteJob}`);
  }
});

test("promotion downloads and verifies one immutable qualification bundle", () => {
  assert.match(release, /actions\/download-artifact@[0-9a-f]{40}/u);
  assert.match(release, /(?:run-id|run_id):\s*\$\{\{[^\n]*(?:qualification|run)/iu);
  assert.match(release, /(?:artifact-id|artifact_id)/iu);
  assert.match(release, /(?:artifact-digest|artifact_digest)/iu);
  assert.match(release, /release-qualification\.json/u);
  assert.match(release, /(?:release-qualification|verify-qualified-release)\.mjs\s+verify/iu);
  assert.match(release, /sha256sum|sha256/iu);
  assert.match(release, /manifest.*(?:digest|sha256)|(?:digest|sha256).*manifest/isu);
  assert.doesNotMatch(release, /actions\/upload-artifact@/u);
});

test("GitHub release recovery uses fail-closed curl status handling", () => {
  assert.doesNotMatch(release, /gh api[^\n]*--output/iu);
  assert.match(release, /curl[\s\S]{0,500}--write-out '%\{http_code\}'/u);
  assert.match(release, /Authorization: Bearer \$\{GH_TOKEN\}/u);
  assert.match(release, /Unexpected GitHub release lookup status/u);
});

test("GitHub releases use the exact curated changelog entry", () => {
  const releaseJob = jobBlock(release, "release");
  assert.match(
    releaseJob,
    /node scripts\/public\/extract-changelog-entry\.mjs[\s\S]{0,200}--version "\$RELEASE_VERSION"[\s\S]{0,100}--require-date/u,
  );
  assert.match(releaseJob, /body_path: \$\{\{ runner\.temp \}\}\/release-notes\.md/u);
  assert.match(releaseJob, /generate_release_notes: false/u);
  assert.doesNotMatch(releaseJob, /generate_release_notes: true/u);
  assert.match(
    readiness,
    /Validate curated release notes[\s\S]{0,300}extract-changelog-entry\.mjs[\s\S]{0,200}--require-date/u,
  );
});

readinessTest("release readiness retires generated pack content but retains its installer", () => {
  const tool = jobBlock(readiness, "semantic-pack-tool");
  assert.match(tool, /^    needs: \[preflight, notices\]$/mu);
  assert.match(
    tool,
    /cargo zigbuild --locked --release --features release-tooling[\s\S]*-p brokk-bifrost-semantic-packs --bin bifrost-semantic-pack/u,
  );
  assert.match(tool, /sha256sum bifrost-semantic-pack > bifrost-semantic-pack\.sha256/u);

  for (const retiredJob of [
    "semantic-pack-jvm",
    "semantic-pack-python",
    "semantic-pack-typescript",
    "semantic-pack-rust",
    "semantic-pack-bundle",
  ]) {
    assert.doesNotMatch(readiness, new RegExp("^  " + retiredJob + ":", "mu"));
  }
  assert.doesNotMatch(readiness, /build-pinned-(?:jvm|python|typescript|rust)-semantic-packs\.sh/u);
  assert.doesNotMatch(readiness, /semantic-pack-source-cache|bifrost-semantic-packs-/u);

  const qualification = jobBlock(readiness, "qualification");
  assert.match(qualification, /^      - semantic-pack-tool$/mu);
  assert.doesNotMatch(qualification, /semantic-pack-bundle/u);
  assert.match(qualification, /pattern: '!release-qualification-\*'/u);
  assert.match(
    qualification,
    /rm -f qualification-bundle\/bifrost-semantic-pack qualification-bundle\/bifrost-semantic-pack\.sha256/u,
  );
  assert.doesNotMatch(qualification, /rm -f[^\n]*x86_64-unknown-linux-gnu/u);

  for (const retainedJob of [
    "build-linux-x86-64",
    "build",
    "agent-plugin-smoke",
    "policy-scan-smoke",
    "qualification",
  ]) {
    assert.match(readiness, new RegExp("^  " + retainedJob + ":", "mu"));
  }
});

readinessTest("release-promoted semantic-pack installer is target-qualified Linux", () => {
  const tool = jobBlock(readiness, "semantic-pack-tool");
  const installerName = "bifrost-semantic-pack-${RELEASE_TAG}-x86_64-unknown-linux-gnu";
  assert.match(tool, /^      - name: Stage exact semantic-pack tool$/mu);
  assert.match(tool, /RELEASE_TAG: \$\{\{ needs\.preflight\.outputs\.tag \}\}$/mu);
  assert.ok(
    tool.includes(`installer_name="${installerName}"`),
    "semantic-pack installer must carry the release tag and GNU/Linux target",
  );
  assert.ok(
    tool.includes(`sha256sum "\${installer_name}.tar.gz" > "\${installer_name}.tar.gz.sha256"`),
    "semantic-pack installer must have a matching checksum sidecar",
  );
  assert.match(tool, /cargo zigbuild[\s\S]*x86_64-unknown-linux-gnu\.2\.28/u);
  assert.match(tool, /verify-linux-release-elf\.sh[\s\S]*x86_64-unknown-linux-gnu/u);
  assert.match(tool, /THIRD_PARTY_LICENSES\.html/u);
  assert.match(tool, /SUPPLEMENTAL_THIRD_PARTY_NOTICES\.txt/u);

  const qualification = jobBlock(readiness, "qualification");
  assert.match(
    qualification,
    /bash scripts\/public\/check-qualification-inventory\.sh qualification-bundle/u,
  );

  const releaseJob = jobBlock(release, "release");
  const assetSelection = stepBlocks(releaseJob).find((step) =>
    /Select exact qualified GitHub assets/u.test(step),
  );
  assert.ok(assetSelection, "expected release asset selection step");
  assert.match(
    assetSelection,
    /\^bifrost-semantic-pack-v\.\*-x86_64-unknown-linux-gnu\\\\\.tar\\\\\.gz\(\\\\\.sha256\)\?\$/u,
  );
  assert.doesNotMatch(assetSelection, /bifrost-semantic-packs-/u);
});

test("promotion is byte-only and does not rebuild, package, or repack", () => {
  for (const workflow of [release, cratePublisher]) {
    for (const forbidden of [
      /^\s*(?:cargo\s+(?:build|package|publish|install)|maturin\s+(?:build|publish)|npm\s+pack|(?:npx\s+)?(?:vsce|ovsx)\s+package)\b/mu,
      /build-pinned-jvm-semantic-packs\.sh/u,
      /prepare-uv-cli-package\.mjs/u,
      /cargo package/u,
    ]) {
      assert.doesNotMatch(workflow, forbidden);
    }
  }
  assert.match(release, /(?:qualified|qualification|bundle)/iu);
  assert.match(release, /(?:sha256sum|sha256)/iu);
});

test("qualified crates use the exact crates.io archive publisher", () => {
  const combined = `${release}\n${cratePublisher}\n${qualifiedCratePublisher}`;
  assert.match(combined, /scripts\/public\/publish-qualified-crate\.mjs/u);
  assert.match(combined, /metadata_path/u);
  assert.match(combined, /\.metadata\.json/u);
  assert.match(combined, /--expected-sha256/u);
  assert.match(combined, /\/api\/v1\/crates\/new/u);
  assert.match(combined, /Authorization|TOKEN/u);
  assert.doesNotMatch(cratePublisher, /^\s*cargo\s+(?:package|publish)\b/mu);
  assert.doesNotMatch(release, /^\s*cargo\s+(?:package|publish)\b/mu);
});

test("publisher dependency order and protected identities remain explicit", () => {
  const publisherNames = [
    ...release.matchAll(/^  ((?:publish|attach|release)(?:-[a-z0-9-]+)?):\n/gmu),
  ].map((match) => match[1]).filter((name) => !["release-context", "release-summary"].includes(name));
  assert.ok(publisherNames.length >= 3, "expected multiple promotion publishers");
  for (const name of publisherNames) {
    const publisher = jobBlock(release, name);
    assert.match(publisher, /needs:[\s\S]{0,300}(?:qualification|verify)/iu, `${name} must wait for qualification verification`);
  }
  for (const name of ["publish-wheels"]) {
    assert.match(jobBlock(release, name), /environment:\s*(?:release|npm-publish)/u, `${name} must retain a protected environment`);
  }
  const languageCrates = ["cpp", "csharp", "go", "js-ts", "jvm", "php", "python", "ruby", "rust"];
  for (const language of languageCrates) {
    assert.match(
      jobBlock(release, `publish-crate-${language}`),
      /^    needs: \[release-context, promote-qualification, publish-crate-core\]$/mu,
    );
  }
  assert.match(jobBlock(release, "publish-crate-facade"), /needs: \[[^\]]*publish-crate-store/u);
  assert.match(jobBlock(release, "publish-crate-resolution-api"), /needs: \[[^\]]*publish-crate-store-api/u);
  assert.match(jobBlock(release, "publish-crate-resolution"), /needs: \[[^\]]*publish-crate-resolution-api/u);
  const analysisBlock = jobBlock(release, "publish-crate-analysis");
  const analysisNeeds = analysisBlock.match(/^    needs: \[([^\]]*)\]$/mu);
  assert.ok(analysisNeeds, "analysis crate must declare a dependency list");
  const analysisDependencies = new Set(analysisNeeds[1].split(",").map((dependency) => dependency.trim()));
  for (const dependency of [
    "release-context",
    "promote-qualification",
    "publish-crate-core",
    "publish-crate-resolution-api",
    "publish-crate-resolution",
    "publish-crate-store",
    ...languageCrates.map((language) => `publish-crate-${language}`),
  ]) {
    assert.equal(analysisDependencies.has(dependency), true, `analysis crate must wait for ${dependency}`);
  }
  const implementations = [
    { name: "jvm-analysis", consumers: ["language-registry", "semantic-packs", "rql"] },
    { name: "rust-analysis", consumers: ["language-registry", "rql", "semantic-packs", "policy"] },
    { name: "go-analysis", consumers: ["language-registry", "rql", "semantic-packs"] },
    { name: "csharp-analysis", consumers: ["language-registry", "semantic-packs", "rql"] },
    { name: "php-analysis", consumers: ["language-registry", "rql", "semantic-packs"] },
    { name: "cpp-analysis", consumers: ["language-registry", "rql"] },
    { name: "python-analysis", consumers: ["language-registry", "semantic-packs", "rql"] },
    { name: "js-ts-analysis", consumers: ["language-registry", "semantic-packs", "rql"] },
    { name: "ruby-analysis", consumers: ["language-registry", "semantic-packs", "rql"] },
  ];
  for (const sibling of implementations.map(({ name }) => name)) {
    assert.match(
      jobBlock(release, `publish-crate-${sibling}`),
      /^    needs: \[release-context, promote-qualification, publish-crate-analysis\]$/mu,
    );
  }
  assert.match(
    jobBlock(release, "publish-crate-rql-api"),
    /^    needs: \[release-context, promote-qualification, publish-crate-core, publish-crate-analysis, publish-crate-flow-api, publish-crate-flow-lib\]$/mu,
  );
  assert.match(
    jobBlock(release, "publish-crate-flow-api"),
    /^    needs: \[release-context, promote-qualification, publish-crate-core, publish-crate-analysis\]$/mu,
  );
  assert.match(
    jobBlock(release, "publish-crate-tools"),
    /^    needs: \[publish-crate-store, publish-crate-language-registry, release-context, promote-qualification, publish-crate-analysis\]$/mu,
  );
  assert.match(
    jobBlock(release, "publish-crate-flow-lib"),
    /^    needs: \[release-context, promote-qualification, publish-crate-core, publish-crate-analysis, publish-crate-flow-api\]$/mu,
  );
  assert.match(
    jobBlock(release, "publish-crate-flow"),
    /^    needs: \[publish-crate-language-registry, release-context, promote-qualification, publish-crate-analysis, publish-crate-flow-api, publish-crate-flow-lib\]$/mu,
  );
  for (const [consumer, base] of [
    ["language-registry", []],
    ["semantic-packs", ["publish-crate-store", "publish-crate-language-registry", "publish-crate-policy", "publish-crate-flow", "publish-crate-tools"]],
    ["rql", ["publish-crate-language-registry", "publish-crate-rql-api", "publish-crate-flow-api", "publish-crate-flow-lib", "publish-crate-flow", "publish-crate-tools"]],
  ]) {
    const expected = ["release-context", "promote-qualification", ...base,
      ...implementations.filter(({ consumers }) => consumers.includes(consumer))
        .map(({ name }) => `publish-crate-${name}`)];
    const needs = jobBlock(release, `publish-crate-${consumer}`).match(/^    needs: \[([^\]]*)\]$/mu);
    assert.ok(needs, `${consumer} must declare its publication dependencies`);
    assert.deepEqual(needs[1].split(",").map((name) => name.trim()).sort(), expected.sort());
  }
  assert.match(
    jobBlock(release, "publish-crate-policy-api"),
    /^    needs: \[release-context, promote-qualification, publish-crate-core, publish-crate-analysis, publish-crate-flow-api, publish-crate-flow-lib, publish-crate-rql-api\]$/mu,
  );
  assert.match(
    jobBlock(release, "publish-crate-policy"),
    /^    needs: \[publish-crate-language-registry, release-context, promote-qualification, publish-crate-policy-api, publish-crate-flow-api, publish-crate-flow-lib, publish-crate-flow, publish-crate-rql-api, publish-crate-rql, publish-crate-tools, publish-crate-rust-analysis\]$/mu,
  );
  assert.match(
    jobBlock(release, "publish-crate-runtime"),
    /^    needs: \[publish-crate-language-registry, release-context, promote-qualification, publish-crate-policy\]$/mu,
  );
  assert.match(
    jobBlock(release, "publish-crate-mcp"),
    /^    needs: \[publish-crate-language-registry, release-context, promote-qualification, publish-crate-runtime, publish-crate-tools\]$/mu,
  );
  assert.doesNotMatch(
    release,
    /^  publish-crate-lsp:\n/mu,
    "removed LSP crate must not have a release publisher",
  );
  assert.match(
    jobBlock(release, "publish-crate-facade"),
    /^    needs: \[publish-crate-store, publish-crate-language-registry, release-context, promote-qualification, publish-crate-mcp, publish-crate-semantic-packs, publish-crate-tools, publish-crate-rust-analysis, publish-crate-jvm-analysis\]$/mu,
  );
  assert.match(cratePublisher, /^      id-token:\s*write$/mu);
  assert.match(cratePublisher, /crates-io-auth-action/u);
  assert.match(release, /id-token:\s*write/u);
  assert.match(release, /publish-crate-(?:analysis|runtime|facade)/u);
});

test("qualified bytes publish directly to PyPI, npm, and GitHub", () => {
  assert.match(release, /gh-action-pypi-publish/u);
  assert.match(release, /gh\s+workflow\s+run\s+publish-npm\.yml/u);
  assert.match(publishNpm, /npm\s+run\s+publish-release/u);
  assert.match(release, /(?:gh\s+release\s+upload|action-gh-release|upload-release-asset)/u);
  assert.match(release, /(?:qualified|qualification|bundle)/iu);
  for (const forbidden of [/--clobber/u, /--overwrite/u, /overwrite_files:\s*true/u]) {
    assert.doesNotMatch(release, forbidden);
  }
});

test("post-release smoke is invoked separately with the exact release tag", () => {
  assert.match(release, /post-release-smoke\.yml/u);
  assert.match(release, /(?:workflow_call|workflow_dispatch|gh\s+workflow\s+run)/u);
  assert.match(release, /post-release-smoke\.yml[\s\S]{0,300}needs\.release-context\.outputs\.tag/isu);
  assert.match(jobBlock(release, "post-release-smoke"), /^    needs: \[[^\]]*release-context/mu);
  assert.match(postReleaseSmoke, /^  workflow_dispatch:/mu);
  assert.match(postReleaseSmoke, /^  workflow_call:/mu);
  assert.match(postReleaseSmoke, /tools\/list/u);
  assert.match(postReleaseSmoke, /tools\/call/u);
});

test("agent plugin validation remains in post-release smoke and release assets are immutable", () => {
  assert.match(postReleaseSmoke, /scripts\/public\/smoke-agent-plugin-release\.mjs/u);
  assert.match(postReleaseSmoke, /list_policies/u);
  assert.match(release, /(?:overwrite_files:\s*false|--clobber is not|refuse.*overwrite)/isu);
  assert.match(agentPluginSmoke, /path\.join\(pluginRoot, "plugin\.json"\)/u);
  assert.match(agentPluginSmoke, /path\.join\(pluginRoot, "mcp\.json"\)/u);
  assert.match(agentPluginSmoke, /const command = path\.resolve\(pluginRoot, server\.command\)/u);
  assert.match(agentPluginSmoke, /server\.args, \["--mcp", "symbol\|extended"\]/u);
  for (const tool of ["search_symbols", "list_policies", "run_policy"]) {
    assert.ok(agentPluginSmoke.includes(`tool.name === "${tool}"`));
  }
  assert.doesNotMatch(agentPluginSmoke, /policies\?\.length,\s*\d+/u);
  // The engine ships no product rules, so the smoke applies the empty-core
  // contract for every staged version instead of gating on an exact version
  // string (#5470).
  assert.match(agentPluginSmoke, /assert\.deepEqual\(packs, \[\]/u);
  assert.match(agentPluginSmoke, /policy_files: \["host-smoke\.rqlp"\]/u);
  assert.match(agentPluginSmoke, /bifrost\.correctness\.dynamic-evaluation/u);
  assert.doesNotMatch(agentPluginSmoke, /coreWithoutRules/u);
  assert.match(contributing, /scripts\/public\/smoke-agent-plugin-release\.mjs/u);
});

test("promotion and recovery are immutable and never write source", () => {
  assert.match(release, /^concurrency:[\s\S]{0,160}?cancel-in-progress:\s*false/mu);
  assert.match(release, /retry.*same|different checksum|never overwritten/isu);
  assert.match(release, /qualification_run_id/iu);
  for (const forbidden of [
    /^\s*git\s+(?:add|commit|push|tag)\b/mu,
    /contents:\s*write[\s\S]{0,500}?git\s+(?:add|commit|push|tag)\b/iu,
    /overwrite_files:\s*true/iu,
    /\b--(?:clobber|overwrite)\b/iu,
  ]) {
    assert.doesNotMatch(release, forbidden);
  }
});

test("publishers preserve their platform, environment, and OIDC protections", () => {
  assert.match(cratePublisher, /^    environment: release$/mu);
  assert.match(cratePublisher, /^      id-token: write$/mu);
  assert.match(cratePublisher, /crates-io-auth-action/u);
  assert.match(release, /gh-action-pypi-publish/u);
  assert.match(release, /id-token:\s*write/u);
  assert.match(release, /environment:\s*release/u);

  const npmDispatch = jobBlock(release, "publish-npm");
  assert.match(npmDispatch, /^      actions:\s*write$/mu);
  assert.doesNotMatch(npmDispatch, /^    environment:/mu);
  assert.doesNotMatch(npmDispatch, /^      id-token:\s*write$/mu);
  assert.match(publishNpm, /^    environment:\s*npm-publish$/mu);
  assert.match(publishNpm, /^      id-token:\s*write$/mu);
  assert.match(publishNpm, /^          node-version:\s*24$/mu);
  assert.doesNotMatch(
    publishNpm,
    /^          registry-url:/mu,
    "trusted npm publishing must not create a classic token entry in .npmrc",
  );
  assert.match(publishNpm, /npm install --global npm@11\.19\.0/u);
  assert.match(publishNpm, /NODE_AUTH_TOKEN:\s*""/u);
  assert.match(publishNpm, /NPM_CONFIG_PROVENANCE:\s*"true"/u);
  assert.match(publishNpm, /name: Inspect npm trusted-publishing OIDC claims/u);
  assert.match(publishNpm, /audience=npm:registry\.npmjs\.org/u);
  for (const claim of [
    "repository",
    "repository_owner",
    "workflow",
    "job_workflow_ref",
    "ref",
    "environment",
    "sub",
  ]) {
    assert.match(publishNpm, new RegExp(`\\\"${claim}\\\"`));
  }
  assert.match(publishNpm, /NPM_CONFIG_LOGLEVEL:\s*"verbose"/u);
  assert.match(publishNpm, /test -n "\$\{ACTIONS_ID_TOKEN_REQUEST_URL:-\}"/u);
  assert.match(publishNpm, /test -n "\$\{ACTIONS_ID_TOKEN_REQUEST_TOKEN:-\}"/u);
  assert.match(publishNpm, /unset NODE_AUTH_TOKEN/u);
  assert.match(publishNpm, /test -z "\$\{NODE_AUTH_TOKEN\+x\}"/u);
  assert.match(publishNpm, /verify-qualified-release\.mjs\s+verify/u);
  assert.match(publishNpm, /--manifest-sha256/u);
  assert.match(publishNpm, /actions\/download-artifact@[0-9a-f]{40}/u);
  assert.match(publishNpm, /--dist "\$RUNNER_TEMP\/npm-qualified"/u);
  assert.match(publishNpm, /brokkai-dsh-plugin-bifrost-/u);
  // The root package, one package per platform, and the DSH bundle.
  assert.match(
    publishNpm,
    new RegExp(`test "\\$\\{#files\\[@\\]\\}" -eq ${NPM_PLATFORMS.length + 2}\\n`, "u"),
  );
  assert.doesNotMatch(publishNpm, /^\s*npm\s+pack\b/mu);
});

test("npm dispatch is deterministically correlated with its child run", () => {
  const npmDispatch = jobBlock(release, "publish-npm");
  assert.match(
    npmDispatch,
    /^      DISPATCH_NONCE: \$\{\{ github\.run_id \}\}-\$\{\{ github\.run_attempt \}\}$/mu,
  );
  assert.match(
    npmDispatch,
    /gh workflow run publish-npm\.yml[\s\\]+--repo "\$GITHUB_REPOSITORY"/u,
    "the dispatch job has no checkout, so gh must target the release repository explicitly",
  );
  assert.match(
    npmDispatch,
    /gh workflow run publish-npm\.yml[\s\S]{0,160}--ref master/u,
    "release recovery must execute the fixed npm workflow from public master",
  );
  assert.doesNotMatch(npmDispatch, /actions\/checkout/u);
  assert.match(npmDispatch, /--field dispatch_nonce="\$DISPATCH_NONCE"/u);
  assert.match(npmDispatch, /expected_title="Publish npm \$\{RELEASE_TAG\} \[\$\{DISPATCH_NONCE\}\]"/u);
  assert.match(npmDispatch, /gh run list[\s\S]{0,300}--workflow publish-npm\.yml/isu);
  assert.match(npmDispatch, /--event workflow_dispatch --branch master/u);
  assert.match(npmDispatch, /\.displayTitle == \$title/u);
  assert.doesNotMatch(npmDispatch, /\.headSha == \$commit/u);
  assert.match(
    publishNpm,
    /^run-name: Publish npm \$\{\{ inputs\.release_tag \}\} \[\$\{\{ inputs\.dispatch_nonce \}\}\]$/mu,
  );
  assert.match(publishNpm, /dispatch_nonce:/u);
});

test("an always-run summary names targets and safe retry guidance", () => {
  const summary = jobBlock(release, "release-summary");
  assert.match(release, /^  release-summary:/mu);
  assert.match(summary, /^    if: \$\{\{ always\(\) \}\}$/mu);
  assert.match(summary, /qualification/iu);
  assert.match(summary, /crates\.io|PyPI|npm/iu);
  assert.match(summary, /retry.*same|different checksum|qualification/isu);
  for (const target of [
    "crates.io",
    "PyPI",
    "GitHub",
  ]) {
    assert.ok(release.includes(target));
  }
});

test("the summary separates the qualified source from the mutable workflow source", () => {
  const summary = jobBlock(release, "release-summary");
  assert.match(summary, /Qualified release source \(immutable\)/u);
  assert.match(summary, /Mutable workflow definition source/u);
  assert.match(summary, /QUALIFICATION_RUN_ID: \$\{\{ needs\.promote-qualification\.outputs\.run_id \}\}/u);
  assert.match(
    summary,
    /QUALIFICATION_ARTIFACT_DIGEST: \$\{\{ needs\.promote-qualification\.outputs\.artifact_digest \}\}/u,
  );
  assert.match(
    summary,
    /QUALIFICATION_MANIFEST_SHA256: \$\{\{ needs\.promote-qualification\.outputs\.manifest_sha256 \}\}/u,
  );
  assert.match(summary, /WORKFLOW_SOURCE_SHA: \$\{\{ github\.workflow_sha \}\}/u);
  assert.match(summary, /NPM_CHILD_RUN_ID: \$\{\{ needs\.publish-npm\.outputs\.child_run_id \}\}/u);
  assert.match(
    summary,
    /must never change the qualified section/u,
    "the summary states that recovery may move only the mutable workflow source",
  );
  const npmDispatch = jobBlock(release, "publish-npm");
  assert.match(npmDispatch, /^      child_run_id: \$\{\{ steps\.dispatch\.outputs\.run_id \}\}$/mu);
  assert.match(publishNpm, /npm publication provenance/u);
  assert.match(publishNpm, /WORKFLOW_SOURCE_SHA: \$\{\{ github\.workflow_sha \}\}/u);
});

readinessTest("release readiness is manually dispatched for an exact public commit", () => {
  assert.match(readiness, /^  workflow_dispatch:\n/mu);
  assert.match(readiness, /public[_-]commit:/iu);
  assert.match(readiness, /public[_-]commit:[\s\S]{0,500}?required:\s*true[\s\S]{0,500}?type:\s*string/iu);
  assert.match(
    readiness,
    /if:\s*\$\{\{[^\n]*github\.repository\s*==\s*['"]BrokkAi\/bifrost['"][^\n]*github\.event\.repository\.private\s*==\s*false/iu,
  );
});

readinessTest("release readiness is read-only and contains no publishing boundary", () => {
  assert.match(readiness, /^\s+contents:\s*read\s*$/mu);
  assert.match(readiness, /^\s+actions:\s*read\s*$/mu);
  for (const forbidden of [
    /^\s+(?:contents|packages):\s*write\s*$/mu,
    /\bsecrets\./iu,
    /^\s*environment:\s*(?:release|npm-publish)\s*$/mu,
    /\bgit\s+tag\b/iu,
    /\bgh\s+release\b/iu,
    /\bgit\s+push\b/iu,
    /\bnpm\s+publish\b/iu,
    /\bcargo\s+publish\b/iu,
    /\bmaturin\s+publish\b/iu,
    /\btwine\s+upload\b/iu,
    /\b(?:vsce|ovsx)\s+publish\b/iu,
    /pypa\/gh-action-pypi-publish/iu,
  ]) {
    assert.doesNotMatch(readiness, forbidden);
  }
});

readinessTest("x86 macOS wheels cross-compile on Apple silicon and smoke the x86_64 artifact", () => {
  assert.doesNotMatch(readiness, /macos-15-intel/u);
  for (const jobName of ["python-wheels", "uv-wheels"]) {
    const job = jobBlock(readiness, jobName);
    assert.match(
      job,
      /- target: x86_64-apple-darwin\n            runner: macos-latest\n            kind: macos\n            python_architecture: x64\n/u,
      `${jobName} must build x86_64-apple-darwin on arm64 and smoke it with an x64 Python`,
    );
    const setup = stepBlocks(job).find((step) => step.includes("actions/setup-python@"));
    assert.match(setup, /architecture: \$\{\{ matrix\.python_architecture \}\}/u);
  }
  const uv = jobBlock(readiness, "uv-wheels");
  const steps = stepBlocks(uv);
  const archCheck = steps.findIndex((step) => step.startsWith("      - name: Verify packaged macOS CLI architecture"));
  assert.ok(archCheck > 0, "uv-wheels must check the packaged macOS binary architecture");
  assert.match(steps[archCheck], /lipo -archs/u);
  assert.ok(archCheck < steps.findIndex((step) => step.startsWith("      - name: Upload exact uv CLI wheel")));
  assert.match(uv, /target: x86_64-apple-darwin[\s\S]{0,200}?macho_arch: x86_64\n/u);
  assert.match(uv, /target: aarch64-apple-darwin[\s\S]{0,120}?macho_arch: arm64\n/u);
});

readinessTest("release readiness starts every binary and wheel target without an artificial matrix queue", () => {
  const caps = [...readiness.matchAll(/^\s+max-parallel:\s*(\d+)\s*$/gmu)].map((match) => Number(match[1]));
  assert.deepEqual(caps, [5, 5, 5]);
});

readinessTest("release readiness reuses compatibility-keyed Cargo state across candidates", () => {
  assert.doesNotMatch(readiness, /shared-key:.*needs\.preflight\.outputs\.commit/u);
  for (const key of [
    "release-readiness-notices",
    "release-readiness-crate-package",
    "release-readiness-semantic-pack-tool",
    "release-readiness-build-x86_64-unknown-linux-gnu",
    "release-readiness-build-${{ matrix.target }}",
    "release-readiness-python-${{ matrix.target }}",
    "release-readiness-uv-${{ matrix.target }}",
  ]) {
    assert.ok(readiness.includes(`shared-key: ${key}`), `missing compatibility cache ${key}`);
  }

  for (const jobName of [
    "notices",
    "crate-package",
    "semantic-pack-tool",
    "build-linux-x86-64",
    "build",
    "python-wheels",
    "uv-wheels",
  ]) {
    const job = jobBlock(readiness, jobName);
    assert.match(
      job,
      /ref: \$\{\{ needs\.preflight\.outputs\.commit \}\}/u,
      `${jobName} must retain the exact public checkout`,
    );
    assert.match(
      job,
      /cache-workspace-crates: false/u,
      `${jobName} must not restore prior-candidate workspace crates`,
    );
  }
});

const compressCliWheel =
  "python scripts/public/compress-python-wheel.py packaging/bifrost-cli/wheelhouse packaging/bifrost-cli/dist/*.whl";

// The raw binary deflates to about 95 MB against PyPI's 100 MiB limit (#8288),
// so every later step must read the compressed wheel. On Linux, maturin-action
// leaves packaging/bifrost-cli/dist owned by root (its chown ignores
// working-directory), so the compressed wheel goes to a runner-owned wheelhouse.
function assertCompressedCliWheelConsumed(job, build, upload) {
  const compress = job.indexOf(compressCliWheel);
  assert.ok(compress > job.indexOf(build), "compress after maturin builds the wheel");
  const after = job.slice(compress + compressCliWheel.length);
  assert.ok(!after.includes("packaging/bifrost-cli/dist"), "no step after compression reads maturin's uncompressed wheel");
  assert.ok(after.indexOf(upload) < after.indexOf("path: packaging/bifrost-cli/wheelhouse/*.whl"), "upload the compressed wheel");
  return after;
}

test("the uv CLI wheel build uploads the compressed wheel", () => {
  assertCompressedCliWheelConsumed(jobBlock(wheelBuilder, "build-cli"), "name: Build uv CLI wheel", "name: Upload uv CLI wheel artifact");
});

readinessTest("the uv CLI wheel is compressed before it is smoked and uploaded", () => {
  const after = assertCompressedCliWheelConsumed(
    jobBlock(readiness, "uv-wheels"),
    "name: Build uv CLI wheel",
    "name: Upload exact uv CLI wheel",
  );
  assert.ok(after.includes("--wheel-directory packaging/bifrost-cli/wheelhouse --kind cli"), "smoke the compressed wheel");
  assert.match(after, /lipo -archs "\$unpacked\/bifrost"/u, "check the decompressed binary's architecture");
});

const compressClientWheel =
  "python scripts/public/compress-python-wheel.py dist dist/brokk_bifrost_searchtools-*.whl";

// The extension module deflates to 85-94 MB against PyPI's 100 MiB limit
// (#8288). The wheel is rewritten in place, after maturin builds it and before
// anything smokes or uploads it.
function assertClientWheelCompressed(job, build, consumer) {
  const compress = job.indexOf(compressClientWheel);
  assert.ok(compress > job.indexOf(build), "compress after maturin builds the wheel");
  assert.ok(compress < job.indexOf(consumer), `compress before ${consumer}`);
}

test("the searchtools wheel build uploads the compressed wheel", () => {
  assertClientWheelCompressed(jobBlock(wheelBuilder, "build"), "name: Build wheels", "name: Upload wheel artifact");
});

readinessTest("the searchtools wheel is compressed before it is smoked and uploaded", () => {
  assertClientWheelCompressed(
    jobBlock(readiness, "python-wheels"),
    "name: Build Python wheel",
    "--wheel-directory dist --kind client",
  );
});

readinessTest("release wheels compress at deflate level 9 for PyPI headroom", () => {
  // The CLI and searchtools wheels sit within 10% of PyPI's 100 MiB limit (#8288).
  for (const jobName of ["python-wheels", "uv-wheels"]) {
    assert.match(
      jobBlock(readiness, jobName),
      /args: --release --locked --out dist --compression-method deflated --compression-level 9\n/u,
      `${jobName} must build its wheel at deflate level 9`,
    );
  }
});

readinessTest("release binaries use the restricted larger-runner pools", () => {
  const build = jobBlock(readiness, "build");
  assert.match(
    build,
    /target: universal-apple-darwin[\s\S]{0,160}?runner: bifrost-macos-arm64-5core/u,
  );
  // The npm packages carry one macOS slice each (#8288), staged beside the universal archive.
  assert.match(
    build,
    /for slice in x86_64-apple-darwin:x86_64 aarch64-apple-darwin:arm64; do[\s\S]*?lipo -archs[\s\S]*?stage-unix-release-archive\.sh "target\/\$\{target\}\/release\/\$\{BIN_NAME\}" "\$target"/u,
  );
  for (const target of ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"]) {
    assert.match(
      build,
      new RegExp(`target: ${target}[\\s\\S]{0,160}?runner: bifrost-release-windows-x64-8core`, "u"),
    );
  }
});

readinessTest("release readiness gives the Linux x86 binary an independent critical path", () => {
  const linuxBuild = jobBlock(readiness, "build-linux-x86-64");
  assert.match(linuxBuild, /^    name: build binary \(x86_64-unknown-linux-gnu\)$/mu);
  assert.match(linuxBuild, /^    runs-on: ubuntu-latest$/mu);
  assert.match(linuxBuild, /name: bifrost-x86_64-unknown-linux-gnu/u);
  assert.doesNotMatch(jobBlock(readiness, "build"), /target: x86_64-unknown-linux-gnu/u);

  const policySmoke = jobBlock(readiness, "policy-scan-smoke");
  assert.match(policySmoke, /^    needs: \[preflight, semantic-pack-tool, build-linux-x86-64\]$/mu);
  assert.match(policySmoke, /accept-offline-semantic-pack-install\.sh/u);
  assert.doesNotMatch(policySmoke, /pack-engine-profile/u);
  assert.match(policySmoke, /STAGED_BIFROST" prepare-open-packs/u);
  assert.match(policySmoke, /--cache-dir "\$\{RUNNER_TEMP\}\/open-packs-cache"/u);
  assert.match(policySmoke, /actions\/cache\/restore@/u);
  assert.match(policySmoke, /actions\/cache\/save@/u);
  assert.match(policySmoke, /steps\.open-packs\.outputs\.receipt_sha256/u);
  assert.match(policySmoke, /Upload typed policy smoke status and pack selection receipt/u);
  assert.match(offlinePackAcceptance, /docker run --rm --network none/u);
  assert.match(offlinePackAcceptance, /BIFROST_SEMANTIC_PACK_DOWNLOAD=off/u);
  assert.match(offlinePackAcceptance, /BIFROST_OPEN_SEMANTIC_PACK_BUNDLE/u);
  assert.match(offlinePackAcceptance, /BIFROST_OPEN_POLICY_PACK_ROOT/u);
  assert.match(offlinePackAcceptance, /BIFROST_SEMANTIC_PACK_CACHE_ROOT/u);
  assert.match(offlinePackAcceptance, /open-packs-receipt\.json/u);
  // The acceptance step passes the roots and receipt that the staged binary's
  // prepare-open-packs selected; the script must take exactly that many
  // arguments, or the step fails at its usage check. Commit 0dc456c380
  // changed only the workflow side, and nothing noticed because the step
  // was skipped for v0.13.x.
  const acceptanceStep = stepBlocks(policySmoke).find((step) =>
    step.includes("accept-offline-semantic-pack-install.sh"));
  assert.ok(acceptanceStep, "expected the offline policy acceptance step");
  const passed = acceptanceStep.slice(acceptanceStep.indexOf("accept-offline-semantic-pack-install.sh"))
    .split("\n").slice(1).filter((line) => /^\s+"\$/u.test(line)).length;
  const declared = Number(offlinePackAcceptance.match(/if \[\[ \$# -ne (\d+) \]\]/u)?.[1]);
  assert.equal(passed, declared, "readiness passes the acceptance script the arguments it declares");
  assert.match(offlinePackAcceptance, /\[\[ -f "\$bundle\/index\.json" \]\]/u);
  assert.match(offlinePackAcceptance, /mounted_java_home=/u);
  assert.match(offlinePackAcceptance, /missing-JAVA_HOME acceptance unexpectedly selected/u);
  assert.match(offlinePackAcceptance, /\[\[ "\$label" == "missing" \|\| "\$label" == "positive" \]\]/u);
  assert.match(offlinePackAcceptance, /positiveStatus === 0/u);
  assert.match(offlinePackAcceptance, /reasons\[0\] === "partial_discovery"/u);
  assert.match(offlinePackAcceptance, /call_binding_dispatch_partial/u);
  assert.match(offlinePackAcceptance, /UnsupportedExpression/u);
  assert.match(offlinePackAcceptance, /verdict = "unreliable"/u);
  assert.match(policySmoke, /Upload typed policy smoke status/u);
  assert.match(policySmoke, /policy-smoke-status-\$\{\{ needs\.preflight\.outputs\.commit \}\}/u);
  assert.doesNotMatch(policySmoke, /continue-on-error/u);
  assert.doesNotMatch(policySmoke, /^    needs: \[preflight, build,/mu);

  for (const job of ["agent-plugin-package", "pi-package", "npm-package"]) {
    assert.match(
      jobBlock(readiness, job),
      /^    needs: \[preflight, build-linux-x86-64, build(?:, agent-plugin-package)?\]$/mu,
      `${job} must wait for the complete binary artifact set`,
    );
  }
});

readinessTest("release readiness separates pinned GNU builds from portable binary builds", () => {
  const linuxBuild = jobBlock(readiness, "build-linux-x86-64");
  const build = jobBlock(readiness, "build");
  const binaryBuild = build.match(
    /^      - name: Build binary\n[\s\S]*?(?=^      - name: Build GNU\/Linux binary)/mu,
  )?.[0];
  assert.ok(binaryBuild, "expected the cross-platform binary build step");
  assert.match(binaryBuild, /^        shell: bash$/mu);
  assert.match(binaryBuild, /run: cargo build --release --locked --bin "\$BIN_NAME"/u);

  for (const gnuJob of [linuxBuild, build]) {
    assert.match(gnuJob, /install-pinned-release-tool\.sh cargo-zigbuild[^\n]* 0\.23\.3/u);
    assert.match(gnuJob, /install-pinned-release-tool\.sh ziglang[^\n]* 0\.15\.2/u);
    assert.match(gnuJob, /Cache pinned cargo-zigbuild/u);
    assert.match(gnuJob, /Cache pinned Zig/u);
    assert.match(gnuJob, /LIBZ_SYS_STATIC: '1'/u);
    assert.match(gnuJob, /cargo zigbuild --release --locked/u);
    const verifier = gnuJob.indexOf("bash scripts/public/verify-linux-release-elf.sh");
    const staging = gnuJob.indexOf("- name: Stage Unix archive");
    assert.ok(verifier >= 0 && verifier < staging, "ELF verification must precede archive staging");
  }

  const compatibilityVerifier = linuxBuild.indexOf(
    "node scripts/public/verify-engine-compatibility.mjs",
  );
  const linuxStaging = linuxBuild.indexOf("- name: Stage Unix archive");
  assert.ok(
    compatibilityVerifier >= 0 && compatibilityVerifier < linuxStaging,
    "the exact shipped binary must prove its MCP identity and legacy LSP diagnostic before archive staging",
  );
  assert.match(
    linuxBuild,
    /--engine-version "\$\{\{ needs\.preflight\.outputs\.version \}\}"/u,
  );

  const linkerSetup = build.match(
    /^      - name: Install pinned GNU\/Linux linker toolchain\n[\s\S]*?(?=^      - name: Set up Android NDK)/mu,
  )?.[0];
  assert.ok(linkerSetup, "expected the pinned GNU/Linux linker setup step");

  const gnuBuild = build.match(
    /^      - name: Build GNU\/Linux binary with glibc 2\.28 floor\n[\s\S]*?(?=^      - name: Verify GNU\/Linux ELF contract)/mu,
  )?.[0];
  assert.ok(gnuBuild, "expected the constrained GNU/Linux build step");
  assert.match(gnuBuild, /--target "\$\{\{ matrix\.target \}\}\.2\.28"/u);
  assert.doesNotMatch(build, /x86_64-unknown-linux-musl/u);
});

readinessTest("npm release packaging resolves assets from the workspace root", () => {
  const npmPackage = jobBlock(readiness, "npm-package");
  assert.match(npmPackage, /--assets "\$\{\{ github\.workspace \}\}\/release-assets"/u);
});

readinessTest("release readiness creates and verifies a retained commit/version qualification bundle", () => {
  assert.match(readiness, /upload-artifact@/u);
  assert.match(readiness, /release-qualification/iu);
  assert.match(readiness, /release-qualification\.json/u);
  assert.match(readiness, /node\s+scripts\/public\/release-qualification\.mjs\s+manifest/iu);
  assert.match(readiness, /node\s+scripts\/public\/release-qualification\.mjs\s+verify/iu);

  const retentionDays = [...readiness.matchAll(/retention-days:\s*(\d+)/gmu)].map((match) => Number(match[1]));
  assert.ok(retentionDays.length > 0, "expected qualification artifact retention");
  assert.ok(retentionDays.every((days) => days >= 14), `retention must be at least 14 days: ${retentionDays}`);

  const qualificationName = readiness.match(/^\s*name:\s*[^\n]*qualification[^\n]*$/imu)?.[0] ?? "";
  assert.match(qualificationName, /(?:commit|sha)/iu);
  assert.match(qualificationName, /version/iu);
});

readinessTest("requalification verifies the source bundle before relabeling it", () => {
  const requalify = jobBlock(readiness, "requalify");
  const steps = stepBlocks(requalify);
  const verifyIndex = steps.findIndex((step) => /release-qualification\.mjs verify/u.test(step));
  const removeManifestIndex = steps.findIndex((step) => /rm -f qualification-bundle\/release-qualification\.json/u.test(step));
  const regenerateManifestIndex = steps.findIndex((step) => /release-qualification\.mjs manifest/u.test(step));

  assert.notEqual(verifyIndex, -1, "expected source qualification verification in requalify job");
  assert.notEqual(removeManifestIndex, -1, "expected source manifest removal in requalify job");
  assert.notEqual(regenerateManifestIndex, -1, "expected source manifest regeneration in requalify job");
  assert.ok(verifyIndex < removeManifestIndex, "source verification must precede manifest removal");
  assert.ok(verifyIndex < regenerateManifestIndex, "source verification must precede manifest regeneration");

  const verifyStep = steps[verifyIndex];
  assert.match(verifyStep, /SOURCE_COMMIT: \$\{\{ steps\.source\.outputs\.source_commit \}\}/u);
  assert.match(verifyStep, /--repository "\$PUBLIC_REPOSITORY"/u);
  assert.match(verifyStep, /--commit "\$SOURCE_COMMIT"/u);
  assert.match(verifyStep, /--version "\$RELEASE_VERSION"/u);
  assert.match(verifyStep, /--run-id "\$SOURCE_RUN_ID"/u);
  assert.match(requalify, /SOURCE_RUN_ID: \$\{\{ inputs\.requalify_from_run \}\}/u);
});

readinessTest("release readiness records Codex and Claude list_policies prepublish smoke evidence", () => {
  const lines = readiness.toLowerCase().split(/\r?\n/u);
  assert.ok(lines.some((line) => line.includes("prepublish")), "expected prepublish smoke job");
  assert.ok(lines.some((line) => line.includes("smoke")), "expected smoke evidence");
  for (const adapter of ["codex", "claude"]) {
    const nearby = lines.some((line, index) => {
      if (!line.includes(adapter)) {
        return false;
      }
      return lines.slice(Math.max(0, index - 40), index + 41).some((candidate) => candidate.includes("list_policies"));
    });
    assert.ok(nearby, `expected ${adapter} MCP list_policies smoke evidence`);
  }
});
