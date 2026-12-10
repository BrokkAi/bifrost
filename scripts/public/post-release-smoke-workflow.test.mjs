import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import test from "node:test";

const workflow = readFileSync(
  new URL("../../.github/workflows/post-release-smoke.yml", import.meta.url),
  "utf8",
);

const CRATE_PACKAGES = execFileSync(
  "bash",
  ["-c", 'source "$1"; printf "%s\\n" "${RELEASE_CRATES[@]}"', "bash", fileURLToPath(new URL("../lib/release-crates.sh", import.meta.url))],
  { encoding: "utf8" },
).trim().split("\n");

const NPM_PACKAGES = [
  "@brokkai/bifrost",
  "@brokkai/bifrost-darwin-arm64",
  "@brokkai/bifrost-darwin-x64",
  "@brokkai/bifrost-linux-x64-gnu",
  "@brokkai/bifrost-linux-arm64-gnu",
  "@brokkai/bifrost-android-arm64",
  "@brokkai/bifrost-win32-x64",
  "@brokkai/bifrost-win32-arm64",
  "@brokkai/dsh-plugin-bifrost",
];

test("includes the semantic model crate in the release inventory", () => {
  assert.ok(CRATE_PACKAGES.includes("brokk-bifrost-semantic-model"));
});

test("is manually resumable and reusable after promotion with an exact tag", () => {
  assert.match(
    workflow,
    /^  workflow_dispatch:\n    inputs:\n      tag:\n        description:.*\n        required: true\n        type: string$/mu,
  );
  assert.match(
    workflow,
    /^  workflow_call:\n    inputs:\n      tag:\n        description:.*\n        required: true\n        type: string$/mu,
  );
  assert.doesNotMatch(workflow, /^  workflow_run:/mu);
  assert.ok(workflow.includes("RELEASE_TAG: ${{ inputs.tag }}"));
  assert.ok(workflow.includes("ref: ${{ inputs.tag }}"));
  assert.ok(
    workflow.includes(
      'node scripts/public/release-version.mjs check --tag "$RELEASE_TAG" --github-output "$GITHUB_OUTPUT"',
    ),
  );
  assert.doesNotMatch(workflow, /RELEASE_TAG.*=~/u);
  const checkout = workflow.indexOf("uses: actions/checkout@");
  const validator = workflow.indexOf("node scripts/public/release-version.mjs check");
  assert.ok(checkout >= 0 && checkout < validator, "validator must run after exact-tag checkout");
});

test("guards public read-only execution and contains no publication boundary", () => {
  assert.match(
    workflow,
    /github\.repository == 'BrokkAi\/bifrost' && github\.event\.repository\.private == false/u,
  );
  assert.match(workflow, /^permissions:\n  contents: read$/mu);
  for (const forbidden of [
    "contents: write",
    "packages: write",
    "id-token:",
    "secrets.",
    "environment: release",
    "actions/upload-artifact@",
    "actions/upload-release-asset@",
    "softprops/action-gh-release@",
    "gh release upload",
    "overwrite_files",
    "--overwrite",
    "npm publish",
    "cargo publish",
    "pypa/gh-action-pypi-publish",
    "vsce publish",
    "ovsx publish",
    "git push",
  ]) {
    assert.equal(workflow.includes(forbidden), false, `unexpected mutation: ${forbidden}`);
  }
});

test("pins every external action to one full lowercase commit", () => {
  const actionLines = workflow
    .split(/\r?\n/u)
    .filter((line) => /\buses:\s*/u.test(line));
  assert.ok(actionLines.length > 0);
  for (const line of actionLines) {
    assert.match(
      line,
      /\buses:\s*(?!\.\/)[^\s@]+@[0-9a-f]{40}\s+#\s*\S+$/u,
      `unpinned action: ${line}`,
    );
  }
});

test("checks every GitHub asset and published SHA-256 sidecar", () => {
  assert.match(
    workflow,
    /api\.github\.com\/repos\/BrokkAi\/bifrost\/releases\/tags\/\$\{RELEASE_TAG\}/u,
  );
  assert.match(workflow, /\.tag_name == \$tag and \.draft == false/u);
  assert.match(workflow, /bifrost-agent-\$\{RELEASE_TAG\}\.tar\.gz/u);
  assert.match(workflow, /brokk-bifrost-agent-\$\{RELEASE_VERSION\}\.tgz/u);
  const requiredStart = workflow.indexOf("          for required in");
  const requiredEnd = workflow.indexOf("\n          done", requiredStart);
  assert.ok(requiredStart >= 0 && requiredEnd > requiredStart, "required asset loop must be present");
  const requiredAssets = workflow.slice(requiredStart, requiredEnd);
  for (const asset of [
    "bifrost-${RELEASE_TAG}-aarch64-apple-darwin.tar.gz",
    "bifrost-${RELEASE_TAG}-x86_64-apple-darwin.tar.gz",
    "bifrost-semantic-pack-${RELEASE_TAG}-x86_64-unknown-linux-gnu.tar.gz",
    "bifrost-semantic-pack-${RELEASE_TAG}-x86_64-unknown-linux-gnu.tar.gz.sha256",
  ]) {
    assert.ok(requiredAssets.includes(asset), `missing required installer asset ${asset}`);
  }
  assert.ok(!workflow.includes("bifrost-semantic-packs-${RELEASE_TAG}.tar.gz"),
    "engine release must not require the retired assembled pack content");
  assert.ok(workflow.includes('.digest // ""'));
  assert.match(workflow, /\^sha256:\[0-9a-f\]\{64\}\$/u);
  assert.ok(workflow.includes('expected="${digest#sha256:}"'));
  assert.match(workflow, /has no public SHA-256 digest/u);
  assert.match(workflow, /has SHA-256 \$actual, expected \$expected/u);
  assert.match(workflow, /tar -xOf .*bifrost-agent-\$\{RELEASE_TAG\}\.tar\.gz/u);
  assert.ok(workflow.includes('.name == "@brokk/bifrost-agent" and .version == $version'));
  assert.ok(
    workflow.includes(
      'tar -xOf "$asset_dir/brokk-bifrost-agent-${RELEASE_VERSION}.tgz" package/package.json |\n' +
        '            jq -e --arg version "$RELEASE_VERSION" \'.name == "@brokk/bifrost-agent" and .version == $version\' >/dev/null',
    ),
  );
  assert.match(workflow, /sha256sum -c/u);
  assert.match(workflow, /checksums=\("\$asset_dir"\/\*\.sha256\)/u);
  const checksumStart = workflow.indexOf('checksums=("$asset_dir"/*.sha256)');
  assert.match(workflow.slice(checksumStart), /sha256sum -c/u, "downloaded checksum sidecars must be checked");
  assert.match(
    workflow,
    /raw\.githubusercontent\.com\/BrokkAi\/bifrost\/master\/plugins\/bifrost-agent\/bifrost-release\.json/u,
  );
  assert.match(workflow, /Public master plugin metadata matches/u);
  assert.match(workflow, /\.archiveSha256\[\$target\]/u);
  assert.match(workflow, /source_metadata.*binaryVersion.*minimumBinaryVersion/su);
});

test("source metadata check rebinds the downloaded asset directory in its own step", () => {
  const start = workflow.indexOf("      - name: Check public marketplace source metadata against release sidecars");
  const end = workflow.indexOf("\n\n  crates-io:", start);
  assert.ok(start >= 0 && end > start, "source metadata check step must be present");
  const step = workflow.slice(start, end);
  assert.match(step, /^          asset_dir="\$RUNNER_TEMP\/release-assets"$/mu);
});

test("checks all crates.io packages with bounded propagation retries", () => {
  const block = workflow.match(/      CRATE_PACKAGES: \|\n((?:        [^\n]+\n)+)/u);
  assert.ok(block, "post-release crate list is present");
  const actual = block[1].trim().split("\n").map((line) => line.trim());
  assert.deepEqual(actual, CRATE_PACKAGES, "smoke checks the full release inventory in order");
  assert.match(
    workflow,
    /crates\.io\/api\/v1\/crates\/\$\{crate\}\/\$\{RELEASE_VERSION\}/u,
  );
  assert.match(workflow, /for attempt in \$\(seq 1 30\)/u);
  assert.match(workflow, /\.version\.num == \$version/u);
  assert.match(workflow, /\.version\.checksum.*\^\[0-9a-f\]\{64\}\$/su);
});

test("checks PyPI and npm versions, archives, and integrity evidence", () => {
  assert.match(
    workflow,
    /pypi\.org\/pypi\/brokk-bifrost\/\$\{RELEASE_VERSION\}\/json/u,
  );
  assert.match(workflow, /\.info\.version == \$version/u);
  assert.match(workflow, /all\(\.urls\[\];.*\.digests\.sha256.*\^\[0-9a-f\]\{64\}\$/su);
  assert.doesNotMatch(workflow, /all\(\.\[\];.*\.digests\.sha256/u);
  assert.match(workflow, /registry\.npmjs\.org\/\$\{encoded\}/u);
  assert.match(workflow, /\.versions\[\$version\]\.version == \$version/u);
  assert.match(workflow, /\.dist\.tarball.*startswith\("https:\/\/"\)/su);
  assert.match(workflow, /\.dist\.integrity.*startswith\("sha512-"\)/su);
  assert.match(workflow, /Waiting for npm visibility/u);
  for (const packageName of NPM_PACKAGES) {
    assert.ok(workflow.includes(`        ${packageName}\n`), `missing npm package ${packageName}`);
  }
  assert.equal(workflow.includes("        @brokk/bifrost-agent\n"), false);
  // npm refused the universal macOS tarball as too large (#8288).
  assert.equal(workflow.includes("@brokkai/bifrost-darwin-universal"), false);
  assert.match(workflow, /npm pack[\s\S]*@brokkai\/dsh-plugin-bifrost@\$\{RELEASE_VERSION\}/u);
  assert.match(workflow, /package\/bifrost-release\.json/u);
  assert.match(workflow, /archiveSha256\["universal-apple-darwin"\]/u);
  assert.match(
    workflow,
    /bifrost-\$\{RELEASE_TAG\}-universal-apple-darwin\.tar\.gz\.sha256/u,
  );
  assert.match(workflow, /test "\$expected" = "\$actual"/u);
});

test("selects and checks the published root binary on supported runner platforms", () => {
  const installStart = workflow.indexOf("\n  install-smoke:\n");
  const mcpStart = workflow.indexOf("\n  mcp:\n", installStart);
  const installJob = workflow.slice(installStart, mcpStart);
  assert.equal((installJob.match(/^    needs: resolve$/gmu) ?? []).length, 1);
  assert.match(
    workflow,
    /matrix:\n.*\n        os: \[ubuntu-latest, macos-latest, macos-15-intel, windows-latest\]/u,
  );
  // Each macOS runner must select its own per-CPU package, not merely run some binary.
  assert.ok(installJob.includes('archs="$(lipo -archs "$packages/bifrost-darwin-${cpu}/bin/bifrost")"'));
  assert.ok(installJob.includes('test ! -e "$packages/bifrost-darwin-${other}"'));
  assert.match(workflow, /max-parallel: 2/u);
  assert.ok(
    workflow.includes('--registry https://registry.npmjs.org "@brokkai/bifrost@${RELEASE_VERSION}"'),
  );
  assert.match(workflow, /npm exec --prefix .* bifrost --version/u);
  assert.ok(workflow.includes('grep -F "$RELEASE_VERSION"'));
});

test("invokes published Codex and Claude MCP list_policies smoke checks", () => {
  assert.match(workflow, /scripts\/public\/smoke-agent-plugin-release\.mjs/u);
  assert.match(workflow, /mcp\.json/u);
  assert.match(workflow, /claude-mcp\.json/u);
  assert.match(workflow, /tools\/list/u);
  assert.match(workflow, /tools\/call/u);
  assert.ok(workflow.includes('name: "list_policies"'));
  assert.match(workflow, /Claude MCP list_policies passed/u);
});

test("checks the published Linux binary reports authored configuration-fact ranges", () => {
  const start = workflow.indexOf("\n  configuration-coordinates:\n");
  const end = workflow.indexOf("\n  install-smoke:\n", start);
  assert.ok(start >= 0 && end > start, "configuration-coordinates job must be present");
  const job = workflow.slice(start, end);
  assert.equal((job.match(/^    needs: resolve$/gmu) ?? []).length, 1);
  assert.ok(
    job.includes(
      "https://github.com/BrokkAi/bifrost/releases/download/${RELEASE_TAG}/${name}",
    ),
  );
  assert.ok(job.includes('archive="bifrost-${RELEASE_TAG}-x86_64-unknown-linux-gnu.tar.gz"'));
  assert.ok(job.includes('sha256sum -c "$archive.sha256"'), "the downloaded archive must be verified");
  assert.ok(job.includes('"$BIFROST_BIN" --query-file query.rql'));
  assert.ok(job.includes("(configuration-facts :format properties :node-kind member)"));
  assert.ok(job.includes("$rows[0].start_byte == 36"));
  assert.ok(job.includes("$rows[0].end_byte == 67"));
  assert.ok(
    job.includes(
      '$rows[0].range == {"start_line": 2, "start_column": 1, "end_line": 2, "end_column": 32}',
    ),
  );
});
