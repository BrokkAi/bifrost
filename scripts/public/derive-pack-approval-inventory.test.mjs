import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { checkInventory, generateInventory, obtainArchive, readPin, updatePin } from "./derive-pack-approval-inventory.mjs";

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

function documentFor(pin) {
  return {
    format: "bifrost.first-party-release-inventory", schema_version: 1,
    releases: [{ channel: pin.channel.replaceAll("-", "_"), repository: pin.repository,
      tag: pin.releaseTag, archive_sha256: pin.archiveSha256, manifests: [{
        object_sha256: "a".repeat(64), content_sha256: "b".repeat(64), semantic_sha256: "c".repeat(64),
        shards: ["first", "second"].map((shard_id) => ({ shard_id, stored_sha256: "d".repeat(64),
          content_sha256: "e".repeat(64), semantic_sha256: "f".repeat(64) })),
      }] }],
  };
}
const encode = (document) => `${JSON.stringify(document, null, 2)}\n`;

async function fixture({ inventory, committed, rewriteProvenance = true } = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "pack-approval-test-"));
  const archive = Buffer.from("fake archive bytes");
  await fs.writeFile(path.join(dir, "archive.tgz"), archive);
  const pin = {
    channel: "public-semantic-packs",
    repository: "BrokkAi/bifrost-packs",
    releaseTag: "packs/v1.2.3",
    assetName: "bifrost.public.packs-1.2.3-native.tar.gz",
    archiveSha256: sha(archive),
    inventoryPath: "committed.json",
  };
  inventory ??= encode(documentFor(pin));
  committed ??= inventory;
  await fs.writeFile(path.join(dir, "pin.json"), JSON.stringify(pin));
  await fs.writeFile(path.join(dir, "committed.json"), committed);
  // Stub producer: records argv/cwd/env and writes deterministic bytes.
  const stub = path.join(dir, "stub-bifrost.mjs");
  await fs.writeFile(
    stub,
    `#!/usr/bin/env node
import fs from "node:fs";
import { createHash } from "node:crypto";
const a = process.argv.slice(2);
fs.writeFileSync(${JSON.stringify(path.join(dir, "argv.json"))}, JSON.stringify({ a, cwd: process.cwd(), env: Object.keys(process.env).sort() }));
fs.appendFileSync(${JSON.stringify(path.join(dir, "calls.jsonl"))}, JSON.stringify({ a, cwd: process.cwd() }) + "\\n");
const out = a[a.indexOf("--output") + 1];
const document = JSON.parse(${JSON.stringify(inventory)});
if (${rewriteProvenance} && document.releases?.[0]) {
  document.releases[0].tag = a[a.indexOf("--release-tag") + 1];
  document.releases[0].archive_sha256 = a[a.indexOf("--archive-sha256") + 1];
}
const bytes = JSON.stringify(document, null, 2) + "\\n";
fs.writeFileSync(out, bytes);
console.log(JSON.stringify({ inventory_path: out, inventory_sha256: createHash("sha256").update(bytes).digest("hex") }));
`,
    { mode: 0o755 },
  );
  return { dir, pin, stub, pinPath: path.join(dir, "pin.json"), archive: path.join(dir, "archive.tgz") };
}

test("matching committed inventory passes and the producer gets the frozen command line", async () => {
  const f = await fixture();
  const result = await checkInventory({ bifrost: f.stub, pinPath: f.pinPath, archiveOverride: f.archive, root: f.dir });
  assert.equal(result.inventorySha256, sha(encode(documentFor(f.pin))));
  assert.equal(result.releaseTag, f.pin.releaseTag);
  assert.deepEqual(result.releaseTags, [f.pin.releaseTag]);
  const seen = JSON.parse(await fs.readFile(path.join(f.dir, "argv.json"), "utf8"));
  assert.deepEqual(seen.a.slice(0, 1), ["prepare-pack-approval-inventory"]);
  assert.equal(seen.a[seen.a.indexOf("--archive-sha256") + 1], f.pin.archiveSha256);
  assert.equal(seen.a[seen.a.indexOf("--channel") + 1], "public-semantic-packs");
  assert.equal(seen.a[seen.a.indexOf("--release-tag") + 1], "packs/v1.2.3");
  assert.notEqual(seen.cwd, f.dir);
  assert.ok(!seen.env.some((k) => k.startsWith("PACK_")), "no PACK_* env reaches the producer");
});

test("a committed inventory that differs from the re-derived bytes fails", async () => {
  const f = await fixture({ committed: "inventory-v0\n" });
  await assert.rejects(
    checkInventory({ bifrost: f.stub, pinPath: f.pinPath, archiveOverride: f.archive, root: f.dir }),
    /drifted from packs\/v1\.2\.3/u,
  );
});

test("an archive that does not match the pin is refused before the producer runs", async () => {
  const f = await fixture();
  await fs.writeFile(f.archive, "tampered");
  await assert.rejects(
    checkInventory({ bifrost: f.stub, pinPath: f.pinPath, archiveOverride: f.archive, root: f.dir }),
    /does not match the pinned/u,
  );
  await assert.rejects(fs.access(path.join(f.dir, "argv.json")));
});

test("a missing committed inventory fails", async () => {
  const f = await fixture();
  await fs.rm(path.join(f.dir, "committed.json"));
  await assert.rejects(
    checkInventory({ bifrost: f.stub, pinPath: f.pinPath, archiveOverride: f.archive, root: f.dir }),
    /does not exist/u,
  );
});

test("pin validation rejects malformed pins", async () => {
  const f = await fixture();
  for (const patch of [
    { archiveSha256: "ABC" }, { releaseTag: "v1" }, { assetName: "../x" }, { channel: "" },
    { repository: "unofficial/packs" }, { retainedReleases: {} },
    { releaseTag: [f.pin.releaseTag] }, { archiveSha256: [f.pin.archiveSha256] },
    { retainedReleases: [{ releaseTag: ["packs/v1.0.0"], assetName: "x", archiveSha256: f.pin.archiveSha256 }] },
    { retainedReleases: [{ releaseTag: "packs/v1.0.0", assetName: "x", archiveSha256: [f.pin.archiveSha256] }] },
    { retainedReleases: [{ releaseTag: "bad" }] },
    { retainedReleases: [{ releaseTag: f.pin.releaseTag, assetName: f.pin.assetName, archiveSha256: f.pin.archiveSha256 }] },
    { retainedReleases: [{ releaseTag: "packs/v1.0.0", assetName: "x", archiveSha256: "bad" }] },
    { retainedReleases: [{ releaseTag: "packs/v1.0.0", assetName: "x", archiveSha256: f.pin.archiveSha256, channel: "private-semantic-packs" }] },
  ]) {
    await fs.writeFile(f.pinPath, JSON.stringify({ ...f.pin, ...patch }));
    assert.throws(() => readPin(f.pinPath));
  }
});

test("update-pin writes the published digest only when the download matches it", async () => {
  const f = await fixture();
  const bytes = Buffer.from("new archive");
  const urls = [];
  const pin = await updatePin({
    tag: "packs/v1.3.0",
    pinPath: f.pinPath,
    fetchText: async (u) => { urls.push(u); return `${sha(bytes)}  bifrost.public.packs-1.3.0-native.tar.gz\n`; },
    fetchBytes: async (u) => { urls.push(u); return bytes; },
  });
  assert.equal(pin.assetName, "bifrost.public.packs-1.3.0-native.tar.gz");
  assert.equal(readPin(f.pinPath).archiveSha256, sha(bytes));
  assert.ok(urls.every((u) => u.includes("BrokkAi/bifrost-packs/releases/download/packs/v1.3.0/")));
  await assert.rejects(
    updatePin({ tag: "packs/v1.4.0", pinPath: f.pinPath, fetchText: async () => "0".repeat(64), fetchBytes: async () => bytes }),
    /published checksum/u,
  );
});

test("obtainArchive accepts only the pinned bytes", async () => {
  const f = await fixture();
  const scratch = await fs.mkdtemp(path.join(os.tmpdir(), "pack-approval-scratch-"));
  const out = await obtainArchive(f.pin, scratch, f.archive);
  assert.equal(sha(await fs.readFile(out)), f.pin.archiveSha256);
});

async function unionFixture() {
  const f = await fixture();
  const older = ["packs/v1.1.0", "packs/v1.0.0"].map((releaseTag) => ({
    releaseTag, assetName: `${releaseTag.slice(6)}.tgz`, archiveSha256: f.pin.archiveSha256,
  }));
  f.pin.retainedReleases = older;
  await fs.writeFile(f.pinPath, JSON.stringify(f.pin));
  for (const release of [f.pin, ...older]) {
    await fs.mkdir(path.join(f.dir, release.releaseTag), { recursive: true });
    await fs.copyFile(f.archive, path.join(f.dir, release.releaseTag, release.assetName));
  }
  return f;
}

test("union is deterministic across pin order and preserves producer nested order", async () => {
  const f = await unionFixture();
  const generate = () => generateInventory({ bifrost: f.stub, pin: readPin(f.pinPath), archiveDir: f.dir });
  const first = await generate();
  const calls = (await fs.readFile(path.join(f.dir, "calls.jsonl"), "utf8")).trim().split("\n").map(JSON.parse);
  assert.equal(calls.length, 3);
  assert.equal(new Set(calls.map((call) => call.cwd)).size, 3);
  const expected = documentFor(f.pin);
  expected.releases = [...f.pin.retainedReleases, f.pin]
    .sort((a, b) => a.releaseTag < b.releaseTag ? -1 : 1)
    .map((p) => documentFor({ ...f.pin, ...p }).releases[0]);
  assert.equal(first.toString(), encode(expected));
  f.pin.retainedReleases.reverse();
  await fs.writeFile(f.pinPath, JSON.stringify(f.pin));
  assert.deepEqual(await generate(), first);
  await fs.writeFile(path.join(f.dir, "committed.json"), first);
  const receipt = await checkInventory({ bifrost: f.stub, pinPath: f.pinPath, archiveDir: f.dir, root: f.dir });
  assert.equal(receipt.inventorySha256, sha(first));
  assert.equal(receipt.releaseTag, f.pin.releaseTag);
  assert.deepEqual(receipt.releaseTags, ["packs/v1.0.0", "packs/v1.1.0", "packs/v1.2.3"]);
  await assert.rejects(generateInventory({ bifrost: f.stub, pin: f.pin, archiveOverride: f.archive }), /singleton/u);
});

test("singleton generation preserves producer bytes", async () => {
  const f = await fixture();
  const bytes = await generateInventory({ bifrost: f.stub, pin: f.pin, archiveOverride: f.archive });
  assert.equal(bytes.toString(), encode(documentFor(f.pin)));
});

test("producer schema and provenance mismatches are rejected", async () => {
  for (const patch of [{ schema_version: 2 }, { format: "other" }, { releases: [] }, { releases: [null] },
    { releases: [{ ...documentFor({ channel: "private-semantic-packs", repository: "wrong" }).releases[0] }] }]) {
    const f = await fixture({ inventory: encode({ ...documentFor({ channel: "public-semantic-packs", repository: "BrokkAi/bifrost-packs" }), ...patch }) });
    await assert.rejects(generateInventory({ bifrost: f.stub, pin: f.pin, archiveOverride: f.archive }), /schema or provenance/u);
  }
});

test("update-pin retains coverage, supports rollback and is idempotent", async () => {
  const f = await fixture();
  const original = await fs.readFile(f.pinPath, "utf8");
  await updatePin({ tag: f.pin.releaseTag, pinPath: f.pinPath,
    fetchText: async () => f.pin.archiveSha256, fetchBytes: async () => Buffer.from("fake archive bytes") });
  assert.equal(await fs.readFile(f.pinPath, "utf8"), original);
  const newer = Buffer.from("new archive");
  const update = (tag, bytes) => updatePin({ tag, pinPath: f.pinPath,
    fetchText: async () => sha(bytes), fetchBytes: async () => bytes });
  let pin = await update("packs/v1.3.0", newer);
  assert.equal(pin.retainedReleases[0].releaseTag, f.pin.releaseTag);
  pin = await update(f.pin.releaseTag, Buffer.from("fake archive bytes"));
  assert.equal(pin.retainedReleases[0].releaseTag, "packs/v1.3.0");
  const before = await fs.readFile(f.pinPath, "utf8");
  await update(f.pin.releaseTag, Buffer.from("fake archive bytes"));
  assert.equal(await fs.readFile(f.pinPath, "utf8"), before);
  await assert.rejects(update("packs/v1.3.0", Buffer.from("changed release")), /digest changed/u);
  assert.equal(await fs.readFile(f.pinPath, "utf8"), before);
});

test("derive CLI leaves existing output unchanged on a tampered retained archive or producer failure", async () => {
  const { promisify } = await import("node:util");
  const { execFile } = await import("node:child_process");
  const run = promisify(execFile);
  const f = await unionFixture();
  const output = path.join(f.dir, "output.json");
  await fs.writeFile(output, "existing output");
  // Corrupt the last sorted retained archive so at least one producer succeeds first.
  const bad = path.join(f.dir, f.pin.retainedReleases[0].releaseTag, f.pin.retainedReleases[0].assetName);
  await fs.writeFile(bad, "tampered");
  const args = ["scripts/public/derive-pack-approval-inventory.mjs", "derive", "--pin", f.pinPath,
    "--bifrost", f.stub, "--archive-dir", f.dir, "--output", output];
  await assert.rejects(run(process.execPath, args), /does not match the pinned/u);
  assert.equal(await fs.readFile(output, "utf8"), "existing output");
  await fs.copyFile(f.archive, bad);
  const producer = await fs.readFile(f.stub, "utf8");
  await fs.writeFile(f.stub, producer.replace('const out =',
    'if (a[a.indexOf("--release-tag") + 1] === "packs/v1.1.0") process.exit(1);\nconst out ='));
  await assert.rejects(run(process.execPath, args));
  assert.equal(await fs.readFile(output, "utf8"), "existing output");
});

test("producer cannot relabel an archive tag or digest", async () => {
  for (const patch of [{ tag: "packs/v9.0.0" }, { archive_sha256: "0".repeat(64) }]) {
    const pin = { channel: "public-semantic-packs", repository: "BrokkAi/bifrost-packs", releaseTag: "packs/v1.2.3", archiveSha256: sha(Buffer.from("fake archive bytes")) };
    const document = documentFor(pin);
    Object.assign(document.releases[0], patch);
    const f = await fixture({ inventory: encode(document), rewriteProvenance: false });
    await assert.rejects(generateInventory({ bifrost: f.stub, pin: f.pin, archiveOverride: f.archive }), /schema or provenance/u);
  }
});

test("offline release directories disambiguate the same asset basename with distinct digests", async () => {
  const f = await unionFixture();
  for (const release of [f.pin, ...f.pin.retainedReleases]) {
    const bytes = Buffer.from(`archive for ${release.releaseTag}`);
    release.assetName = "official-native.tar.gz";
    release.archiveSha256 = sha(bytes);
    await fs.writeFile(path.join(f.dir, release.releaseTag, release.assetName), bytes);
  }
  await fs.writeFile(f.pinPath, JSON.stringify(f.pin));
  const bytes = await generateInventory({ bifrost: f.stub, pin: readPin(f.pinPath), archiveDir: f.dir });
  const releases = JSON.parse(bytes).releases;
  assert.equal(releases.length, 3);
  assert.equal(new Set(releases.map((release) => release.archive_sha256)).size, 3);
  for (const pin of [f.pin, ...f.pin.retainedReleases]) {
    assert.equal(releases.find((release) => release.tag === pin.releaseTag).archive_sha256, pin.archiveSha256);
  }
});
