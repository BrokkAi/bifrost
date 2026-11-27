import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { PLATFORMS, ROOT_PACKAGE, tarballBasename, versionFromTag } from "./package-release.mjs";

// npm served large platform packages 7 to 11 minutes after accepting them in
// v0.15.3 and v0.15.4, so a five-minute budget failed nearly every release.
const VISIBILITY_BUDGET_MS = 30 * 60_000;
const VISIBILITY_DELAY_MS = 15_000;
const TARBALL_REQUEST_TIMEOUT_MS = 30_000;
export const DSH_PACKAGE = "@brokkai/dsh-plugin-bifrost";
export const RELEASE_PACKAGES = [
  ...PLATFORMS.map((platform) => platform.packageName),
  ROOT_PACKAGE,
  DSH_PACKAGE,
];

function parseArgs(argv) {
  const options = { publish: false };
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === "--dist") options.dist = argv[++index];
    else if (argv[index] === "--release-tag") options.releaseTag = argv[++index];
    else if (argv[index] === "--yes-publish") options.publish = true;
    else throw new Error(`unknown argument: ${argv[index]}`);
  }
  if (!options.dist || !options.releaseTag) {
    throw new Error("Usage: node scripts/publish-release.mjs --dist DIRECTORY --release-tag vX.Y.Z [--yes-publish]");
  }
  return options;
}

export function packageExists(packageName, version, spawnProcess = spawnSync) {
  const result = spawnProcess(
    "npm",
    ["view", `${packageName}@${version}`, "version", "--registry=https://registry.npmjs.org"],
    { encoding: "utf8" },
  );
  if (result.error) throw result.error;
  if (result.status === 0) {
    if (result.stdout.trim() === version) return true;
    throw new Error(`npm view ${packageName}@${version} returned: ${result.stdout.trim()}`);
  }
  if (/\bE404\b/.test(result.stderr)) return false;
  throw new Error(`npm view ${packageName}@${version} failed:\n${result.stderr}`);
}

function validateTarball(tarball, packageName, version) {
  if (!existsSync(tarball)) throw new Error(`missing tarball: ${tarball}`);
  const manifest = JSON.parse(
    execFileSync("tar", ["-xzOf", tarball, "package/package.json"], { encoding: "utf8" }),
  );
  if (manifest.name !== packageName || manifest.version !== version) {
    throw new Error(`${tarball} contains ${manifest.name}@${manifest.version}`);
  }
}

export function publishTarball(tarball, spawnProcess = spawnSync) {
  const result = spawnProcess("npm", ["publish", tarball, "--access", "public"], {
    stdio: "inherit",
  });
  if (result.error) throw result.error;
  return result.status === 0;
}

export function releaseEntries(dist, version) {
  return RELEASE_PACKAGES.map((packageName) => ({
    packageName,
    tarball: path.join(dist, tarballBasename(packageName, version)),
  }));
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

// npm can list a version while its tarball still returns 404: v0.15.4's root
// package failed every post-release install that way. A failed request is
// retried by the caller's visibility budget, so only a served tarball counts.
export async function tarballServed(
  packageName,
  version,
  spawnProcess = spawnSync,
  fetchTarball = fetch,
) {
  const result = spawnProcess(
    "npm",
    ["view", `${packageName}@${version}`, "dist.tarball", "--registry=https://registry.npmjs.org"],
    { encoding: "utf8" },
  );
  if (result.error) throw result.error;
  const url = result.stdout.trim();
  if (result.status !== 0 || url === "") {
    process.stderr.write(`npm view ${packageName}@${version} dist.tarball failed:\n${result.stderr}\n`);
    return false;
  }
  if (!url.startsWith("https://registry.npmjs.org/")) {
    throw new Error(`npm view ${packageName}@${version} returned tarball: ${url}`);
  }
  try {
    const response = await fetchTarball(url, {
      method: "HEAD",
      signal: AbortSignal.timeout(TARBALL_REQUEST_TIMEOUT_MS),
    });
    return response.ok;
  } catch (error) {
    process.stderr.write(`tarball request for ${packageName}@${version} failed: ${error.message}\n`);
    return false;
  }
}

async function waitForVersion(packageName, version) {
  // A deadline rather than an attempt count: slow tarball requests must not
  // stretch one wait past the share of the job timeout it was given.
  const started = Date.now();
  for (let attempt = 1; ; attempt += 1) {
    if (packageExists(packageName, version) && (await tarballServed(packageName, version))) return;
    const elapsedMs = Date.now() - started;
    if (elapsedMs + VISIBILITY_DELAY_MS >= VISIBILITY_BUDGET_MS) break;
    process.stderr.write(
      `waiting for ${packageName}@${version} (attempt ${attempt}, ${Math.round(elapsedMs / 1000)}s elapsed)\n`,
    );
    await delay(VISIBILITY_DELAY_MS);
  }
  throw new Error(`${packageName}@${version} did not become available from npm`);
}

// Returns false when npm reported a failure that may still have been accepted,
// so the caller must wait for the version before relying on it.
export function attemptPublish(
  entry,
  version,
  packageExistsFn = packageExists,
  publishTarballFn = publishTarball,
  writeError = (message) => process.stderr.write(message),
) {
  if (packageExistsFn(entry.packageName, version)) return true;
  if (publishTarballFn(entry.tarball)) return true;
  writeError(
    `npm publish did not complete for ${entry.packageName}@${version}; checking whether the registry accepted it\n`,
  );
  return false;
}

export async function publishOrRecover(
  entry,
  version,
  packageExistsFn = packageExists,
  publishTarballFn = publishTarball,
  waitForVersionFn = waitForVersion,
  writeError = (message) => process.stderr.write(message),
) {
  if (attemptPublish(entry, version, packageExistsFn, publishTarballFn, writeError)) return;
  await waitForVersionFn(entry.packageName, version);
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const version = versionFromTag(options.releaseTag);
  const dist = path.resolve(options.dist);
  const entries = releaseEntries(dist, version);
  const platformEntries = entries.slice(0, PLATFORMS.length);
  const rootEntry = entries.at(PLATFORMS.length);
  const dshEntry = entries.at(PLATFORMS.length + 1);
  for (const entry of entries) validateTarball(entry.tarball, entry.packageName, version);

  if (!options.publish) {
    for (const entry of entries) process.stdout.write(`would publish ${entry.packageName}@${version}\n`);
    return;
  }

  // The parallel wait below covers uploads that reported a failure, so failed
  // uploads cannot stack one visibility budget each.
  for (const entry of platformEntries) {
    attemptPublish(entry, version);
  }
  await Promise.all(platformEntries.map((entry) => waitForVersion(entry.packageName, version)));

  await publishOrRecover(rootEntry, version);
  await waitForVersion(rootEntry.packageName, version);

  await publishOrRecover(dshEntry, version);
  await waitForVersion(dshEntry.packageName, version);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(`npm publication: ${error.message}`);
    process.exitCode = 1;
  });
}
