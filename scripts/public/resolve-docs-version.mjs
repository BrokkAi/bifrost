#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readCargoVersion as parseCargoVersion } from './release-version.mjs';

function readCargoVersion() {
  const cargoToml = readFileSync(new URL('../../Cargo.toml', import.meta.url), 'utf8');
  return parseCargoVersion(cargoToml);
}

function parseReleaseTag(rawTag) {
  if (!rawTag) return null;
  const tag = rawTag.replace(/^refs\/tags\//, '');
  const version = tag.startsWith('v') ? tag.slice(1) : '';
  if (!/^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`Docs release tag must look like v<semver>, got '${rawTag}'`);
  }
  return { tag, version };
}

function currentReleaseTag(env, readLatestTag) {
  if (env.GITHUB_EVENT_NAME === 'pull_request') {
    return '';
  }
  if (env.RELEASE_TAG_INPUT) {
    return env.RELEASE_TAG_INPUT;
  }
  if (env.GITHUB_REF_TYPE === 'tag') {
    return env.GITHUB_REF_NAME || env.GITHUB_REF || '';
  }
  if (env.GITHUB_REF?.startsWith('refs/tags/')) {
    return env.GITHUB_REF;
  }
  if (env.GITHUB_EVENT_NAME === 'push') {
    return '';
  }
  return readLatestTag();
}

function latestReleaseTag() {
  const output = execFileSync('git', ['tag', '--list', 'v*.*.*', '--sort=-v:refname'], { encoding: 'utf8' });
  const tag = output
    .split('\n')
    .map((line) => line.trim())
    .find(Boolean);
  if (!tag) {
    throw new Error('Could not find any release tags matching v*.*.*');
  }
  return tag;
}

export function resolveDocsVersion(
  env = process.env,
  {
    readLatestTag = latestReleaseTag,
    readDevVersion = readCargoVersion,
  } = {},
) {
  const release = parseReleaseTag(currentReleaseTag(env, readLatestTag));
  const version = release?.version ?? readDevVersion();
  const tag = release?.tag ?? '';
  const label = tag || `development-${version}`;
  const releaseUrl = tag ? `https://github.com/BrokkAi/bifrost/releases/tag/${tag}` : '';

  return {
    version,
    tag,
    label,
    is_release: tag ? 'true' : 'false',
    release_url: releaseUrl,
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const outputs = resolveDocsVersion();

  if (process.env.GITHUB_OUTPUT) {
    const lines = Object.entries(outputs).map(([key, value]) => `${key}=${value}`);
    appendFileSync(process.env.GITHUB_OUTPUT, `${lines.join('\n')}\n`);
  } else {
    for (const [key, value] of Object.entries(outputs)) {
      console.log(`${key}=${value}`);
    }
  }
}
