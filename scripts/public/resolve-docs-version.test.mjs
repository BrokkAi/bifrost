import assert from 'node:assert/strict';
import test from 'node:test';
import { resolveDocsVersion } from './resolve-docs-version.mjs';

function failIfTagLookupRuns() {
  throw new Error('unexpected git tag lookup');
}

test('branch pushes and pull requests use the Cargo development version without release tags', () => {
  for (const env of [
    { GITHUB_EVENT_NAME: 'pull_request', GITHUB_REF_TYPE: 'branch', GITHUB_REF: 'refs/pull/1/merge' },
    { GITHUB_EVENT_NAME: 'push', GITHUB_REF_TYPE: 'branch', GITHUB_REF: 'refs/heads/master' },
    { GITHUB_EVENT_NAME: 'push', GITHUB_REF_TYPE: 'branch', GITHUB_REF: 'refs/heads/candidate/v0.16.1-rc' },
  ]) {
    assert.deepEqual(
      resolveDocsVersion(env, {
        readLatestTag: failIfTagLookupRuns,
        readDevVersion: () => '0.16.1',
      }),
      {
        version: '0.16.1',
        tag: '',
        label: 'development-0.16.1',
        is_release: 'false',
        release_url: '',
      },
    );
  }
});

test('tag pushes and workflow dispatches resolve release tags for publication', () => {
  assert.deepEqual(
    resolveDocsVersion(
      { GITHUB_EVENT_NAME: 'push', GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v0.16.0', GITHUB_REF: 'refs/tags/v0.16.0' },
      { readLatestTag: failIfTagLookupRuns, readDevVersion: () => '0.16.1' },
    ),
    {
      version: '0.16.0',
      tag: 'v0.16.0',
      label: 'v0.16.0',
      is_release: 'true',
      release_url: 'https://github.com/BrokkAi/bifrost/releases/tag/v0.16.0',
    },
  );

  assert.deepEqual(
    resolveDocsVersion(
      { GITHUB_EVENT_NAME: 'workflow_dispatch', RELEASE_TAG_INPUT: 'v0.15.5' },
      { readLatestTag: failIfTagLookupRuns, readDevVersion: () => '0.16.1' },
    ),
    {
      version: '0.15.5',
      tag: 'v0.15.5',
      label: 'v0.15.5',
      is_release: 'true',
      release_url: 'https://github.com/BrokkAi/bifrost/releases/tag/v0.15.5',
    },
  );

  assert.deepEqual(
    resolveDocsVersion(
      { GITHUB_EVENT_NAME: 'workflow_dispatch' },
      { readLatestTag: () => 'v0.16.0', readDevVersion: () => '0.16.1' },
    ),
    {
      version: '0.16.0',
      tag: 'v0.16.0',
      label: 'v0.16.0',
      is_release: 'true',
      release_url: 'https://github.com/BrokkAi/bifrost/releases/tag/v0.16.0',
    },
  );
});
