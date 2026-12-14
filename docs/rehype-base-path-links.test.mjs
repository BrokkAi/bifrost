import assert from 'node:assert/strict';
import test from 'node:test';
import rehypeBasePathLinks, { normalizeBase, prefixBasePath } from './rehype-base-path-links.mjs';

test('base paths normalize and prefix root-relative URLs without duplicate slashes', () => {
  assert.equal(normalizeBase('/'), '/');
  assert.equal(normalizeBase('/versions/v0.16.0/'), '/versions/v0.16.0');
  assert.equal(normalizeBase('versions/v0.16.0'), '/versions/v0.16.0');
  assert.equal(prefixBasePath('/choose-bifrost/', '/'), '/choose-bifrost/');
  assert.equal(prefixBasePath('/choose-bifrost/', normalizeBase('/versions/v0.16.0/')), '/versions/v0.16.0/choose-bifrost/');
  assert.equal(prefixBasePath('/versions/v0.16.0/choose-bifrost/', '/versions/v0.16.0'), '/versions/v0.16.0/choose-bifrost/');
});

test('rehype prefixes root-relative href and src values for versioned builds', () => {
  const tree = {
    type: 'root',
    children: [{
      type: 'element',
      properties: { href: '/choose-bifrost/', src: '/favicon.png', srcSet: '/one.png 1x, /two.png 2x' },
      children: [],
    }],
  };

  rehypeBasePathLinks({ base: '/versions/v0.16.0/' })(tree);

  assert.deepEqual(tree.children[0].properties, {
    href: '/versions/v0.16.0/choose-bifrost/',
    src: '/versions/v0.16.0/favicon.png',
    srcSet: '/versions/v0.16.0/one.png 1x, /versions/v0.16.0/two.png 2x',
  });
});
