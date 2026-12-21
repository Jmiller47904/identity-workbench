const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const test = require('node:test');

test('desktop updater resolves patched semver and preserves version operations', () => {
  const updaterRequire = createRequire(require.resolve('electron-updater'));
  const semver = updaterRequire('semver');
  assert.equal(updaterRequire('semver/package.json').version, '7.8.6');
  assert.equal(semver.gt('0.3.1', '0.3.0'), true);
  assert.equal(semver.gt('0.3.0', '0.3.1'), false);
  assert.equal(semver.satisfies('22.13.0', '>=22.13.0'), true);
  assert.equal(semver.satisfies('20.0.0', '>=22.13.0'), false);
});
