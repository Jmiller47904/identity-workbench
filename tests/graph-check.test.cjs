const {test} = require('node:test');
const assert = require('node:assert/strict');
const {mkdtempSync, writeFileSync, rmSync} = require('node:fs');
const {tmpdir} = require('node:os');
const {join} = require('node:path');
const {spawnSync} = require('node:child_process');
function check(value) {
  const dir = mkdtempSync(join(tmpdir(), 'graph-check-'));
  try {
    const file = join(dir, 'request.json'); writeFileSync(file, JSON.stringify(value));
    return spawnSync(process.execPath, ['scripts/graph-request.cjs', file, 'check'], {encoding:'utf8'});
  } finally { rmSync(dir, {recursive:true, force:true}); }
}
test('check validates a mutation without exposing identifiers or body values', () => {
  const r = check({template:'update-user-profile', userId:'private@example.com', body:{department:'PRIVATE-DEPARTMENT'}});
  assert.equal(r.status, 0);
  const result = JSON.parse(r.stdout); assert.equal(result.method, 'PATCH'); assert.equal(result.valid,true);
  assert.ok(result.documentation.source.startsWith('https://learn.microsoft.com/'));
  assert.ok(!r.stdout.includes('private@example.com')); assert.ok(!r.stdout.includes('PRIVATE-DEPARTMENT'));
});
test('check rejects unsupported properties and credentials without echoing values', () => {
  for (const value of [
    {template:'update-user-profile', userId:'private@example.com', body:{unknown:'PRIVATE'}},
    {template:'get-me', token:'PRIVATE'},
    {template:'get-me', authMode:'application'}
  ]) {
    const r = check(value); assert.equal(r.status,1); assert.equal(r.stdout,''); assert.ok(!r.stderr.includes('PRIVATE'));
  }
});
