'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { buildRequest, exportRequest } = require('../lib/graph-builder.cjs');
test('read-only template constrains endpoint, permissions and selected fields', () => {
  const r = buildRequest({template:'get-me', select:['id','department','id']});
  assert.equal(r.url, 'https://graph.microsoft.com/v1.0/me?$select=id,department');
  assert.deepEqual(r.permissions, ['User.Read']);
  assert.equal(r.documentation.verifiedOn, '2026-11-01');
  assert.throws(() => buildRequest({template:'get-me', authMode:'application'}));
  assert.throws(() => buildRequest({template:'get-me', body:{}}));
  assert.throws(() => buildRequest({template:'get-me', select:['passwordProfile']}));
});
test('read-only user lookup is limited to documented basic properties and permissions', () => {
  const delegated = buildRequest({template:'get-user-basic', userId:'demo@example.com'});
  assert.equal(delegated.method,'GET');
  assert.equal(delegated.url,'https://graph.microsoft.com/v1.0/users/demo%40example.com?$select=id,displayName,userPrincipalName');
  assert.deepEqual(delegated.permissions,['User.ReadBasic.All']);
  assert.equal(delegated.impact,'Reads the selected basic properties of the specified user when executed.');
  assert.match(delegated.documentation.source,/graph\/api\/user-get/);
  assert.equal(delegated.body,undefined);

  const application = buildRequest({template:'get-user-basic', userId:'00000000-0000-0000-0000-000000000001', authMode:'application'});
  assert.equal(application.url,'https://graph.microsoft.com/v1.0/users/00000000-0000-0000-0000-000000000001?$select=id,displayName,userPrincipalName');
  assert.deepEqual(application.permissions,['User.Read.All']);

  const selected = buildRequest({template:'get-user-basic', userId:'demo@example.com', select:['mail','surname','mail']});
  assert.equal(selected.url,'https://graph.microsoft.com/v1.0/users/demo%40example.com?$select=mail,surname');
  assert.throws(() => buildRequest({template:'get-user-basic', userId:'demo@example.com', select:['department']}));
  assert.throws(() => buildRequest({template:'get-user-basic', userId:'demo@example.com', body:{}}));
});
test('basic user listing is a bounded first-page preview with least-privilege permissions', () => {
  const delegated = buildRequest({template:'list-users-basic'});
  assert.equal(delegated.method,'GET');
  assert.equal(delegated.url,'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName&$top=25');
  assert.deepEqual(delegated.permissions,['User.ReadBasic.All']);
  assert.match(delegated.impact,/one page/);
  assert.match(delegated.limitations.join(' '),/complete @odata.nextLink URL/);
  assert.match(delegated.documentation.source,/graph\/api\/user-list/);
  assert.equal(delegated.body,undefined);

  const application = buildRequest({template:'list-users-basic',authMode:'application',pageSize:100,select:['mail','surname','mail']});
  assert.equal(application.url,'https://graph.microsoft.com/v1.0/users?$select=mail,surname&$top=100');
  assert.deepEqual(application.permissions,['User.Read.All']);
  for (const pageSize of [0,101,1.5,'25',null])
    assert.throws(() => buildRequest({template:'list-users-basic',pageSize}));
  assert.throws(() => buildRequest({template:'list-users-basic',select:['department']}));
  assert.throws(() => buildRequest({template:'list-users-basic',userId:'demo@example.com'}));
  assert.throws(() => buildRequest({template:'get-user-basic',userId:'demo@example.com',pageSize:25}));
});
test('profile update permits a documented subset and marks write impact', () => {
  const body = {department:'Identity', jobTitle:'Analyst'};
  const r = buildRequest({template:'update-user-profile', userId:'demo@example.com', body});
  assert.equal(r.method,'PATCH');
  assert.equal(r.url,'https://graph.microsoft.com/v1.0/users/demo%40example.com');
  body.department = 'changed';
  assert.equal(r.body.department,'Identity');
  assert.match(r.impact,/Writes/);
  assert.deepEqual(r.permissions,['User.ReadUpdate.All']);
});
test('profile update safely supports documented B2B and UPN characters', () => {
  const body = {department:'Identity'};
  const guest = buildRequest({
    template:'update-user-profile',
    userId:'AdeleVance_adatum.com#EXT#@contoso.onmicrosoft.com',
    body
  });
  assert.equal(
    guest.url,
    'https://graph.microsoft.com/v1.0/users/AdeleVance_adatum.com%23EXT%23%40contoso.onmicrosoft.com'
  );
  const apostrophe = buildRequest({
    template:'update-user-profile',
    userId:"o'brien!ops@example.com",
    body
  });
  assert.equal(
    apostrophe.url,
    'https://graph.microsoft.com/v1.0/users/o%27brien!ops%40example.com'
  );
});
test('reject malformed, unsupported and secret-bearing input without echoing it', () => {
  for (const body of ['{"secret":"do-not-print"', '[]', '{}', '{"passwordProfile":{}}', '{"department":null}', '{"department":42}']) {
    assert.throws(() => buildRequest({template:'update-user-profile', userId:'00000000-0000-0000-0000-000000000001', body}), e => !e.message.includes('do-not-print'));
  }
  for (const userId of ['https://evil.example','../me','id?x=y','id#frag',"id\n",'$user@example.com','user@-example.com']) {
    assert.throws(() => buildRequest({template:'update-user-profile', userId, body:{department:'IT'}}));
  }
  assert.throws(() => buildRequest({template:'__proto__'}));
});
test('exports quote literals without embedding or requesting credentials', () => {
  const r = buildRequest({template:'update-user-profile', userId:'00000000-0000-0000-0000-000000000001', body:{department:"O'Brien $(touch /tmp/nope) `whoami`"}});
  assert.match(exportRequest(r,'powershell'),/O''Brien/);
  assert.ok(exportRequest(r,'curl').includes("O'\"'\"'Brien"));
  assert.match(exportRequest(r,'curl'),/GRAPH_ACCESS_TOKEN/);
  assert.equal(JSON.parse(exportRequest(r,'json')).method,'PATCH');
  assert.throws(() => exportRequest(r,'bash'));
});
test('PowerShell export doubles Unicode single-quote variants PowerShell treats as delimiters', () => {
  for (const quote of ['‘', '’', '‚', '‛']) {
    const r = buildRequest({template:'update-user-profile', userId:'a@example.com', body:{department:`x${quote}; Write-Output INJECTED; ${quote}`}});
    const line = exportRequest(r,'powershell').split('\n')[2];
    assert.ok(line.includes(`x${quote}${quote}; Write-Output INJECTED; ${quote}${quote}`), quote);
    // Every quote-like character inside the -Body literal must be paired.
    const literal = line.slice(line.indexOf("-Body '") + 7, -1);
    assert.equal(literal.replace(/(['‘’‚‛])\1/g, '').match(/['‘’‚‛]/), null, quote);
  }
});
test('CLI returns a request and rejects secret-bearing definitions without disclosure', () => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const { spawnSync } = require('node:child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'graph-request-'));
  const file = path.join(dir,'request.json');
  const cli = path.resolve(__dirname,'../scripts/graph-request.cjs');
  try {
    fs.writeFileSync(file, JSON.stringify({template:'get-me'}));
    let result = spawnSync(process.execPath,[cli,file],{encoding:'utf8'});
    assert.equal(result.status,0);
    assert.equal(JSON.parse(result.stdout).method,'GET');
    fs.writeFileSync(file, JSON.stringify({template:'get-user-basic',userId:'demo@example.com'}));
    result = spawnSync(process.execPath,[cli,file],{encoding:'utf8'});
    assert.equal(result.status,0);
    assert.deepEqual(JSON.parse(result.stdout).permissions,['User.ReadBasic.All']);
    fs.writeFileSync(file, JSON.stringify({template:'list-users-basic',pageSize:10}));
    result = spawnSync(process.execPath,[cli,file],{encoding:'utf8'});
    assert.equal(result.status,0);
    assert.equal(JSON.parse(result.stdout).url,'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName&$top=10');
    fs.writeFileSync(file, JSON.stringify({template:'get-me',token:'SECRET'}));
    result = spawnSync(process.execPath,[cli,file],{encoding:'utf8'});
    assert.equal(result.status,1);
    assert.equal(result.stdout,'');
    assert.ok(!result.stderr.includes('SECRET'));
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
});


test('manager preview is read-only, bounded and delegated-only', () => {
  const request = buildRequest({template:'get-user-manager', userId:'guest#EXT#@example.com'});
  assert.equal(request.url, 'https://graph.microsoft.com/v1.0/users/guest%23EXT%23@example.com/manager?$select=id,displayName'.replace('@','%40'));
  assert.deepEqual(request.permissions, ['User.Read.All']);
  assert.equal(request.documentation.verifiedOn, '2026-12-01');
  assert.equal(request.method, 'GET');
  for (const extra of [{authMode:'application'}, {body:{}}, {select:['mail']}, {pageSize:2}]) assert.throws(() => buildRequest({template:'get-user-manager', userId:'person@example.com', ...extra}));
  assert.match(exportRequest(request,'powershell'), /Invoke-MgGraphRequest/);
});
