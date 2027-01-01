'use strict';
const fs = require('node:fs');
const { buildRequest, exportRequest } = require('../lib/graph-builder.cjs');
try {
  const [file, format = 'json', ...extra] = process.argv.slice(2);
  if (!file || extra.length) throw new Error('Usage: node scripts/graph-request.cjs request.json [json|powershell|curl|check]');
  if (fs.statSync(file).size > 65536) throw new Error('Request definition exceeds 64 KiB.');
  let definition;
  try { definition = JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch { throw new Error('Request definition must be valid JSON.'); }
  if (!definition || Array.isArray(definition) || typeof definition !== 'object') throw new Error('Request definition must be an object.');
  const allowed = new Set(['template', 'userId', 'body', 'select', 'pageSize', 'authMode']);
  if (Object.keys(definition).some(k => !allowed.has(k))) throw new Error('Unsupported definition field. Do not include tokens or credentials.');
  const request = buildRequest(definition);
  // Explicit check mode never emits the user identifier, URL query or body values.
  console.log(format === 'check' ? JSON.stringify({
    mode: 'Local template validation only', valid: true,
    template: definition.template, method: request.method,
    authMode: request.authMode, permissions: request.permissions,
    documentation: request.documentation,
    limitations: ['No request sent; no tenant, consent, signature or trust validation.',
      'This output omits input values; ordinary exports contain supplied data.']
  }, null, 2) : exportRequest(request, format));
} catch (error) {
  // Never echo JSON parser excerpts, input bodies, tokens or file contents.
  console.error(error.code ? 'Unable to read request definition.' : error.message);
  process.exitCode = 1;
}
