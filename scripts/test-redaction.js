#!/usr/bin/env node
// Redaction test for the "Redacted error log" workflow (06). No dependencies, no network.
// Runs the real "Redact the error" Code node from the workflow JSON on fake errors, resolves every
// {{ $json.* }} expression in the downstream nodes (Notion title and properties, email subject and
// body) and fails if any fake secret survives. It also checks that ordinary error text is not redacted.
// All values below are FAKE test strings, assembled from pieces so that secret scanners do not flag
// this file. They are not credentials.
//
// Usage: node scripts/test-redaction.js [path/to/06-redacted-error-log.json]
'use strict';
const fs = require('fs');
const path = require('path');

const file = process.argv[2] || path.join(__dirname, '..', 'workflows', '06-redacted-error-log.json');
const wf = JSON.parse(fs.readFileSync(file, 'utf8'));
const byName = Object.fromEntries(wf.nodes.map((n) => [n.name, n]));

const j = (...p) => p.join('');
const rep = (s, n) => s.repeat(n);
const F = 'FAKE';
// [name, text placed in the error message, secret part that must not appear in any output]
const CASES = [
  ['Bearer token', j('Bear', 'er ', F, 'bearerTOKEN0123456789.abcDEF'), j(F, 'bearerTOKEN0123456789')],
  ['sk- key', j('s', 'k-', F, 'testKEY0123456789abcdefXYZ'), j(F, 'testKEY0123456789')],
  ['sk- key, short', j('s', 'k-', F, 'sh0rt12'), j(F, 'sh0rt12')],
  ['Slack xoxb-', j('xo', 'xb-', '0000000000-', F, 'slackTOKENabc'), j(F, 'slackTOKENabc')],
  ['Slack xapp-', j('xa', 'pp-', '1-A0000-', F, 'app1234567890'), j(F, 'app1234567890')],
  ['GitHub ghp_', j('gh', 'p_', F, rep('0a1B', 8)), rep('0a1B', 8)],
  ['GitHub gho_', j('gh', 'o_', F, rep('9z8Y', 8)), rep('9z8Y', 8)],
  ['GitHub github_pat_', j('github', '_pat_', '11', F, '0000_', rep('xY7w', 10)), rep('xY7w', 10)],
  ['AWS AKIA key id', j('AK', 'IA', F, F, '23456789'), j(F, F, '23456789')],
  ['AWS ASIA key id', j('AS', 'IA', F, 'Q', F, '2345678'), j(F, 'Q', F, '2345678')],
  ['aws_secret_access_key=', j('aws_secret', '_access_key=', F, rep('Wq9', 12)), rep('Wq9', 12)],
  ['bare JWT', j('ey', 'JhbGciOiJIUzI1NiJ9', '.', 'ey', 'JzdWIiOiJGQUtFIn0', '.', F, 'sig', F, 'sig'), 'JzdWIiOiJGQUtFIn0'],
  ['Google AIza key', j('AI', 'za', F, rep('Gg0_', 8)), rep('Gg0_', 8)],
  ['Stripe sk_live_', j('s', 'k_', 'live_', F, rep('5t', 10)), rep('5t', 10)],
  ['Stripe rk_live_', j('r', 'k_', 'live_', F, rep('6u', 10)), rep('6u', 10)],
  ['Authorization: Basic', j('Author', 'ization: Basic ', 'RkFLRTpGQUtF', 'cGFzc3dvcmQ='), 'RkFLRTpGQUtF'],
  ['user:pass@ in URL', j('https://', 'demo', ':', F, 'pa55word', '@', 'example.com/hook'), j(F, 'pa55word')],
  ['JSON "api_key"', j('{"api', '_key":"', F, 'apikey123456"}'), j(F, 'apikey123456')],
  ['JSON "password"', j('{"pass', 'word": "', F, 'pw 123456"}'), j(F, 'pw')],
  ['JSON "client_secret"', j('{"client', '_secret":"', F, 'cs987654"}'), j(F, 'cs987654')],
  ['token= query param', j('https://example.com/cb?', 'to', 'ken=', F, 'tokenValue123456&page=2'), j(F, 'tokenValue123456')],
  ['token= form param', j('user=demo&', 'to', 'ken=', F, 'formTok3n99'), j(F, 'formTok3n99')],
  ['x-api-key header', j('x-api', '-key: ', F, 'hdr1234567890'), j(F, 'hdr1234567890')],
];
// Ordinary error text that must come through unchanged.
const NEGATIVE = [
  'HTTP Request: Request failed with status code 401 (Unauthorized)',
  'The password is too short. Use at least 12 characters.',
  'Your access token expired; sign in again.',
  'Fetched https://example.com/api/v1/items?page=2&sort=asc',
  'Contact support@example.com about task-12 and sk-learn docs.',
  'Basic plan limit reached for workspace Akiara',
];

const setNode = byName['Set your IDs'];
const cfg = {};
for (const a of setNode.parameters.assignments.assignments) cfg[a.name] = a.value;
const redactNode = byName['Redact the error'];
if (!redactNode) { console.error('FAIL: no "Redact the error" node'); process.exit(1); }
const code = redactNode.parameters.jsCode;
const runNode = (errorTrigger) => {
  const $ = (name) => {
    const data = { 'Error trigger': errorTrigger, 'Set your IDs': cfg }[name];
    if (!data) throw new Error(`unexpected node reference: ${name}`);
    return { first: () => ({ json: data }), item: { json: data } };
  };
  const $input = { first: () => ({ json: cfg }), all: () => [{ json: cfg }] };
  return new Function('$', '$input', code)($, $input)[0].json;
};

// Downstream fields fed by the Redact node.
const downstream = (wf.connections[redactNode.name]?.main || []).flat().map((c) => byName[c.node]);
const exprs = [];
const walk = (node, obj, trail) => {
  if (typeof obj === 'string') {
    const m = obj.match(/^=\{\{\s*\$json\.([A-Za-z0-9_]+)\s*\}\}$/);
    if (m) exprs.push({ node: node.name, param: trail.join('.'), field: m[1] });
    else if (obj.includes('{{')) exprs.push({ node: node.name, param: trail.join('.'), unresolved: obj });
    return;
  }
  if (obj && typeof obj === 'object') for (const [k, v] of Object.entries(obj)) walk(node, v, trail.concat(k));
};
for (const n of downstream) walk(n, n.parameters, []);

let failed = 0;
const fail = (msg) => { console.log(`FAIL  ${msg}`); failed++; };
for (const e of exprs) if (e.unresolved) fail(`${e.node} > ${e.param}: expression not covered by this test`);
console.log(`Workflow: ${wf.name}`);
console.log(`Outbound fields: ${exprs.filter((e) => !e.unresolved).map((e) => `${e.node} > ${e.param}`).join('; ')}\n`);

const required = ['title', 'body', 'subject', 'briefMarkdown'];
for (const [name, text, needle] of CASES) {
  const shapes = {
    execution: { execution: { id: '1', error: { message: `Request failed: ${text}`, name: 'NodeApiError' }, lastNodeExecuted: 'HTTP Request', mode: 'trigger' }, workflow: { id: '1', name: 'Example failing workflow' } },
    rawMessage: { message: `Request failed: ${text}` },
    rawError: { error: { message: `Request failed: ${text}` } },
    longPrefix: { execution: { error: { message: `${'A'.repeat(90)} ${text}` }, lastNodeExecuted: 'HTTP Request' } },
  };
  const where = [];
  for (const [shape, trig] of Object.entries(shapes)) {
    const item = runNode(trig);
    for (const r of required) if (!(r in item)) where.push(`${shape}: ${r} missing`);
    for (const e of exprs) if (!e.unresolved && String(item[e.field] ?? '').includes(needle)) where.push(`${shape}: ${e.node} > ${e.param}`);
    for (const [k, v] of Object.entries(item)) if ((typeof v === 'string' ? v : JSON.stringify(v)).includes(needle)) where.push(`${shape}: field ${k}`);
    if (shape === 'execution' && (!String(item.title).includes('[REDACTED]') || !String(item.body).includes('[REDACTED]'))) where.push('title/body do not show [REDACTED]');
  }
  if (where.length) fail(`${name}: leaks in ${[...new Set(where)].slice(0, 4).join(', ')}`);
  else console.log(`PASS  ${name}`);
}
for (const text of NEGATIVE) {
  const item = runNode({ execution: { error: { message: text }, lastNodeExecuted: 'HTTP Request' } });
  if (!String(item.title).includes(text.slice(0, 100)) || String(item.body).includes('[REDACTED]')) fail(`over-redacted normal text: "${text}" -> ${item.title}`);
  else console.log(`PASS  unchanged: ${text}`);
}
console.log(`\n${CASES.length} secret formats x 4 input shapes, ${NEGATIVE.length} normal messages: ${failed ? failed + ' FAILED' : 'ALL REDACTED, NOTHING OVER-REDACTED'}`);
process.exit(failed ? 1 : 0);
