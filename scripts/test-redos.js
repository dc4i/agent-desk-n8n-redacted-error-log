#!/usr/bin/env node
// Speed test for the redaction patterns of workflow 06. No dependencies, no network.
// Feeds every pattern, one at a time, 200,000 characters of hostile input and fails if any single
// pattern needs 100 ms or more (a slow pattern can stall n8n on a huge error message). It also times the
// whole redact() function, which caps its input at 16,000 characters before any pattern runs.
//
// Usage: node scripts/test-redos.js [path/to/06-redacted-error-log.json]
'use strict';
const fs = require('fs');
const path = require('path');
const file = process.argv[2] || path.join(__dirname, '..', 'workflows', '06-redacted-error-log.json');
const wf = JSON.parse(fs.readFileSync(file, 'utf8'));
const code = wf.nodes.find((n) => n.name === 'Redact the error').parameters.jsCode;
const src = code.slice(code.indexOf('function redact'), code.indexOf('const exec'));
const redact = new Function(src + ';return redact;')();
const pats = new Function(src.replace('for (const [re, rep] of patterns)', 'return patterns;//') + ';return redact;')()('');
if (!Array.isArray(pats) || pats.length < 20) { console.log('FAIL  could not extract the pattern list'); process.exit(1); }

const N = 200000;
const b64 = (n) => Array.from({ length: n }, (_, i) => 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/'[(i * 7) % 38]).join('');
const rep = (s) => s.repeat(Math.ceil(N / s.length)).slice(0, N);
const INPUTS = {
  'x': rep('x'), 'a1': rep('a1'), 'token': rep('token'), 'base64': b64(N), 'spaces': rep(' '), 'dashes': rep('-'),
  'PEM open + A': '-----BEGIN ' + 'PRIVATE KEY-----' + 'A'.repeat(N), 'PEM opens': rep('-----BEGIN RSA ' + 'PRIVATE KEY-----'),
  'key":" repeated': rep('"key":"'), 'escaped quotes': rep('\\"'), 'Cookie: repeated': rep('Cookie: '),
  'https:// repeated': rep('https://'), 'a:// + alnum': 'a://' + 'b'.repeat(N), 'user: + alnum': 'https://' + 'u'.repeat(N),
  'sig= repeated': rep('sig='), 'password: repeated': rep('password: '), 'Bearer repeated': rep('Bearer '),
  'Authorization repeated': rep('Authorization: '), 'Authorization%3A': rep('Authorization%3A%20'),
  'eyJ repeated': rep('eyJ'), 'sk- repeated': rep('sk-'), 'AKIA repeated': rep('AKIA'), 'hooks': rep('https://hooks.slack.com/services/'),
  'telegram': rep('api.telegram.org/bot1:'), 'discord': rep('https://discord.com/api/webhooks/1/'),
  'value": repeated': rep('{"value":'), 'newlines': rep('\n'),
  // 1.0.5: long backslash runs, braces, quotes, PGP and ODBC lookalikes
  'backslash run + quote': '\\'.repeat(N - 1) + '"', 'backslash-quote pairs': rep('\\"'), 'escaped "key": repeated': rep('\\\\"key\\\\": \\\\"'),
  'backslash run + key': '\\'.repeat(N / 2) + '"key": "' + 'a'.repeat(N / 2 - 10),
  'Pwd={ repeated': rep('Pwd={'), 'Password= repeated': rep('Password='), "'value': ' repeated": rep("'value': '"), "'key': repeated": rep("'key':"),
  'PGP begin repeated': rep('-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----'), 'PGP begin + body': '-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----' + 'A'.repeat(N),
  'single quotes': rep("'"),
};
let failed = 0, worst = 0, worstName = '';
for (const [i, [re]] of pats.entries()) {
  let max = 0, maxIn = '';
  for (const [name, text] of Object.entries(INPUTS)) {
    const t0 = process.hrtime.bigint();
    text.replace(re, '');
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    if (ms > max) { max = ms; maxIn = name; }
  }
  if (max > worst) { worst = max; worstName = `rule ${i}`; }
  const bad = max >= 100;
  if (bad) failed++;
  console.log(`${bad ? 'FAIL' : 'PASS'}  rule ${String(i).padStart(2)}  worst ${max.toFixed(1).padStart(6)} ms (${maxIn})  ${String(re).slice(0, 60)}`);
}
for (const [name, text] of Object.entries(INPUTS)) {
  const t0 = process.hrtime.bigint();
  redact(text);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  if (ms >= 100) { console.log(`FAIL  redact() on "${name}" (${N} chars): ${ms.toFixed(1)} ms`); failed++; }
}
console.log(`\n${pats.length} patterns x ${Object.keys(INPUTS).length} hostile inputs of ${N} characters, worst single pattern ${worst.toFixed(1)} ms (${worstName}): ${failed ? failed + ' FAILED' : 'ALL UNDER 100 ms'}`);
process.exit(failed ? 1 : 0);
