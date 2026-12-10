#!/usr/bin/env node
// Second redaction test for the "Redacted error log" workflow (06): more secret formats, normal text that
// must stay unchanged, and a short list of KNOWN limits. No dependencies, no network.
// Every value is FAKE and assembled from pieces so secret scanners do not flag this file.
//
// Usage: node scripts/test-redaction-formats.js [path/to/06-redacted-error-log.json]
// Exit code 1 if a secret format leaks or a "must stay unchanged" message is changed.
// KNOWN items are printed but never fail the test.
'use strict';
const fs = require('fs');
const path = require('path');
const file = process.argv[2] || path.join(__dirname, '..', 'workflows', '06-redacted-error-log.json');
const wf = JSON.parse(fs.readFileSync(file, 'utf8'));
const by = Object.fromEntries(wf.nodes.map((n) => [n.name, n]));
const code = by['Redact the error'].parameters.jsCode;
const cfg = {};
for (const a of by['Set your IDs'].parameters.assignments.assignments) cfg[a.name] = a.value;
const src0 = code.slice(code.indexOf('function redact'), code.indexOf('const exec'));
const redact = new Function(src0 + ';return redact;')();
const runNode = (t) => new Function('$', '$input', code)(
  (n) => ({ first: () => ({ json: { 'Error trigger': t, 'Set your IDs': cfg }[n] }) }), { first: () => ({ json: cfg }) })[0].json;

const j = (...p) => p.join('');
const F = 'FAKE';
const BS = '\\'; // one backslash
// [name, text, [secret parts that must not appear in any output]]
const CASES = [
  ['Slack xoxb- long', j('xo', 'xb-1111111111-2222222222-', F, 'slackBOTtok'), [j(F, 'slackBOTtok')]],
  ['Slack xoxp- long', j('xo', 'xp-1111-2222-3333-', F, 'userTOKabcdef'), [j(F, 'userTOKabcdef')]],
  ['sk-proj- long', j('s', 'k-proj-', F, '_aBcD-0123456789abcdefghijkLMNOP'), [j(F, '_aBcD-0123456789abcdefghijk')]],
  ['sk-ant-', j('s', 'k-ant-api03-', F, '_xyz-0123456789ABCDEFabcdef-AA'), [j(F, '_xyz-0123456789ABCDEF')]],
  ['PEM RSA', j('-----BEGIN RSA ', 'PRIVATE KEY-----\nMII', F, 'rsaBODYline1\n', F, 'line2==\n-----END RSA ', 'PRIVATE KEY-----'), [j('MII', F, 'rsaBODYline1'), j(F, 'line2')]],
  ['PEM OPENSSH', j('-----BEGIN OPENSSH ', 'PRIVATE KEY-----\nb3Blbn', F, 'body\n-----END OPENSSH ', 'PRIVATE KEY-----'), [j('b3Blbn', F, 'body')]],
  ['PEM PKCS#8, no type word', j('-----BEGIN ', 'PRIVATE KEY-----\nMIIEv', F, 'pkcs8body\n-----END ', 'PRIVATE KEY-----'), [j('MIIEv', F, 'pkcs8body')]],
  ['PEM encrypted', j('-----BEGIN ENCRYPTED ', 'PRIVATE KEY-----\nMIIF', F, 'encbody\n-----END ENCRYPTED ', 'PRIVATE KEY-----'), [j('MIIF', F, 'encbody')]],
  ['PEM unterminated (no END)', j('-----BEGIN ', 'PRIVATE KEY-----\nMIIEv', F, 'TRUNCbody'), [j('MIIEv', F, 'TRUNCbody')]],
  ['PEM unterminated, text after', j('-----BEGIN RSA ', 'PRIVATE KEY-----\nMIIEv', F, 'cutbody\nmore lines'), [j('MIIEv', F, 'cutbody')]],
  ['Azure AccountKey=', j('DefaultEndpointsProtocol=https;AccountName=fakeacct;Account', 'Key=', F, 'azureKEY0123456789abcdef+/==;EndpointSuffix=core.windows.net'), [j(F, 'azureKEY0123456789abcdef')]],
  ['Azure SAS sig=', j('https://fake.blob.core.windows.net/c?sv=2022&', 'sig=', F, 'sasSIG0123456789%2Babc%3D'), [j(F, 'sasSIG0123456789')]],
  ['Azure SharedAccessKey=', j('Endpoint=sb://fake.servicebus.windows.net/;SharedAccessKeyName=Root;Shared', 'AccessKey=', F, 'sbKEY0123456789abc='), [j(F, 'sbKEY0123456789abc')]],
  ['postgres URL', j('postgres://fakeuser:', F, 'pgPASS123@db.example.com:5432/app'), [j(F, 'pgPASS123')]],
  ['mongodb+srv URL', j('mongodb+srv://u:', F, 'mongoPW99@cluster0.example.net/db'), [j(F, 'mongoPW99')]],
  ['redis URL, empty user', j('redis://:', F, 'redisPW77@cache:6379'), [j(F, 'redisPW77')]],
  ['URL password with %40', j('postgres://u:', F, '%40pw@x@db:5432'), [j(F, '%40pw')]],
  ['JSON escaped "apiKey"', j('{', BS, '"api', 'Key', BS, '":', BS, '"', F, 'escKEY123456', BS, '"}'), [j(F, 'escKEY123456')]],
  ['JSON double-escaped "apiKey"', j('{', BS, BS, BS, '"api', 'Key', BS, BS, BS, '":', BS, BS, BS, '"', F, 'dblKEY123456', BS, BS, BS, '"}'), [j(F, 'dblKEY123456')]],
  ['JSON spaced access_token', j('{ "access', '_token" : "', F, 'spaceTOK123" }'), [j(F, 'spaceTOK123')]],
  ['JSON camelCase keys', j('{"access', 'Token":"', F, 'camelTOK123","client', 'Secret":"', F, 'camelSEC456"}'), [j(F, 'camelTOK123'), j(F, 'camelSEC456')]],
  ['JSON generic "key"', j('"k', 'ey": "', F, 'genericKEY0123456789"'), [j(F, 'genericKEY0123456789')]],
  ['JSON generic escaped \\"key\\"', j(BS, '"k', 'ey', BS, '": ', BS, '"', F, 'genEscKEY0123456789', BS, '"'), [j(F, 'genEscKEY0123456789')]],
  ['X-Auth-Token header', j('X-Auth-', 'Token: ', F, 'xauth0123456789'), [j(F, 'xauth0123456789')]],
  ['Cookie header', j('Coo', 'kie: session=', F, 'sessCOOKIE0123456789; csrftoken=', F, 'csrf987'), [j(F, 'sessCOOKIE0123456789'), j(F, 'csrf987')]],
  ['Set-Cookie header', j('Set-Coo', 'kie: sid=', F, 'setCOOKIE0123456789; HttpOnly'), [j(F, 'setCOOKIE0123456789')]],
  ['URL-encoded Authorization%3A', j('Author', 'ization%3A%20Bearer%20', F, 'encBEARER012345'), [j(F, 'encBEARER012345')]],
  ['?access_token= URL-encoded', j('?access', '_token=', F, '%2Fenc%2Btok123'), [j(F, '%2Fenc%2Btok123')]],
  ['bearer lowercase', j('bear', 'er ', F, 'lowerBEARER0123'), [j(F, 'lowerBEARER0123')]],
  ['"Bearer ..." quoted', j('"Bear', 'er ', F, 'quotedBEARER456"'), [j(F, 'quotedBEARER456')]],
  ['api_key= then newline', j('api', '_key=\n', F, 'nextLINEkey123'), [j(F, 'nextLINEkey123')]],
  ['whsec_', j('wh', 'sec_', F, 'webhookSecret0123456789abc'), [j(F, 'webhookSecret0123456789abc')]],
  ['npm_', j('np', 'm_', F, 'npmTOKEN0123456789abcdefABCDEF'), [j(F, 'npmTOKEN0123456789abcdef')]],
  ['glpat-', j('gl', 'pat-', F, 'gitlab0123456789'), [j(F, 'gitlab0123456789')]],
  ['hf_', j('h', 'f_', F, 'huggingFACE0123456789abcd'), [j(F, 'huggingFACE0123456789abcd')]],
  ['SendGrid SG.x.y', j('S', 'G.', F, 'sendgrid01234567.', F, 'sendgridSECRET0123456789abcdef'), [j(F, 'sendgridSECRET0123456789abcdef')]],
  ['Discord webhook URL', j('https://discord', '.com/api/webhooks/123456789/', F, 'discordHOOKtok0123'), [j(F, 'discordHOOKtok0123')]],
  ['Slack webhook URL', j('https://hooks.', 'slack.com/services/T000/B000/', F, 'slackHOOK0123456789'), [j(F, 'slackHOOK0123456789')]],
  ['Telegram bot URL', j('https://api.tele', 'gram.org/bot123456:', F, 'tgBOTtok0123456789/sendMessage'), [j(F, 'tgBOTtok0123456789')]],
  ['n8n credential JSON', j('{"credentials":{"httpHeaderAuth":{"va', 'lue":"', F, 'n8nHDRval123"}}}'), [j(F, 'n8nHDRval123')]],
  ['n8n credential JSON, escaped', j('{', BS, '"va', 'lue', BS, '":', BS, '"', F, 'n8nEscVal123', BS, '"}'), [j(F, 'n8nEscVal123')]],
  ['Notion secret_', j('sec', 'ret_', F, 'notionOLD0123456789'), [j(F, 'notionOLD0123456789')]],
  ['OPENAI_API_KEY=', j('OPENAI_API', '_KEY=s', 'k-', F, 'envKEY0123456789abcdef'), [j(F, 'envKEY0123456789')]],
  ['DB_PASSWORD=', j('DB_PASS', 'WORD=', F, 'envPW123'), [j(F, 'envPW123')]],
  // 1.0.5
  ['GitHub ghp_ glued to text', j('padBBB', 'gh', 'p_', F, 'glued0123456789abcdef'), [j(F, 'glued0123456789abcdef')]],
  ['GitHub github_pat_ glued to text', j('xx', 'github', '_pat_', '11', F, 'glued_0123456789abc'), [j(F, 'glued_0123456789abc')]],
  ['PEM lowercase type word', j('-----BEGIN ec ', 'PRIVATE KEY-----\n', F, 'ecLOWbody\n-----END ec ', 'PRIVATE KEY-----'), [j(F, 'ecLOWbody')]],
  ['PGP private key block', j('-----BEGIN PGP ', 'PRIVATE KEY BLOCK-----\nlQOY', F, 'pgpBODYline1\n', F, 'pgpline2\n-----END PGP ', 'PRIVATE KEY BLOCK-----'), [j('lQOY', F, 'pgpBODYline1'), j(F, 'pgpline2')]],
  ['PGP private key block, unterminated', j('-----BEGIN PGP ', 'PRIVATE KEY BLOCK-----\nlQOY', F, 'pgpCUTbody'), [j('lQOY', F, 'pgpCUTbody')]],
  ['ODBC Pwd=', j('Server=db;Uid=app;P', 'wd=', F, 'odbcPW123;Encrypt=yes'), [j(F, 'odbcPW123')]],
  ['ODBC PWD= braced', j('Driver={X};PW', 'D={', F, 'br;aced}pw;Database=a'), [j(F, 'br'), j('aced}pw')]],
  ['Password = with spaces', j('DATABASE=x;Pass', 'word = ', F, 'spacePW9 ;'), [j(F, 'spacePW9')]],
  ['Python dict {\'value\'}', j("{'va", "lue': '", F, "pyVAL123', 'name': 'ok'}"), [j(F, 'pyVAL123')]],
  ['Python dict {\'password\'} double-quoted value', j("{'pass", "word': \"it's ", F, "pyPW456\"}"), [j(F, 'pyPW456')]],
  ['Python dict {\'api_key\'} escaped quote', j("{'api", "_key': '", F, "k\\'q789'}"), [j(F, 'k')]],
  ['Python dict {\'key\'}', j("{'k", "ey': '", F, "pyKEY0123456'}"), [j(F, 'pyKEY0123456')]],
  ['JSON escaped with 12 backslashes (apiKey)', j('{', BS.repeat(12), '"api', 'Key', BS.repeat(12), '":', BS.repeat(12), '"', F, 'bs12KEY', BS.repeat(12), '"}'), [j(F, 'bs12KEY')]],
  ['JSON escaped with 20 backslashes ("value")', j('{', BS.repeat(20), '"va', 'lue', BS.repeat(20), '": ', BS.repeat(20), '"', F, 'bs20VAL', BS.repeat(20), '"}'), [j(F, 'bs20VAL')]],
];
// Ordinary messages that must come through unchanged.
const SAME = [
  'Error at https://user@example.com/path',
  'Request to http://localhost:5678/webhook/abc failed',
  'Token limit exceeded: 4096 tokens',
  'api_key missing',
  'Key=Value pair invalid at line 3',
  'Workflow "Secret Santa": node Set failed',
  'token=; expected non-empty',
  'Skipping sk-learn and task-runner',
  'Contact support@dc4i.example, ref ASIAN-2026',
  'Order AKIA style reference AKIATEST shown',
  'Foo eyJunk.notjwt',
  'ERROR: duplicate key value violates unique constraint "users_token_key"',
  'Visit https://docs.n8n.io/try-it-out?ref=x&mode=a',
  'Timeout after 30000ms calling https://api.example.com/v1/secrets/list',
  'The design signature was rejected for item 7',
  'Cookie policy page not found (404)',
  'Disk monkey: the value 42 is out of range',
  'Unexpected end of JSON input at position 12',
  'Telegram API returned 429 for chat 12345',
  'Copied highp_float shader and github_pages config',
  'Server=db.example.com;Uid=app;Encrypt=yes;Database=orders',
  'Password reset requested for order 77',
  "{'name': 'ok', 'count': 3, 'min_value': 5}",
  'PGP signature check failed for package foo',
];
// KNOWN behaviour, not failures: ordinary words that look like a key, redacted on purpose (fail closed).
const KNOWN_OVER = [
  'Invalid token: expired',
  'The secret: do not share',
  'password: must contain a number',
  'Authorization: failed for user alice',
  'secret_santa',
  'Cookie: banner closed',
];
// KNOWN limit: a bare 40-character AWS secret with no label cannot be told from any other base64 text.
const KNOWN_LIMIT = [['bare AWS secret key, no label', j('wJalr', F, 'XUtnFEMIK7MDENGbPxRfiCYEXAMPLEKY')]];

const required = ['title', 'body', 'subject', 'briefMarkdown'];
let failed = 0;
const fail = (m) => { console.log(`FAIL  ${m}`); failed++; };
for (const [name, text, needles] of CASES) {
  const shapes = {
    execution: { execution: { error: { message: `Request failed: ${text}` }, lastNodeExecuted: 'HTTP Request' } },
    rawMessage: { message: `fail ${text}` },
    rawError: { error: { message: `fail ${text}` } },
    longPrefix: { execution: { error: { message: `${'A'.repeat(100)} ${text}` }, lastNodeExecuted: 'N' } },
  };
  const where = [];
  const direct = [redact(`m ${text} e`), redact({ message: `m ${text} e` })];
  if (direct.some((r) => needles.some((n) => r.includes(n)))) where.push('redact()');
  for (const [s, t] of Object.entries(shapes)) {
    const item = runNode(t);
    for (const r of required) if (!(r in item)) where.push(`${s}: ${r} missing`);
    for (const [k, v] of Object.entries(item)) if (needles.some((n) => String(v).includes(n))) where.push(`${s}.${k}`);
  }
  if (where.length) fail(`${name}: leaks in ${[...new Set(where)].slice(0, 4).join(', ')}`);
  else console.log(`PASS  ${name}`);
}
for (const t of SAME) {
  const r = redact(t);
  if (r !== t) fail(`over-redacted normal text: ${JSON.stringify(t)} -> ${JSON.stringify(r)}`);
  else console.log(`PASS  unchanged: ${t}`);
}
for (const t of KNOWN_OVER) console.log(`KNOWN over-redaction (accepted): ${JSON.stringify(t)} -> ${JSON.stringify(redact(t))}`);
for (const [n, t] of KNOWN_LIMIT) console.log(`KNOWN limit (not detectable): ${n}: ${redact(t) === t ? 'passes through unchanged' : 'redacted'}`);
// Hard cut (no whitespace near the 16,000-character cap): a trailing fragment that looks like a token is dropped.
{
  const big = new Function(src0.replace(/4000/g, '1000000') + ';return redact;')(); // same function, final 4000 cap lifted so the cut is visible
  const MARK = '\n… [input truncated';
  const hard = big('a'.repeat(15790) + j('gh', 'p_', F, '0a1B'.repeat(8)) + 'b'.repeat(600));
  const hardBody = hard.slice(0, hard.indexOf(MARK));
  if (hard.indexOf(MARK) < 0) fail('hard cut: no truncation marker');
  else if (/ghp_|FAKE|0a1B/.test(hardBody) || hardBody.length > 15800 - 8) fail(`hard cut: token fragment left at the cut (${hardBody.length} chars kept)`);
  else console.log(`PASS  hard cut drops the trailing token-like fragment (${hardBody.length} chars kept)`);
  const soft = big(`start ${'word '.repeat(4000)}${j('gh', 'p_', F, '0a1B'.repeat(8))}`);
  const softBody = soft.slice(0, soft.indexOf(MARK));
  if (soft.indexOf(MARK) < 0 || !/word $/.test(softBody) || softBody.length < 15800) fail('cut at whitespace: unexpected result');
  else console.log(`PASS  cut at whitespace keeps whole words (${softBody.length} chars kept)`);
}
// Input cap: huge errors are cut before redaction, and the cut is marked.
const huge = redact(`start ${'x'.repeat(200000)} ${j('gh', 'p_', F, '0a1B'.repeat(8))}`);
if (!huge.includes('[truncated]') && !huge.includes('truncated')) fail('huge input: no truncation marker');
const marked = redact(`${'word '.repeat(5000)}end`);
if (!marked.includes('truncated')) fail('long input: no truncation marker');
else console.log('PASS  long input is truncated and marked');
console.log(`\n${CASES.length} secret formats x 4 input shapes, ${SAME.length} normal messages: ${failed ? failed + ' FAILED' : 'ALL REDACTED, NOTHING OVER-REDACTED (known items listed above)'}`);
process.exit(failed ? 1 : 0);
