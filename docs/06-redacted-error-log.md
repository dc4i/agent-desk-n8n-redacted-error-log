# Redacted error log

File: `workflows/06-redacted-error-log.json`  
Gate: Solo (internal log)

## What it does

This is an **Error workflow**. When another workflow fails and points its Settings → Error workflow here, this one redacts common token and key patterns, truncates the text, and writes a short Notion row and/or emails you. It does not include raw execution data or request bodies on purpose.

## What it does not do

- Repair the failed workflow
- Guarantee that every possible secret is found (redaction is a safety net, not a proof)

## Diagram

```mermaid
flowchart LR
  A[Error trigger] --> B[Set your IDs]
  B --> C[Redact the error]
  C --> D[Write Notion log]
  C --> E[Email you the redacted note]
```

## Credentials to attach

- Notion API (if you keep the Notion node)
- Email (SMTP), if you keep the email node

Create a simple Notion database with a title and a Notes (rich text) property, or disable the Notion node.

## Configuration

1. Import and save this workflow first.
2. Replace IDs.
3. In each other Agent Desk workflow you activate, set Settings → Error workflow to this one.
4. Disable Notion or Email if you only want one destination.

## After the 25 November 2026 live test

- The Redact node reads `$('Error trigger')`, not the output of Set your IDs. Leave the trigger named **Error trigger**, or edit the Code node to match the new name.
- The `writeNotion` and `notifyEmail` fields in Set your IDs are labels only. They do not disable those nodes. Turn a destination off by disabling the Notion or Email node itself.
- Redaction masks common secret formats (including `sk-` keys with hyphens, such as `sk-proj-…`, Bearer tokens, Slack `xox`, Notion `ntn_`, `secret_`, private keys, connection strings, and `api_key` / password style assignments). It does not mask personal data such as email addresses, phone numbers or names that appear in an error message. It is a safety net, not a guarantee. Review the log before you treat it as clean. Very short fragments may still not match. Stack traces and raw execution data are omitted on purpose, not stored after redaction.

## 9 December 2026 fix

- The log title is now redacted too. Before this fix it was built from the raw error message, so a token inside the error could reach the Notion title.
- Check it without n8n: `node scripts/test-redaction.js`. It feeds a fake Bearer token, `sk-` key and `xoxb-` token through the Code node and checks every field the Notion and email nodes send.

## 9 December 2026: more secret formats

- More secret formats are redacted: GitHub `gh*_` and `github_pat_` tokens, AWS `AKIA`/`ASIA` key ids and `aws_secret_access_key`, bare JWTs, Google `AIza` keys, Stripe `sk_live_`/`rk_live_`, Slack `xapp-`, `Authorization: Basic`, `user:password@` in URLs, JSON `"api_key"`/`"password"` style keys, `token=` parameters, and short `sk-` keys.
- `node scripts/test-redaction.js` checks all of these with fake values, and also checks that ordinary error text is not redacted.

## 9 December 2026: speed and more formats

- The `user:password@` URL rule was slow on very long errors. It is fixed, and the text is cut to 16,000 characters (marked in the log) before redaction runs.
- More formats: plain and unterminated private keys, Azure `AccountKey=` / `SharedAccessKey=` / `sig=`, `Cookie:` lines, URL-encoded `Authorization%3A`, generic `"key"` and `"value"` JSON, `whsec_`, `npm_`, `glpat-`, `hf_`, SendGrid, Slack and Discord webhook URLs, Telegram bot URLs.
- Tests: `node scripts/test-redaction.js`, `node scripts/test-redaction-formats.js` and `node scripts/test-redos.js`. Words that merely look like a key name are redacted on purpose; the formats test lists them as known behaviour.

## 10 December 2026: more formats

- More formats are masked: PGP private key blocks, `Pwd=` / `Password=` in connection strings, Python-style dicts with single quotes (`{'password': '…'}`, `{'value': '…'}`), and JSON-escaped values with long backslash runs.
- At the 16,000-character cap, a trailing fragment that looks like part of a token is dropped when the cut falls inside a long run of text.
- The redaction never covered personal data. Email addresses, phone numbers and names in an error message stay as they are, so read the log before you share it.

## Test plan (sample data)

1. Import this workflow and attach credentials.
2. In a throwaway workflow, add a Code node that throws `new Error('test')`, set this pack file as its Error workflow, and execute it.
3. Confirm the log or email contains the test message and does not contain credentials.
4. Do not test by pasting a real live token into a node.

## Human-only steps

None. Do not change the Code node to log `$json` from credential-bearing nodes or full HTTP responses.
