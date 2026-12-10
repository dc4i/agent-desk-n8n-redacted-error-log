# Agent Desk: redacted error log for n8n (free)

A free n8n Error workflow. When another workflow fails and points its Error workflow setting here, this one redacts common secret formats (API keys, tokens, passwords, private keys, connection strings), truncates the text, and writes a short internal log (Notion and/or email).

Redaction is a safety net, not a guarantee. It masks secrets, not personal data: email addresses, phone numbers and names in an error message are left as they are. Review the output before you treat it as clean.

- Import `workflows/06-redacted-error-log.json` into n8n (Workflows > Import from file). It ships inactive, uses `REPLACE_WITH_` placeholders, and contains no credentials.
- Setup notes: `docs/06-redacted-error-log.md`
- Check the workflow: `python3 scripts/validate-workflows.py`
- Check the redaction: `node scripts/test-redaction.js` and `node scripts/test-redaction-formats.js` (Node, no dependencies, fake values only)
- Check the speed on huge errors: `node scripts/test-redos.js`

## Tested on live n8n

Imported and run on a local n8n 2.49.5 instance on 25 November 2026 (Europe/Warsaw).

The first run showed that `Set your IDs` does not pass the error payload through, so the Redact node only logged "Workflow error". That is fixed in this copy: it now reads the payload from the node named **Error trigger**. After the fix, redaction of common patterns passed, including long `sk-` keys, `sk-proj-…`, Bearer tokens, Slack `xox`, Notion `ntn_`, `secret_`, and `api_key` assignments. Please still review the log.

On 9 December 2026 a second test on n8n 2.49.5 found that the log title was still built from the raw error message, so a token could reach the Notion title. The title now goes through the same redaction. `scripts/test-redaction.js` checks the title, the body and the email text.

A review the same day found more formats that still came through: GitHub, AWS, Google, Stripe and Slack app tokens, bare JWTs, `Authorization: Basic`, `user:password@` in URLs, JSON `"api_key"` / `"password"` values, `token=` parameters and short `sk-` keys. These are now redacted too, and `scripts/test-redaction.js` covers each of them with fake values, plus normal error messages that must stay unchanged.

A later check found two more problems. The `user:password@` URL pattern from that fix could take about 28 seconds on a 200,000-character error, and more formats still came through. Both are fixed: the text is cut to 16,000 characters (marked in the log) before redaction, every pattern is timed on hostile input by `scripts/test-redos.js`, and private keys (with or without a type word, even without an END line), Azure keys and SAS signatures, `Cookie:` lines, URL-encoded `Authorization%3A`, generic `"key"` / `"value"` JSON, `whsec_`, `npm_`, `glpat-`, `hf_`, SendGrid, Slack and Discord webhook URLs and Telegram bot URLs are now redacted. Ordinary words that look like a key name (for example `password: must contain…`) are redacted on purpose, and a bare AWS secret key with no label cannot be recognised. Please still review the log.

On 10 December 2026 four more gaps were closed: PGP private key blocks, `Pwd=` / `Password=` in connection strings, Python-style dicts with single quotes, and JSON-escaped values with very long backslash runs. A cut at the 16,000-character cap now also drops a trailing token-like fragment. GitHub tokens are masked even when glued to other text. The `Password=` / `Pwd=` rule is deliberately broad and may also mask ordinary text such as `Password=reset`; that is the safe default. `scripts/test-redaction-formats.js` and `scripts/test-redos.js` cover each of them.

## License

MIT for this repository only (see `LICENSE`). This is a free sample of one workflow.

The paid Agent Desk n8n Human-Gate Pack is sold separately and stays under the buyer licence that comes with that purchase. Workflows 01–05 and the rest of the pack are not included here and are not licensed under MIT.

The paid pack is not listed for sale yet, so this README does not include a product URL.

---

DC4I sp. z o.o., ul. Hoża 86/410, 00-682 Warszawa, KRS 0001277254, NIP 7011339094
