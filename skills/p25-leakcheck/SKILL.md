---
name: p25-leakcheck
description: Scan exported logs, configs, diffs, or JSON text locally for unredacted provider keys, private key blocks, auth headers, credential URIs, JWTs, and inline secrets without echoing matched values.
---

# leakcheck

Use `node cli.mjs leakcheck < input.json` or the `leakcheck` MCP tool to scan exported text locally before sharing logs, configs, or diffs.

## Inputs
- `text` (required): UTF-8 string (max 512 KiB, max 20,000 lines) containing exported logs, config text, diffs, or JSON.

## Output
Returns complete `counts` (`linesChecked`, `flaggedLines`, `findings`, `providerKey`, `privateKey`, `authHeader`, `credentialUri`, `jwt`, `inlineSecret`), up to 50 redacted `events` (`kind`, 1-based `line`, enum `flags`), and `truncated`. Never echoes matched secrets, key names, URIs, or line contents.

## Boundaries
Read-only local check. Does not read files by path, make network calls, or modify inputs.
