---
name: p25-headercheck
description: Audit exported HTTP response headers locally for missing security headers, weak directives, CORS wildcards, leaky server banners, and insecure Set-Cookie flags without exposing header values or cookies.
---

# headercheck

Use `node cli.mjs headercheck < input.json` or the `headercheck` MCP tool to inspect exported HTTP response headers (raw `curl -sI` block or JSON header map).

## Inputs
- `headers` (required): UTF-8 string (max 512 KiB) containing raw `Name: Value` HTTP headers (with optional `HTTP/...` status line) or a JSON object mapping header names to string or string-array values (max 500 entries).

## Output
Returns complete `counts` (`headersParsed`, `cookiesChecked`, `missing`, `weak`, `corsRisk`, `leaky`, `cookieIssue`), up to 50 redacted `events` (`kind`, optional 1-based `line`, enum `flags`), and `truncated`. Never echoes header values, cookie names/values, origins, or server banners.

## Boundaries
Read-only local check. Does not send HTTP requests, connect to live servers, or modify configuration.
