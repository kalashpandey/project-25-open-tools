---
name: p25-nginxcheck
description: Audit exported Nginx configuration text locally for server_tokens exposure, weak TLS protocols or ciphers, missing HTTPS redirects, autoindex, missing security headers, CORS wildcards, insecure HTTP proxy_pass targets, exposed sensitive paths, embedded secrets, unbounded request bodies, and missing proxy forwarding headers without echoing server names, paths, upstream URLs, headers, ciphers, or secrets.
---

# nginxcheck

Use `node cli.mjs nginxcheck < input.json` or the `nginxcheck` MCP tool to audit an Nginx `.conf` file locally before deploying or committing.

## Inputs
- `config` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 blocks and directives) containing exported Nginx configuration text.

## Output
Returns complete `counts` (`linesChecked`, `blocksChecked`, `directivesChecked`, `valid`, `invalid`, `warnings`, `serverTokensOn`, `weakTls`, `missingTlsRedirect`, `autoindexOn`, `missingSecurityHeaders`, `corsWildcard`, `insecureProxy`, `exposedSensitivePath`, `secretExposed`, `unboundedBody`, `proxyHeaderIssue`), up to 50 redacted `events` (`kind`, `line`, enum `flags`), and `truncated`. Never echoes server names, paths, upstream URLs, header values, cipher strings, or secrets.

## Boundaries
Read-only local check. Does not read files by path, start Nginx, execute shell commands, make network calls, or modify inputs.
