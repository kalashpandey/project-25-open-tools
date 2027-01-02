---
name: p25-dnscheck
description: Audit exported BIND DNS zone files or JSON DNS record exports locally for syntax errors, CNAME conflicts, missing or weak SPF/DMARC/DKIM, missing CAA, internal IP exposure, embedded secrets, and zone hygiene issues without echoing domains, hostnames, IPs, TXT payloads, emails, or secrets.
---

# dnscheck

Use `node cli.mjs dnscheck < input.json` or the `dnscheck` MCP tool to audit an exported BIND DNS zone file or JSON DNS record array locally before applying DNS changes.

## Inputs
- `zone` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 records) containing exported BIND zone file text (`$ORIGIN`, `$TTL`, multiline `(...)` records) or a JSON DNS record array / `{ origin?, ttl?, records: [...] }` object.

## Output
Returns complete `counts` (`linesChecked`, `recordsChecked`, `valid`, `invalid`, `warnings`, `emailAuthExposure`, `networkExposure`, `secretExposed`, `zoneHygiene`), up to 50 redacted `events` (`kind`, `line`, optional `recordIndex`, enum `flags`), and `truncated`. Never echoes domain names, hostnames, IP addresses, TXT payloads, SPF/DMARC/DKIM strings, email addresses, comments, or secrets.

## Boundaries
Read-only local check. Does not perform live DNS lookups, connect to nameservers or DNS provider APIs, or modify zone files.
