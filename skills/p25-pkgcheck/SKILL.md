---
name: p25-pkgcheck
description: Audit exported package.json manifests locally for floating versions, unpinned git/tarball/file sources, insecure HTTP transport, lifecycle install scripts, risky script commands, duplicate dependencies, embedded secrets, and missing metadata without echoing package names, commands, URLs, or secrets.
---

# pkgcheck

Use `node cli.mjs pkgcheck < input.json` or the `pkgcheck` MCP tool to audit a `package.json` manifest locally before installing dependencies or publishing packages.

## Inputs
- `manifest` (required): UTF-8 string (max 512 KiB, max 5,000 entries) containing a JSON-serialized `package.json` object.

## Output
Returns complete `counts` (`entriesChecked`, `dependenciesChecked`, `scriptsChecked`, `valid`, `invalid`, `warnings`, `floatingVersion`, `unpinnedSource`, `insecureTransport`, `installScript`, `riskyScript`, `duplicateDependency`, `secretExposed`, `missingMetadata`), up to 50 redacted `events` (`kind`, `section`, 1-based `index`, enum `flags`), and `truncated`. Never echoes package names, script names, commands, versions, URLs, or secrets.

## Boundaries
Read-only local check. Does not read files by path, run `npm`/`pnpm`/`yarn`, make network calls, or modify inputs.
