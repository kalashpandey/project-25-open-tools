---
name: p25-graphqlcheck
description: Audit exported GraphQL SDL schemas locally for syntax or type errors, unauthenticated mutations, sensitive queries or output fields, unbounded or cyclic lists, permissive custom scalars, embedded secrets, and schema hygiene issues without echoing type names, field names, arguments, directives, descriptions, comments, or secrets.
---

# graphqlcheck

Use `node cli.mjs graphqlcheck < input.json` or the `graphqlcheck` MCP tool to audit an exported GraphQL SDL schema locally before publishing API changes.

## Inputs
- `schema` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 definitions and fields) containing exported GraphQL SDL schema text.

## Output
Returns complete `counts` (`linesChecked`, `definitionsChecked`, `fieldsChecked`, `operationsChecked`, `valid`, `invalid`, `warnings`, `authExposure`, `sensitiveFieldExposure`, `dosRisk`, `secretExposed`, `schemaHygiene`), up to 50 redacted `events` (`kind`, `line`, optional `definitionIndex`, enum `flags`), and `truncated`. Never echoes type names, field names, argument names, directives, descriptions, comments, default values, or secrets.

## Boundaries
Read-only local check. Does not connect to a GraphQL endpoint, execute introspection queries, validate resolver implementations, or modify schema files.
