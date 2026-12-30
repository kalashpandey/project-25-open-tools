---
name: p25-openapicheck
description: Audit exported OpenAPI (3.0/3.1) or Swagger (2.0) YAML or JSON specifications locally for insecure HTTP servers or OAuth URLs, missing or weak authentication, sensitive query/path parameters, embedded secrets, unbounded or wildcard schemas, missing error responses, unresolved $ref pointers, and missing metadata without echoing paths, URLs, parameter names, schema names, examples, or secrets.
---

# openapicheck

Use `node cli.mjs openapicheck < input.json` or the `openapicheck` MCP tool to audit an exported OpenAPI 3.0/3.1 or Swagger 2.0 YAML/JSON specification locally before publishing docs or deploying API gateways.

## Inputs
- `spec` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 paths/operations/schemas) containing exported OpenAPI or Swagger YAML or JSON text.

## Output
Returns complete `counts` (`linesChecked`, `pathsChecked`, `operationsChecked`, `schemasChecked`, `valid`, `invalid`, `warnings`, `insecureTransport`, `missingAuth`, `weakAuth`, `sensitiveParam`, `secretExposed`, `schemaHygiene`, `missingMetadata`), up to 50 redacted `events` (`kind`, `line`, optional `pathIndex`, optional `operationIndex`, enum `flags`), and `truncated`. Never echoes path keys, server URLs, operationIds, parameter names, schema names, example values, or secrets.

## Boundaries
Read-only local check. Does not read external files or remote `$ref` URLs, invoke live API endpoints, make network calls, or modify inputs.
