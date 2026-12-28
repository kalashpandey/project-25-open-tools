---
name: p25-sqlcheck
description: Audit exported SQL migration or DDL scripts locally for destructive DDL, unfiltered DELETE/UPDATE statements, risky table alterations or disabled integrity checks, excessive GRANT privileges, embedded passwords or provider secrets, dangerous OS/file execution, and unclosed transactions without echoing table names, columns, queries, or secrets.
---

# sqlcheck

Use `node cli.mjs sqlcheck < input.json` or the `sqlcheck` MCP tool to audit an exported `.sql` migration or DDL script locally before running it against a database.

## Inputs
- `sql` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 statements) containing exported SQL statements.

## Output
Returns complete `counts` (`linesChecked`, `statementsChecked`, `valid`, `invalid`, `warnings`, `destructiveDdl`, `unfilteredDml`, `riskyDdl`, `excessivePrivilege`, `secretExposed`, `dangerousExec`, `unclosedTransaction`), up to 50 redacted `events` (`kind`, `line`, optional `statementIndex`, enum `flags`), and `truncated`. Never echoes table names, column names, identifiers, queries, literals, URLs, or secrets.

## Boundaries
Read-only local check. Does not connect to any database, execute SQL, read files by path, make network calls, or modify inputs.
