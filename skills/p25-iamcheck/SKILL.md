---
name: p25-iamcheck
description: Audit exported AWS IAM, resource, or trust JSON policies locally for admin wildcards, privilege escalation actions, broad PassRole, public or unguarded service principals, insecure transport conditions, unconditional destructive actions, embedded secrets, and policy hygiene issues without echoing Sids, principals, ARNs, account IDs, actions, resources, conditions, or secrets.
---

# iamcheck

Use `node cli.mjs iamcheck < input.json` or the `iamcheck` MCP tool to audit an exported IAM identity, resource, or trust JSON policy locally before applying infrastructure changes.

## Inputs
- `policy` (required): UTF-8 JSON string (max 512 KiB, max 20,000 lines, max 5,000 statements) containing a single IAM policy object, a `PolicyDocument` wrapper, or an array of IAM policy objects.

## Output
Returns complete `counts` (`linesChecked`, `policiesChecked`, `statementsChecked`, `valid`, `invalid`, `warnings`, `wildcardAdmin`, `privilegeEscalation`, `publicExposure`, `weakCondition`, `secretExposed`, `policyHygiene`), up to 50 redacted `events` (`kind`, `line`, `policyIndex`, optional `statementIndex`, enum `flags`), and `truncated`. Never echoes policy names, `Sid` values, principals, ARNs, account IDs, actions, resources, condition values, or secrets.

## Boundaries
Read-only local check. Does not evaluate live AWS IAM account context, resolve cross-account roles, call cloud APIs, or modify inputs.
