---
name: p25-workflowcheck
description: Audit exported GitHub Actions workflow YAML locally for unpinned actions, script injection, broad or missing permissions, unsafe pull_request_target checkouts, missing job timeouts, self-hosted runners, risky run commands, embedded secrets, and deprecated workflow commands without echoing job names, step names, actions, commands, or secrets.
---

# workflowcheck

Use `node cli.mjs workflowcheck < input.json` or the `workflowcheck` MCP tool to audit a GitHub Actions workflow file locally before committing or enabling CI automation.

## Inputs
- `workflow` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 steps) containing exported GitHub Actions workflow YAML (or JSON).

## Output
Returns complete `counts` (`linesChecked`, `jobsChecked`, `stepsChecked`, `triggersChecked`, `valid`, `invalid`, `warnings`, `unpinnedAction`, `scriptInjection`, `broadPermissions`, `missingPermissions`, `unsafePrTrigger`, `missingTimeout`, `selfHostedRunner`, `riskyRun`, `secretExposed`, `deprecatedCommand`), up to 50 redacted `events` (`kind`, `line`, optional `jobIndex`, optional `stepIndex`, enum `flags`), and `truncated`. Never echoes workflow/job/step names, action repos, commands, env keys/values, URLs, or secrets.

## Boundaries
Read-only local check. Does not read files by path, execute workflows or shell commands, make network calls, or modify inputs.
