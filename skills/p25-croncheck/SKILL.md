---
name: p25-croncheck
description: Audit exported crontab text or JSON schedule arrays locally for syntax errors, out-of-range fields, impossible calendar dates, wildcard-minute pitfalls, high-frequency cadences, duplicates, and risky commands without echoing schedules or commands.
---

# croncheck

Use `node cli.mjs croncheck < input.json` or the `croncheck` MCP tool to validate cron schedules locally before deploying crontabs, Kubernetes CronJobs, or workflow schedules.

## Inputs
- `schedule` (required): UTF-8 string (max 512 KiB, max 20,000 lines / 5,000 jobs) containing raw crontab text or a JSON array of cron expressions or `{ "expression", "command?" }` objects.

## Output
Returns complete `counts` (`linesChecked`, `jobsParsed`, `valid`, `invalid`, `warnings`, `duplicates`, `highFrequency`, `wildcardMinutePitfall`, `impossibleDate`, `riskyCommand`), up to 50 redacted `events` (`kind`, 1-based `line`, enum `flags`), and `truncated`. Never echoes cron expressions, commands, environment lines, comments, or inline credentials.

## Boundaries
Read-only local check. Does not read files by path, execute scheduled commands, make network calls, or modify inputs.
