---
name: p25-webhookcheck
description: Audit exported webhook delivery logs locally for failed deliveries, duplicate successes, unresolved failures, missing fields, and slow responses without exposing event IDs or payloads.
---

# webhookcheck

Use `node cli.mjs webhookcheck < input.json` or the `webhookcheck` MCP tool to inspect exported webhook delivery logs (JSON array or NDJSON).

## Inputs
- `logs` (required): UTF-8 string (max 512 KiB) containing a JSON array or NDJSON lines of `{ "event_id", "status", "latency_ms?" }` records (max 5,000 entries).
- `maxLatencyMs` (optional): Stringified positive integer threshold in milliseconds (default `"5000"`, max `300000`).

## Output
Returns complete `counts` (`total`, `succeeded`, `failed`, `missingField`, `duplicateDelivery`, `unresolvedFailure`, `slow`), up to 50 redacted `events` (1-based `index`, `status`, `latency_ms`, `flags`), and `truncated`. Never echoes `event_id`, URLs, headers, or payloads.

## Boundaries
Read-only local check. Does not send HTTP requests, replay webhooks, or modify logs.
