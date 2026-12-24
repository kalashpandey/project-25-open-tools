---
name: p25-dockercheck
description: Audit exported Dockerfile or Containerfile text locally for unpinned base images, root final stages, missing healthchecks, embedded secrets in ENV/ARG/RUN, ADD misuse, broad build-context copies, risky RUN commands, and insecure EXPOSE ports without echoing images, commands, or values.
---

# dockercheck

Use `node cli.mjs dockercheck < input.json` or the `dockercheck` MCP tool to audit Dockerfiles or Containerfiles locally before building or deploying container images.

## Inputs
- `dockerfile` (required): UTF-8 string (max 512 KiB, max 20,000 lines / 5,000 instructions) containing exported Dockerfile or Containerfile text.

## Output
Returns complete `counts` (`linesChecked`, `instructionsParsed`, `stages`, `valid`, `invalid`, `warnings`, `unpinnedBase`, `missingUser`, `missingHealthcheck`, `secretExposed`, `riskyRun`, `addUsage`, `copyAllContext`, `insecureExpose`), up to 50 redacted `events` (`kind`, 1-based `line`, enum `flags`), and `truncated`. Never echoes image names, commands, arguments, `ENV`/`ARG` keys or values, or comments.

## Boundaries
Read-only local check. Does not read files by path, build or run containers, make network calls, or modify inputs.
