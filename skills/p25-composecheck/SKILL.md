---
name: p25-composecheck
description: Audit exported Docker Compose YAML locally for unpinned images, privileged containers, host namespaces, dangerous capabilities, weak security options, root users, Docker socket or sensitive host mounts, exposed sensitive ports, embedded secrets, risky commands, missing healthchecks, and insecure build contexts without echoing service names, images, volumes, ports, commands, or secrets.
---

# composecheck

Use `node cli.mjs composecheck < input.json` or the `composecheck` MCP tool to audit a `compose.yaml` or `docker-compose.yml` file locally before committing or deploying.

## Inputs
- `compose` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 services) containing exported Docker Compose YAML (or JSON).

## Output
Returns complete `counts` (`linesChecked`, `servicesChecked`, `valid`, `invalid`, `warnings`, `unpinnedImage`, `privileged`, `hostNamespace`, `dangerousCapability`, `weakSecurityOpt`, `rootUser`, `dockerSocketMount`, `sensitiveHostMount`, `exposedSensitivePort`, `secretExposed`, `riskyCommand`, `missingHealthcheck`, `insecureBuild`), up to 50 redacted `events` (`kind`, `line`, optional `serviceIndex`, enum `flags`), and `truncated`. Never echoes service names, image tags, volume paths, port numbers, commands, env keys/values, URLs, or secrets.

## Boundaries
Read-only local check. Does not read files by path, pull images, start containers, execute shell commands, make network calls, or modify inputs.
