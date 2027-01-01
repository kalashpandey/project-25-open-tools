---
name: p25-systemdcheck
description: Audit exported systemd unit files (.service, .socket, .timer) locally for root execution, missing sandboxing, dangerous Linux capabilities, permissive sockets, embedded secrets, risky ExecStart commands, and unit hygiene issues without echoing unit names, descriptions, users, paths, commands, env vars, or secrets.
---

# systemdcheck

Use `node cli.mjs systemdcheck < input.json` or the `systemdcheck` MCP tool to audit an exported systemd unit file locally before deploying service or socket changes.

## Inputs
- `unit` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 directives) containing exported systemd unit configuration text.

## Output
Returns complete `counts` (`linesChecked`, `sectionsChecked`, `directivesChecked`, `valid`, `invalid`, `warnings`, `privilegeExposure`, `sandboxWeakness`, `networkOrCapabilityExposure`, `secretExposed`, `riskyCommand`, `unitHygiene`), up to 50 redacted `events` (`kind`, `line`, optional `sectionIndex`, enum `flags`), and `truncated`. Never echoes unit names, descriptions, users, file paths, commands, environment variables, or secrets.

## Boundaries
Read-only local check. Does not invoke `systemctl` or `systemd-analyze`, read `/etc/systemd` from disk, validate referenced binaries or users on the host, or modify unit files.
