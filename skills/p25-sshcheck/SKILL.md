---
name: p25-sshcheck
description: Audit exported OpenSSH sshd_config or ssh_config text locally for weak authentication, legacy protocol v1 or weak ciphers/MACs/KEX/key algorithms, risky forwarding exposure, disabled host key verification, embedded secrets, risky commands, and session hygiene issues without echoing hosts, IPs, usernames, paths, commands, ciphers, or secrets.
---

# sshcheck

Use `node cli.mjs sshcheck < input.json` or the `sshcheck` MCP tool to audit an exported OpenSSH `sshd_config` or `ssh_config` locally before deploying host or bastion SSH changes.

## Inputs
- `config` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 directives) containing exported OpenSSH `sshd_config` or `ssh_config` text.

## Output
Returns complete `counts` (`linesChecked`, `directivesChecked`, `blocksChecked`, `valid`, `invalid`, `warnings`, `weakAuth`, `weakCrypto`, `forwardingExposure`, `hostVerification`, `secretExposed`, `riskyCommand`, `sessionHygiene`), up to 50 redacted `events` (`kind`, `line`, optional `blockIndex`, enum `flags`), and `truncated`. Never echoes hosts, IPs, usernames, file paths, commands, ciphers, or secrets.

## Boundaries
Read-only local check. Does not inspect running `sshd` processes, read `~/.ssh` files from disk, validate host key fingerprints over the network, or modify configurations.
