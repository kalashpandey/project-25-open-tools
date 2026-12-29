---
name: p25-tfcheck
description: Audit exported Terraform/OpenTofu HCL (.tf/.tfvars) or .tf.json configurations locally for open ingress CIDRs, public storage or DB exposure, disabled encryption or IMDSv1, IAM wildcard privileges, unpinned modules or providers, insecure HTTP URLs, embedded secrets, risky provisioners, and missing deletion protection without echoing resource names, CIDRs, URLs, commands, or secrets.
---

# tfcheck

Use `node cli.mjs tfcheck < input.json` or the `tfcheck` MCP tool to audit an exported Terraform or OpenTofu HCL (`.tf` / `.tfvars`) or `.tf.json` configuration locally before running `plan` or `apply`.

## Inputs
- `config` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 top-level blocks) containing exported Terraform HCL or `.tf.json` text.

## Output
Returns complete `counts` (`linesChecked`, `blocksChecked`, `resourcesChecked`, `modulesChecked`, `valid`, `invalid`, `warnings`, `openIngress`, `publicExposure`, `unencryptedResource`, `iamWildcard`, `unpinnedSource`, `insecureTransport`, `secretExposed`, `riskyProvisioner`, `missingProtection`), up to 50 redacted `events` (`kind`, `line`, optional `blockIndex`, enum `flags`), and `truncated`. Never echoes resource names, labels, bucket names, CIDRs, variable names/values, URLs, commands, or secrets.

## Boundaries
Read-only local check. Does not execute `terraform` or `tofu`, read files by path, access cloud accounts, make network calls, or modify inputs.
