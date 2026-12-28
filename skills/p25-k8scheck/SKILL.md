---
name: p25-k8scheck
description: Audit exported Kubernetes YAML or JSON manifests locally for unpinned images, privileged containers, privilege escalation, host namespaces, missing non-root constraints, dangerous capabilities, Docker socket and hostPath mounts, missing resource limits or probes, embedded secrets, RBAC wildcards, and exposed services or TLS-free ingresses without echoing names, images, paths, or secrets.
---

# k8scheck

Use `node cli.mjs k8scheck < input.json` or the `k8scheck` MCP tool to audit an exported Kubernetes YAML (single or multi-document) or JSON manifest locally before applying it to a cluster.

## Inputs
- `manifest` (required): UTF-8 string (max 512 KiB, max 20,000 lines, max 5,000 resources) containing exported Kubernetes YAML or JSON.

## Output
Returns complete `counts` (`linesChecked`, `documentsChecked`, `workloadsChecked`, `containersChecked`, `valid`, `invalid`, `warnings`, `unpinnedImage`, `privileged`, `privilegeEscalation`, `hostNamespace`, `missingNonRoot`, `dangerousCapability`, `dockerSocketMount`, `hostPathMount`, `missingResourceLimits`, `missingProbes`, `secretExposed`, `riskyCommand`, `rbacWildcard`, `exposedNetwork`), up to 50 redacted `events` (`kind`, `line`, `documentIndex`, optional `containerIndex`, enum `flags`), and `truncated`. Never echoes resource names, namespaces, images, host paths, env keys/values, RBAC subjects, hosts, commands, or secrets.

## Boundaries
Read-only local check. Does not connect to any Kubernetes cluster, run `kubectl`, read files by path, make network calls, or modify inputs.
