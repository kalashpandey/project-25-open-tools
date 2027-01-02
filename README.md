# Project 25 • Open Tools

Run twenty-four read-only checks on local exports. Start with the synthetic examples. No package installation, cloud account or API key required.

| Workflow | What you get | Agent instructions |
|---|---|---|
| [CSV Compare](https://github.com/kalashpandey/csv-compare) | Added, removed and changed rows, duplicate keys and uncertain matches | [csvdiff](skills/p25-csvdiff/SKILL.md) |
| [PlanDiff](https://github.com/kalashpandey/plandiff) | Counts of discrepancies between billing and app access | [plandiff](skills/p25-plandiff/SKILL.md) |
| [SignOffLink](https://github.com/kalashpandey/signofflink) | Current review stage, reply count and consistency check | [signofflink](skills/p25-signofflink/SKILL.md) |
| [PilotZero](https://github.com/kalashpandey/pilotzero) | Product tour validation with step and distinct target counts | [pilotzero](skills/p25-pilotzero/SKILL.md) |
| [DemoZero](demozero/README.md) | Validate an image-free walkthrough and count its steps and declared masks | [demozero](skills/p25-demozero/SKILL.md) |
| [EnvDiff](envdiff/README.md) | Compare `.env` snapshots for missing, extra, duplicate, placeholder, and mode-mismatched keys without exposing values | [envdiff](skills/p25-envdiff/SKILL.md) |
| WebhookCheck | Audit exported webhook delivery logs for failures, duplicate successes, unresolved failures, and slow responses without exposing event IDs or payloads | [webhookcheck](skills/p25-webhookcheck/SKILL.md) |
| HeaderCheck | Audit exported HTTP response headers for missing security headers, weak directives, CORS wildcards, leaky server banners, and insecure `Set-Cookie` flags without echoing values | [headercheck](skills/p25-headercheck/SKILL.md) |
| LeakCheck | Scan exported logs, configs, diffs, or JSON text locally for unredacted provider keys, private key blocks, auth headers, credential URIs, JWTs, and inline secrets without echoing matched values | [leakcheck](skills/p25-leakcheck/SKILL.md) |
| CronCheck | Audit exported crontab text or JSON schedule arrays locally for syntax errors, out-of-range fields, impossible dates, wildcard-minute pitfalls, high-frequency cadences, duplicates, and risky commands without echoing schedules or commands | [croncheck](skills/p25-croncheck/SKILL.md) |
| DockerCheck | Audit exported Dockerfile or Containerfile text locally for unpinned base images, root final stages, missing healthchecks, embedded secrets, `ADD` misuse, broad context copies, risky `RUN` commands, and insecure `EXPOSE` ports without echoing images or commands | [dockercheck](skills/p25-dockercheck/SKILL.md) |
| PkgCheck | Audit exported `package.json` manifests locally for floating versions, unpinned git/tarball/file sources, insecure HTTP transport, lifecycle install scripts, risky script commands, duplicate dependencies, embedded secrets, and missing metadata without echoing package names, commands, or URLs | [pkgcheck](skills/p25-pkgcheck/SKILL.md) |
| WorkflowCheck | Audit exported GitHub Actions workflow YAML locally for unpinned actions, script injection, broad or missing permissions, unsafe `pull_request_target` checkouts, missing job timeouts, self-hosted runners, risky `run` commands, embedded secrets, and deprecated workflow commands without echoing names, actions, commands, or secrets | [workflowcheck](skills/p25-workflowcheck/SKILL.md) |
| ComposeCheck | Audit exported Docker Compose YAML locally for unpinned images, privileged containers, host namespaces, dangerous capabilities, weak security options, root users, Docker socket or sensitive host mounts, exposed sensitive ports, embedded secrets, risky commands, missing healthchecks, and insecure build contexts without echoing names, images, volumes, ports, or secrets | [composecheck](skills/p25-composecheck/SKILL.md) |
| NginxCheck | Audit exported Nginx configuration text locally for `server_tokens` exposure, weak TLS protocols or ciphers, missing HTTPS redirects, `autoindex`, missing security headers, CORS wildcards, insecure HTTP `proxy_pass` targets, exposed sensitive paths, embedded secrets, unbounded request bodies, and missing proxy forwarding headers without echoing server names, paths, upstream URLs, headers, ciphers, or secrets | [nginxcheck](skills/p25-nginxcheck/SKILL.md) |
| SqlCheck | Audit exported SQL migration or DDL scripts locally for destructive DDL, unfiltered `DELETE`/`UPDATE`, risky table alterations or disabled integrity checks, excessive `GRANT` privileges, embedded passwords or provider secrets, dangerous OS/file execution, and unclosed transactions without echoing table names, columns, queries, or secrets | [sqlcheck](skills/p25-sqlcheck/SKILL.md) |
| K8sCheck | Audit exported Kubernetes YAML or JSON manifests locally for unpinned images, privileged containers, privilege escalation, host namespaces, missing non-root constraints, dangerous capabilities, Docker socket and `hostPath` mounts, missing resource limits or probes, embedded secrets, risky commands, RBAC wildcards, and exposed services or TLS-free ingresses without echoing names, images, paths, or secrets | [k8scheck](skills/p25-k8scheck/SKILL.md) |
| TfCheck | Audit exported Terraform/OpenTofu HCL (`.tf`/`.tfvars`) or `.tf.json` configurations locally for open ingress CIDRs, public storage or DB exposure, disabled encryption or IMDSv1, IAM wildcard privileges, unpinned modules or providers, insecure HTTP URLs, embedded secrets, risky provisioners, and missing deletion protection without echoing resource names, CIDRs, URLs, commands, or secrets | [tfcheck](skills/p25-tfcheck/SKILL.md) |
| OpenApiCheck | Audit exported OpenAPI (3.0/3.1) or Swagger (2.0) YAML or JSON specifications locally for insecure HTTP servers or OAuth URLs, missing or weak authentication, sensitive query/path parameters, embedded secrets, unbounded or wildcard schemas, missing error responses, unresolved `$ref` pointers, and missing metadata without echoing paths, URLs, parameter names, schema names, examples, or secrets | [openapicheck](skills/p25-openapicheck/SKILL.md) |
| IamCheck | Audit exported AWS IAM, resource, or trust JSON policies locally for admin wildcards, privilege escalation actions, broad `PassRole`, public or unguarded service principals, insecure transport conditions, unconditional destructive actions, embedded secrets, and policy hygiene issues without echoing `Sid`s, principals, ARNs, account IDs, actions, resources, conditions, or secrets | [iamcheck](skills/p25-iamcheck/SKILL.md) |
| SshCheck | Audit exported OpenSSH `sshd_config` or `ssh_config` text locally for weak authentication, legacy protocol v1 or weak ciphers/MACs/KEX/key algorithms, risky forwarding exposure, disabled host key verification, embedded secrets, risky commands, and session hygiene issues without echoing hosts, IPs, usernames, paths, commands, ciphers, or secrets | [sshcheck](skills/p25-sshcheck/SKILL.md) |
| SystemdCheck | Audit exported systemd unit files (`.service`, `.socket`, `.timer`) locally for root execution, missing sandboxing, dangerous capabilities, permissive sockets, embedded secrets, risky `ExecStart` commands, and unit hygiene issues without echoing unit names, descriptions, users, paths, commands, env vars, or secrets | [systemdcheck](skills/p25-systemdcheck/SKILL.md) |
| GraphQLCheck | Audit exported GraphQL SDL schemas locally for syntax or type errors, unauthenticated mutations, sensitive queries or output fields, unbounded or cyclic lists, permissive custom scalars, embedded secrets, and schema hygiene issues without echoing type names, field names, arguments, directives, descriptions, comments, or secrets | [graphqlcheck](skills/p25-graphqlcheck/SKILL.md) |
| DnsCheck | Audit exported BIND DNS zone files or JSON DNS record exports locally for syntax errors, CNAME conflicts, missing or weak SPF/DMARC/DKIM, missing CAA, internal IP exposure, embedded secrets, and zone hygiene issues without echoing domains, hostnames, IPs, TXT payloads, emails, or secrets | [dnscheck](skills/p25-dnscheck/SKILL.md) |

DemoZero and EnvDiff are included in this combined package. Each linked repository runs independently. CSV Compare, PilotZero and EnvDiff include their browser apps. PlanDiff and SignOffLink include local checks for exports from the linked demos. Use this combined package when you want all six tools in one MCP server.

## Try it

**CSV Compare** · Open `demo/index.html` in a modern browser or serve the demo folder on localhost. Change one fictional price, compare and inspect the corresponding record numbers. The demo reads pasted CSV in memory and has no network dependency. To share a demo, serve only the demo folder on static hosting you control.

**PilotZero** · Serve the [tour builder](pilotzero/README.md) from its own directory. With Python 3 installed, run `python3 -m http.server 8000 --bind 127.0.0.1 --directory pilotzero` from this folder. Open [the local builder](http://127.0.0.1:8000/) and create a tour. Each target should match one visible `data-pilot-id` attribute on the destination page. Steps can revisit the same target. Test the tour in a browser after validating the JSON.

**EnvDiff** · Serve [EnvDiff](envdiff/README.md) from its own directory with `python3 -m http.server 8000 --bind 127.0.0.1 --directory envdiff`. Open `http://127.0.0.1:8000/` to compare reference and target `.env` files in browser memory without rendering or exporting secret values.

With Node.js 20 or later, run these commands from this folder in a POSIX terminal.

```sh
node cli.mjs csvdiff < examples/csvdiff.json
node cli.mjs plandiff < examples/plandiff.json
node cli.mjs signofflink < examples/signofflink.json
node cli.mjs pilotzero < examples/pilotzero.json
node cli.mjs demozero < examples/demozero.json
node cli.mjs envdiff < examples/envdiff.json
node cli.mjs webhookcheck < examples/webhookcheck.json
node cli.mjs headercheck < examples/headercheck.json
node cli.mjs leakcheck < examples/leakcheck.json
node cli.mjs croncheck < examples/croncheck.json
node cli.mjs dockercheck < examples/dockercheck.json
node cli.mjs pkgcheck < examples/pkgcheck.json
node cli.mjs workflowcheck < examples/workflowcheck.json
node cli.mjs composecheck < examples/composecheck.json
node cli.mjs nginxcheck < examples/nginxcheck.json
node cli.mjs sqlcheck < examples/sqlcheck.json
node cli.mjs k8scheck < examples/k8scheck.json
node cli.mjs tfcheck < examples/tfcheck.json
node cli.mjs openapicheck < examples/openapicheck.json
node cli.mjs iamcheck < examples/iamcheck.json
node cli.mjs sshcheck < examples/sshcheck.json
node cli.mjs systemdcheck < examples/systemdcheck.json
node cli.mjs graphqlcheck < examples/graphqlcheck.json
node cli.mjs dnscheck < examples/dnscheck.json
node test.mjs
node csvdiff.test.mjs
node envdiff.test.mjs
node webhookcheck.test.mjs
node headercheck.test.mjs
node leakcheck.test.mjs
node croncheck.test.mjs
node dockercheck.test.mjs
node pkgcheck.test.mjs
node workflowcheck.test.mjs
node composecheck.test.mjs
node nginxcheck.test.mjs
node sqlcheck.test.mjs
node k8scheck.test.mjs
node tfcheck.test.mjs
node openapicheck.test.mjs
node iamcheck.test.mjs
node sshcheck.test.mjs
node systemdcheck.test.mjs
node graphqlcheck.test.mjs
node dnscheck.test.mjs
```

Expect one changed, one added and one removed record, then one conflict and one match, then a waiting review. The PilotZero example reports three steps, two distinct targets and one configured wait of three seconds. Set Wait for target for late-loading content. Omit waitSeconds for an immediate check. The DemoZero example reports two steps and three declared masks. Inspect every exported screenshot yourself before sharing. The validator cannot assess redaction.

The tools summarize discrepancies. They cannot infer intent, take payments, sign documents or change access.

## Connect an agent

[API and configuration](API.md) lists the exact JSON inputs. Use the CLI directly, or start server.mjs as a local stdio MCP server. Start with synthetic inputs. A remote agent may retain tool arguments even when the server runs locally.

* **Codex** — point the project MCP configuration to the absolute server path using the TOML example. For project skills, place the five p25 folders from skills under .agents/skills.
* **Claude Code** — use the mcpServers example in a reviewed project .mcp.json and the individual skill folders under .claude/skills.
* **Cursor** — adapt the JSON example in .cursor/mcp.json. The same skill files can be used as workspace instructions or through supported agent skills.
* **OpenClaw** — expose the individual SKILL.md folders in workspace skills and use the CLI with the repository root set. Use stdio only with a compatible bridge.

Review configuration before enabling it. Keep the checkout available. The stdio protocol and example calls were tested. Native client behavior depends on the installed version.

## Development

Edit the demo sources and run node demo/build.mjs to regenerate the offline page with integrity hashes. Check the generated diff, browser flow and test suite. All runtime logic is included. No analytics or hosted service is bundled. See [contributor notes](CONTRIBUTING.md).

## License

[MIT](LICENSE) · Copyright 2026 Kalash Pandey. Retain the copyright and permission notice when reusing or distributing the toolkit. The license covers this collection only.

## Multi-location inventory

Try [CSV Compare](https://p25-csv-compare.heapedfox32.chatgpt.site/) and choose **Multi-location example**. SKU 001 occurs at two warehouses. With both keys selected, the sample shows one stock change, one addition, one removal and two unchanged rows. A new location for an item is reported as a removal and an addition. No transfer is inferred.

Open two UTF-8 CSV files up to 512 KiB each or paste the exports. Enter the exact column names. Omit the second key if the first identifies each row. **Save redacted JSON** includes totals and record numbers across all filters without exporting headers or cell values. This browser download lists up to 200 findings within the report size limit. Check the truncation flag before sharing. Totals include all rows. See [API examples](API.md) for the optional secondKey in the CLI and MCP.

## Skip volatile CSV columns

In the basic browser example, open **Skip columns**, select **stock** and compare. One row has a price change and another changed only in stock. Check **Skipped only** to see the latter. Editing either file or key clears the selection.

For the CLI and MCP, send the optional `ignoreColumns` field as a JSON string. Keep at least one non-key comparison column. Both files still need matching headers. Try this in a POSIX shell.

```sh
node cli.mjs csvdiff <<'JSON'
{"before":"sku,price,updated_at\n1,8,Mon\n2,4,Mon","after":"sku,price,updated_at\n1,8,Tue\n2,6,Tue","key":"sku","ignoreColumns":"[\"updated_at\"]"}
JSON
```

Expect one changed row and one ignored row. Skipped-only differences are counted separately and placed after other findings. The redacted summary includes the number of excluded columns without identifying them.

## Release Watch

Search observed AI release announcements locally by provider, keyword and date. [Commands and coverage](release-watch/README.md).
