# Local CLI and MCP reference

Use Node.js 20 or later. No package install, credentials, account, API call or database is required. Start from the repository root. Run `node test.mjs` to test the CLI and server together with synthetic data.

## Quick start

The CLI reads one UTF-8 JSON object on standard input and writes one JSON object on standard output. In a POSIX shell, try these examples with fictional data.

```sh
node cli.mjs plandiff <<'JSON'
{"billing":"customer_id,status\nx1,canceled\nx2,active","access":"customer_id,access_status\nx1,paid\nx2,paid"}
JSON

node cli.mjs csvdiff <<'JSON'
{"before":"sku,price\n001,4\n002,8","after":"sku,price\n001,5\n003,3","key":"sku"}
JSON
```

Expect one conflict and one match from the first command. The second returns one each of changed, removed and added. A successful comparison exits 0 even when discrepancies need attention. Invalid tool input exits 1 with an error object on stderr. Bad CLI usage exits 2.

When one SKU appears at multiple locations, add the optional `secondKey` field. This example matches both locations and reports one price change at the second record in each file.

```sh
node cli.mjs csvdiff <<'JSON'
{"before":"sku,location,price\n001,East,4\n001,West,8","after":"price,sku,location\n5,001,East\n8,001,West","key":"sku","secondKey":"location"}
JSON
```

For a locally exported SignOffLink file named review.json, wrap the file contents as a JSON string without pasting them into a shell command.

```sh
node -e "process.stdout.write(JSON.stringify({snapshot:require('node:fs').readFileSync(0,'utf8')}))" < review.json | node cli.mjs signofflink
```

Check the sample PilotZero tour with `node cli.mjs pilotzero < examples/pilotzero.json`. It has three steps across two distinct targets. To check your own exported tour, wrap its contents in the same way as a review.

```sh
node -e "process.stdout.write(JSON.stringify({flow:require('node:fs').readFileSync(0,'utf8')}))" < tour.json | node cli.mjs pilotzero
```

Check the wrapped DemoZero example with `node cli.mjs demozero < examples/demozero.json`. For a raw image-free manifest containing only name and steps, wrap it once as shown below. Never send screenshots or the walkthrough HTML to the validator.

```sh
node -e "process.stdout.write(JSON.stringify({manifest:require('node:fs').readFileSync(0,'utf8')}))" < manifest.json | node cli.mjs demozero
```

## Inputs and results

All arguments must be nonempty strings. Send only the named fields. Maximum size is 512 KiB per field and 2 MiB per serialized CLI input or MCP request line, including JSON escaping. CSV inputs are comma-separated, with a header. Quote fields containing commas or line breaks and double embedded quotes.

| Tool | Required fields | Result |
|---|---|---|
| `demozero` | `manifest` | Step and total declared mask counts, e.g. `{"steps":2,"masks":3}` |
| `pilotzero` | `flow` | Counts of steps and distinct targets, e.g. `{"steps":3,"targets":2}` |
| `plandiff` | `billing`, `access` | Unique customer total, counts of match, review and conflict, and reason counts |
| `csvdiff` | `before`, `after`, `key` | Complete counts, up to 50 event references and a truncation flag |
| `envdiff` | `before`, `after` | Complete counts, hygiene totals, up to 50 redacted event refs (`kind`, line numbers, enum `flags`) and a truncation flag |
| `webhookcheck` | `logs` | Complete counts, up to 50 redacted event refs (`kind`, `index`, `status`, `latency_ms`, `flags`), `maxLatencyMs`, and `truncated` |
| `headercheck` | `headers` | Complete counts, up to 50 redacted event refs (`kind`, optional `line`, enum `flags`), and `truncated` |
| `leakcheck` | `text` | Complete counts (`linesChecked`, `flaggedLines`, `findings`, category totals), up to 50 redacted event refs (`kind`, `line`, enum `flags`), and `truncated` |
| `croncheck` | `schedule` | Complete counts (`linesChecked`, `jobsParsed`, `valid`, `invalid`, `warnings`, `duplicates`, `highFrequency`, `wildcardMinutePitfall`, `impossibleDate`, `riskyCommand`), up to 50 redacted event refs (`kind`, `line`, enum `flags`), and `truncated` |
| `dockercheck` | `dockerfile` | Complete counts (`linesChecked`, `instructionsParsed`, `stages`, `valid`, `invalid`, `warnings`, `unpinnedBase`, `missingUser`, `missingHealthcheck`, `secretExposed`, `riskyRun`, `addUsage`, `copyAllContext`, `insecureExpose`), up to 50 redacted event refs (`kind`, `line`, enum `flags`), and `truncated` |
| `pkgcheck` | `manifest` | Complete counts (`entriesChecked`, `dependenciesChecked`, `scriptsChecked`, `valid`, `invalid`, `warnings`, `floatingVersion`, `unpinnedSource`, `insecureTransport`, `installScript`, `riskyScript`, `duplicateDependency`, `secretExposed`, `missingMetadata`), up to 50 redacted event refs (`kind`, `section`, `index`, enum `flags`), and `truncated` |
| `workflowcheck` | `workflow` | Complete counts (`linesChecked`, `jobsChecked`, `stepsChecked`, `triggersChecked`, `valid`, `invalid`, `warnings`, `unpinnedAction`, `scriptInjection`, `broadPermissions`, `missingPermissions`, `unsafePrTrigger`, `missingTimeout`, `selfHostedRunner`, `riskyRun`, `secretExposed`, `deprecatedCommand`), up to 50 redacted event refs (`kind`, `line`, optional `jobIndex`, optional `stepIndex`, enum `flags`), and `truncated` |
| `composecheck` | `compose` | Complete counts (`linesChecked`, `servicesChecked`, `valid`, `invalid`, `warnings`, `unpinnedImage`, `privileged`, `hostNamespace`, `dangerousCapability`, `weakSecurityOpt`, `rootUser`, `dockerSocketMount`, `sensitiveHostMount`, `exposedSensitivePort`, `secretExposed`, `riskyCommand`, `missingHealthcheck`, `insecureBuild`), up to 50 redacted event refs (`kind`, `line`, optional `serviceIndex`, enum `flags`), and `truncated` |
| `nginxcheck` | `config` | Complete counts (`linesChecked`, `blocksChecked`, `directivesChecked`, `valid`, `invalid`, `warnings`, `serverTokensOn`, `weakTls`, `missingTlsRedirect`, `autoindexOn`, `missingSecurityHeaders`, `corsWildcard`, `insecureProxy`, `exposedSensitivePath`, `secretExposed`, `unboundedBody`, `proxyHeaderIssue`), up to 50 redacted event refs (`kind`, `line`, enum `flags`), and `truncated` |
| `sqlcheck` | `sql` | Complete counts (`linesChecked`, `statementsChecked`, `valid`, `invalid`, `warnings`, `destructiveDdl`, `unfilteredDml`, `riskyDdl`, `excessivePrivilege`, `secretExposed`, `dangerousExec`, `unclosedTransaction`), up to 50 redacted event refs (`kind`, `line`, optional `statementIndex`, enum `flags`), and `truncated` |
| `k8scheck` | `manifest` | Complete counts (`linesChecked`, `documentsChecked`, `workloadsChecked`, `containersChecked`, `valid`, `invalid`, `warnings`, `unpinnedImage`, `privileged`, `privilegeEscalation`, `hostNamespace`, `missingNonRoot`, `dangerousCapability`, `dockerSocketMount`, `hostPathMount`, `missingResourceLimits`, `missingProbes`, `secretExposed`, `riskyCommand`, `rbacWildcard`, `exposedNetwork`), up to 50 redacted event refs (`kind`, `line`, `documentIndex`, optional `containerIndex`, enum `flags`), and `truncated` |
| `signofflink` | `snapshot` | Latest review state, version number, stage count and number of replies on this version |

**DemoZero.** Serialize an object with only `name` (1–60 characters) and `steps` (1–12 objects). Each step requires exactly `title` (1–64 characters), `body` (1–240 characters), `x` and `y` (numeric percentages from 0 to 100 inclusive) and `masks` (an integer from 0 to 50 inclusive). Use single-line plain text without control characters or bidirectional formatting controls. Lengths count Unicode code points after trimming. A valid manifest cannot establish whether sensitive pixels are covered. Review every exported image locally before sharing.

**PilotZero.** Serialize a tour containing only `name` (1–60 characters) and `steps` (an array of 1–12 objects). Each step requires `target`, `title` (1–64 characters) and `body` (1–240 characters). A step may also include `waitSeconds` as an integer from 0 to 10. Zero and omission check immediately. When any wait is positive, the result also reports `timedSteps` and `maxWaitSeconds` (largest per-step budget). Use single-line text strings without control characters or bidirectional formatting controls. Lengths count Unicode code points after trimming. A target is a case-sensitive ID of 1–48 characters beginning with an ASCII letter, followed by ASCII letters, digits, underscores or hyphens. Omit the leading hash. Repeated targets count once. Validation cannot establish whether the page contains those IDs or whether the tour works in a browser.

**PlanDiff.** Use an opaque customer_id, billing status and access_status. Export one row per customer when possible. Duplicates and missing records require review. Both CSVs need at least one data row. Each accepts up to 25,000 rows, 256 columns and 65,536 characters per field. A canceled subscription with paid access counts as a conflict. Check service periods and exceptions before acting. The tool cannot verify payment settlement or modify access.

**CSV comparison.** Optionally pass `ignoreColumns` as a JSON string containing an array of distinct, exact non-key headers, such as `"[\"updated_at\"]"`. Omit it to compare everything. Keep at least one non-key field when skipping columns. The result includes ignoredColumnCount and counts.ignored when exclusions are active. Matched rows differing only in those fields are ignored, distinct from unchanged. Mixed changes count as changed. Ignored events come last. Supply the same set of unique, trimmed, case-sensitive headers in any order. Maximum 128 columns, 128 characters per header or key name, 20,000 records and 16,384 characters per field. Keys are trimmed and case-sensitive. For a single key omit `secondKey`. When provided, it must name a different column present in both snapshots. Matching and duplicate checks then use the entire pair, preserving leading zeros and component boundaries. A blank value in either key column marks that row as blank. Changing a key can produce a removal and addition. Non-key values are compared as text after line-ending normalization. Duplicate counts include every repeated row on its own side. A single row opposite duplicates is ambiguous. Blank keys are separate. None of these are paired. Event references use one-based logical record numbers including the header and ignored empty lines. A quoted multiline field stays in one record. If truncated is true, some event details have been omitted. Counts remain complete.

**EnvDiff.** Supply `before` (reference `.env` text) and `after` (target `.env` text), each valid UTF-8 up to 512 KiB, 5,000 entries and 16,384 characters per value. Supports optional `export ` prefix, `#` comments, inline comments, and single-, double- (with `\n`, `\r`, `\t`, `\"`, `\\` escapes), or backtick-quoted multiline values. Key names must match `^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`. Optionally pass `ignoreKeys` as a JSON string array of up to 128 distinct valid key names to count separately as `ignored` (placed last). Detects `missing`, `extra`, `changed`, `unchanged`, `duplicate`, `ambiguous`, plus hygiene flags `empty`, `placeholder`, `mode_mismatch` (`sk_test_`/`pk_test_`/`rk_test_`/`whsec_test_` vs `_live_`, or remote URL replaced with `localhost`/`127.0.0.1`), and `quoted_whitespace`. CLI and MCP results omit both values and key names (returning line numbers, counts, and flags only). Never sends values, prefixes, lengths, or hashes.

**WebhookCheck.** Supply `logs` as a UTF-8 JSON array or NDJSON string of 1–5,000 delivery records (`event_id`, `status`, optional `latency_ms`) up to 512 KiB, and optional `maxLatencyMs` (`"1"`–`"300000"`, default `"5000"`). Reports delivery totals, duplicate successes, unresolved failures, missing fields, and slow responses using 1-based record indices without echoing event IDs, URLs, or payloads.

**HeaderCheck.** Supply `headers` as raw HTTP response header text (optional `HTTP/...` status line plus `Name: Value` lines) or a JSON object mapping header names to string or string-array values (1–500 entries, up to 512 KiB UTF-8, max 16,384 characters per value). Checks for missing baseline headers (`missing_hsts`, `missing_csp`, `missing_xcto`, `missing_frame_protection`, `missing_referrer_policy`), weak settings (`weak_hsts_max_age`, `unsafe_csp_directive`, `invalid_xcto`, `weak_x_frame_options`), CORS wildcards (`cors_wildcard_origin`, `cors_wildcard_with_credentials`), leaky banners (`leaky_server_header`), and `Set-Cookie` flags (`cookie_missing_secure`, `cookie_missing_httponly`, `cookie_missing_samesite`, `cookie_samesite_none_without_secure`). Returns counts, up to 50 redacted event refs (`kind`, optional 1-based `line`, `flags`), and `truncated` without echoing header values, cookies, origins, or server banners.

**LeakCheck.** Supply `text` as nonempty valid UTF-8 text (up to 512 KiB, max 20,000 lines) containing exported logs, config snippets, diffs, or JSON. Scans in memory for unredacted provider API keys (`provider_key`), PEM private key headers (`private_key_block`), `Authorization` Bearer/Basic/Token headers (`auth_header`), credentialed URIs (`credential_uri`), JWT tokens (`jwt_token`), and inline secret assignments (`inline_secret`), while skipping obvious placeholders (`changeme`, `<...>`, `${...}`, `[REDACTED]`, `***`, `your_...`). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, enum `flags`), and `truncated` without echoing matched secrets, key names, URIs, or line contents.

**CronCheck.** Supply `schedule` as nonempty valid UTF-8 text (up to 512 KiB, max 20,000 lines / 5,000 jobs) containing raw crontab text (`#` comments and `KEY=value` environment assignments skipped, 5-field schedules and `@yearly`/`@annually`/`@monthly`/`@weekly`/`@daily`/`@midnight`/`@hourly`/`@reboot` macros supported) or a JSON array of cron expressions or `{ "expression", "command?" }` objects. Detects syntax errors (`invalid_syntax`, `out_of_range`, `missing_command`), impossible calendar dates (`impossible_date`, e.g., Feb 30 or Apr 31), wildcard-minute-with-fixed-hour pitfalls (`wildcard_minute_with_hour`), high-frequency cadences (`high_frequency`), normalized schedule duplicates (`duplicate_schedule`), and risky command patterns (`pipe_to_shell`, `destructive_rm`, `inline_credential`, skipping placeholders). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, enum `flags`), and `truncated` without echoing cron expressions, commands, environment lines, comments, or credentials.

**DockerCheck.** Supply `dockerfile` as nonempty valid UTF-8 Dockerfile or Containerfile text (up to 512 KiB, max 20,000 lines / 5,000 instructions). Supports multi-stage `FROM` aliases, `# escape=` directives, `#` comments, and line continuations. Detects invalid syntax/instructions (`invalid_instruction`, `instruction_before_from`, `missing_argument`, `invalid_syntax`, `invalid_expose_port`), unpinned base images (`unpinned_latest_tag`, skipping `scratch` and earlier stage aliases), root or missing final-stage `USER` (`missing_non_root_user`), missing final-stage `HEALTHCHECK` (`missing_healthcheck`), embedded secrets in `ENV`/`ARG` (`secret_in_env_or_arg`, skipping placeholders), `ADD` usage (`add_instead_of_copy`), broad context copies (`copy_all_context`), risky `RUN` commands (`pipe_to_shell`, `sudo_in_run`, `apt_without_cleanup`, `insecure_chmod`, `inline_credential`), insecure `EXPOSE` ports (`insecure_port_exposed`), and `MAINTAINER` (`deprecated_maintainer`). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, enum `flags`), and `truncated` without echoing image names, commands, arguments, `ENV`/`ARG` keys or values, or comments.

**PkgCheck.** Supply `manifest` as a nonempty valid UTF-8 JSON object string representing `package.json` (up to 512 KiB, max 5,000 entries across scripts and dependency sections). Inspects `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies`, `overrides`, `resolutions`, `scripts`, and root/publish metadata. Detects invalid entries (`invalid_specifier`, `invalid_script`), floating versions (`floating_version` for `*`, `x`, `latest`/`next`/`canary`, unbounded `>=`, or `^0.0.x`), unpinned sources (`unpinned_git_source`, `unpinned_tarball_url`, `local_file_dependency`), insecure non-localhost HTTP/git transport (`insecure_transport`), lifecycle install hooks (`lifecycle_install_script` on `preinstall`/`install`/`postinstall`), risky scripts (`pipe_to_shell`, `destructive_rm`, `insecure_chmod`, `secret_in_script`), duplicates across `dependencies` and `devDependencies`/`optionalDependencies` (`duplicate_dependency`), embedded secrets (`secret_in_specifier`, `secret_in_metadata`, skipping placeholders), and missing metadata (`missing_name`, `missing_license`, `missing_engines`). Returns counts, up to 50 redacted event refs (`kind`, `section`, 1-based `index`, enum `flags`), and `truncated` without echoing package names, script names, commands, versions, URLs, or secrets.

**WorkflowCheck.** Supply `workflow` as a nonempty valid UTF-8 GitHub Actions workflow YAML (or JSON) string (up to 512 KiB, max 20,000 lines, max 5,000 steps). Inspects `on` triggers, workflow/job `permissions`, `env`/`with` maps, reusable `uses` jobs, `runs-on`, `timeout-minutes`, and `steps`. Detects structural errors (`missing_triggers`, `missing_jobs`, `invalid_job`, `missing_runs_on`, `missing_steps`, `invalid_step`, `invalid_uses`), unpinned third-party or Docker actions (`unpinned_action`, `unpinned_docker_action` for non-40-hex-SHA refs or `:latest`/untagged Docker images, skipping `./` local actions), script injection via untrusted `github.event.*`/`github.head_ref` expressions in `run` (`script_injection`), broad or missing permissions (`broad_permissions`, `missing_permissions`), unsafe `pull_request_target`/`workflow_run` PR-head checkouts (`unsafe_pr_checkout`), missing `timeout-minutes` (`missing_timeout`), `self-hosted` runners (`self_hosted_runner`), risky `run` commands (`pipe_to_shell`, `destructive_rm`, `insecure_chmod`, `secret_in_run`), embedded secrets in `env`/`with` (`secret_in_env`, skipping `${{ ... }}` expressions and placeholders), and deprecated runner commands (`deprecated_command`). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, optional `jobIndex`, optional `stepIndex`, enum `flags`), and `truncated` without echoing workflow/job/step names, actions, commands, env keys/values, URLs, or secrets.

**ComposeCheck.** Supply `compose` as a nonempty valid UTF-8 Docker Compose YAML (or JSON) string (up to 512 KiB, max 20,000 lines, max 5,000 services). Inspects top-level `services` mappings, `image`, `build`, `privileged`, `network_mode`/`pid`/`ipc`/`userns_mode`, `cap_add`, `security_opt`, `user`, `volumes`, `ports`, `environment`, `command`/`entrypoint`, and `healthcheck`. Detects structural errors (`missing_services`, `invalid_service`, `invalid_ports`, `invalid_volumes`), unpinned `:latest` or untagged images (`unpinned_image`), insecure non-localhost HTTP/git build contexts (`insecure_build_context`), privileged containers (`privileged_container`), host namespace sharing (`host_namespace`), dangerous capabilities (`dangerous_capability`), weak security options (`weak_security_opt`), explicit root users (`root_user`), Docker socket mounts (`docker_socket_mount`), sensitive host path mounts (`sensitive_host_mount`), non-localhost sensitive port bindings (`exposed_sensitive_port`), embedded secrets in `environment` (`secret_in_env`, skipping `${...}` interpolations and placeholders), risky commands (`risky_command`), and missing healthchecks (`missing_healthcheck`). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, optional `serviceIndex`, enum `flags`), and `truncated` without echoing service names, images, volumes, ports, commands, env keys/values, URLs, or secrets.

**NginxCheck.** Supply `config` as nonempty valid UTF-8 Nginx configuration text (up to 512 KiB, max 20,000 lines, max 5,000 blocks and directives). Inspects `http`, `server`, `upstream`, and `location` blocks alongside TLS, proxy, header, and access directives. Detects directive argument errors (`invalid_directive_args`), `server_tokens on`/`build` or missing `server_tokens off` (`server_tokens_on`, `missing_server_tokens_off`), weak TLS protocols/ciphers (`weak_tls_protocol`, `weak_tls_cipher`, ignoring OpenSSL `!` exclusions), HTTP port 80 `server` blocks missing an HTTPS redirect (`missing_tls_redirect`), directory listing (`autoindex_on`), missing baseline security headers (`missing_hsts`, `missing_xcto`, `missing_frame_protection`, skipping pure redirect servers), CORS wildcards (`cors_wildcard`, `cors_wildcard_with_credentials`), non-localhost/non-upstream HTTP `proxy_pass` targets or disabled upstream TLS verification (`insecure_proxy_pass`, `proxy_ssl_verify_off`), unrestricted sensitive `location` paths like `.env`/`.git`/`nginx_status` (`exposed_sensitive_path`), embedded credentials (`secret_in_config`, skipping `$variables` and placeholders), unbounded request bodies (`unbounded_client_body`), and `proxy_pass` blocks missing `Host` or `X-Forwarded-For`/`X-Real-IP` headers (`proxy_missing_forward_headers`, skipping blocks with `include`). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, enum `flags`), and `truncated` without echoing server names, paths, upstream URLs, header values, ciphers, or secrets.

**SqlCheck.** Supply `sql` as nonempty valid UTF-8 SQL migration or DDL script text (up to 512 KiB, max 20,000 lines, max 5,000 statements). Supports `--` and `#` line comments, `/* ... */` block comments, single-quoted strings, quoted identifiers, and Postgres `$tag$...$tag$` dollar-quoted blocks. Detects statement syntax errors and unbalanced parentheses (`invalid_syntax`, `unbalanced_parens`), destructive DDL (`drop_table`, `drop_database`, `drop_schema`, `truncate_table`, `drop_column`, skipping constraint/index drops), unfiltered DML (`delete_without_where`, `update_without_where`), risky DDL and disabled integrity checks (`alter_add_not_null_no_default`, `explicit_table_lock`, `disabled_integrity_check`), excessive grants (`grant_all`, `grant_to_public`, `grant_with_grant_option`, `wildcard_host_grant`), embedded DDL passwords or provider/URI secrets (`password_in_ddl`, `secret_in_sql`, skipping placeholders), dangerous OS/file/dynamic execution (`os_command_exec`, `file_io_exec`, `dynamic_sql_exec`), and unclosed transactions (`unclosed_transaction`). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, optional `statementIndex`, enum `flags`), and `truncated` without echoing table names, column names, identifiers, queries, literals, URLs, or secrets.

**K8sCheck.** Supply `manifest` as nonempty valid UTF-8 Kubernetes YAML (single or multi-document, including `kind: List`) or JSON manifest text (up to 512 KiB, max 20,000 lines, max 5,000 resources). Inspects workloads (`Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `ReplicationController`, `Job`, `CronJob`, `PodTemplate`), `Role`/`ClusterRole`, `RoleBinding`/`ClusterRoleBinding`, `Service`, `Ingress`, `ConfigMap`, and `Secret`. Detects missing/invalid resource structure (`invalid_resource`, `missing_kind_or_api_version`, `missing_pod_spec`, `missing_containers`, `invalid_containers`, `invalid_container`), unpinned `:latest` or untagged images (`unpinned_image`, allowing pinned tags and `@sha256:` digests), privileged containers (`privileged_container`), privilege escalation (`privilege_escalation`, `unmasked_proc_mount`), host namespaces (`host_namespace` for `hostNetwork`/`hostPID`/`hostIPC` or `hostUsers: false`), missing non-root constraints (`missing_non_root`), dangerous capabilities (`dangerous_capability`), Docker/CRI socket and `hostPath` mounts (`docker_socket_mount`, `host_path_mount`), missing CPU/memory limits (`missing_resource_limits`), missing probes on long-running containers (`missing_probes`), embedded secrets in `env`, `ConfigMap`, or `Secret` (`secret_in_env`, `secret_in_configmap`, `secret_in_k8s_secret`, skipping `valueFrom`, `$(VAR)` interpolations, and placeholders), risky container commands (`risky_command`), RBAC wildcards and `cluster-admin` bindings (`rbac_wildcard`, `cluster_admin_binding`), and exposed services or TLS-free ingresses (`exposed_service`, `insecure_ingress`). Returns counts, up to 50 redacted event refs (`kind`, 1-based `line`, `documentIndex`, optional `containerIndex`, enum `flags`), and `truncated` without echoing resource names, namespaces, images, host paths, env keys/values, RBAC subjects, hosts, commands, or secrets.

**SignOffLink.** Pass the complete saved JSON as a string. A successful result reports waiting, changes or approved for the latest version. Up to three stages and 30 versions are supported. Internal hashes can detect inconsistent revisions and replies. Anyone able to rewrite the file could recompute them. Results cannot establish identity, prevent deletion or serve as legal proof of consent.

## Stdio MCP

Configure the client to start the server using an absolute path. For clients using an mcpServers object, adapt this example.

```json
{
  "mcpServers": {
    "project25": {
      "command": "node",
      "args": ["/absolute/path/to/server.mjs"]
    }
  }
}
```

For Codex TOML configuration, use the equivalent entry.

```toml
[mcp_servers.project25]
command = "node"
args = ["/absolute/path/to/server.mjs"]
```

The client sends newline-delimited JSON-RPC 2.0 over stdio. Initialize, send notifications/initialized, then use tools/list and tools/call. The server supports ping and a read-only tool subset for 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05. Send one message per line. Tool names and arguments match the CLI. Results use text content with serialized JSON and include structuredContent for 2025-06-18 and later. Check isError before consuming a result. Example request after initialization follows.

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"csvdiff","arguments":{"before":"sku,price\n001,4","after":"sku,price\n001,5","key":"sku"}}}
```

## Data handling

The seventeen tools process supplied text in memory. They provide no user-controlled file access, shell execution, network service, account modifications or telemetry. Tool results omit CSV values, header names, `.env` values, `.env` key names, webhook event IDs/payloads, HTTP header values/cookies, matched secrets/URIs/lines, cron expressions/commands, Dockerfile images/commands/arguments/env values, package names/scripts/URLs, workflow/job/step names/actions/commands, compose service names/images/volumes/ports/commands, Nginx server names/paths/upstream URLs/ciphers, SQL table/column names/identifiers/queries/literals, Kubernetes resource names/namespaces/images/paths/subjects, copy, comments and participant names. A client or remote model may still log or transmit the inputs and results. Prefer a local shell and redirected stdin for private data. Use synthetic examples for agent testing, minimize real inputs and keep credentials out of all files.
