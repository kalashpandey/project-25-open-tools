import {reconcile} from './engines/plandiff.mjs'
import './engines/signofflink.js'
import './engines/pilotzero.js'
import './engines/demozero.js'
import {compare} from './engines/csvdiff.mjs'
import {compareEnv} from './engines/envdiff.mjs'
import {checkWebhooks} from './engines/webhookcheck.mjs'
import {checkHeaders} from './engines/headercheck.mjs'
import {checkLeaks} from './engines/leakcheck.mjs'
import {checkCron} from './engines/croncheck.mjs'
import {checkDocker} from './engines/dockercheck.mjs'
import {checkPkg} from './engines/pkgcheck.mjs'
import {checkWorkflow} from './engines/workflowcheck.mjs'
import {checkCompose} from './engines/composecheck.mjs'
import {checkNginx} from './engines/nginxcheck.mjs'
import {checkSql} from './engines/sqlcheck.mjs'
import {checkK8s} from './engines/k8scheck.mjs'
import {checkTf} from './engines/tfcheck.mjs'
import {checkOpenApi} from './engines/openapicheck.mjs'
import {checkIam} from './engines/iamcheck.mjs'
import {checkSsh} from './engines/sshcheck.mjs'
import {checkSystemd} from './engines/systemdcheck.mjs'
import {checkGraphql} from './engines/graphqlcheck.mjs'
import {checkDns} from './engines/dnscheck.mjs'

export const limit = 2 * 1024 * 1024
const fieldLimit = 512 * 1024

export function decode(bytes) {
  return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes))
}

const definitions = {
  demozero: {
    description: 'Validate an image-free DemoZero manifest. Return step and declared mask counts only. Review visible pixels separately.',
    fields: {manifest:'An image-free DemoZero manifest serialized as a JSON string'},
    run({manifest}) {
      const {steps} = globalThis.DemoValidate(JSON.parse(manifest))
      return {steps:steps.length, masks:steps.reduce((sum,step)=>sum+step.masks,0)}
    }
  },
  pilotzero: {
    description: 'Validate a PilotZero tour locally. Return step and distinct target counts only.',
    fields: {flow:'A PilotZero tour serialized as a JSON string'},
    run({flow}) {
      const {steps} = globalThis.PilotValidate(JSON.parse(flow))
      const timed = steps.filter(step=>step.waitSeconds)
      const result = {steps:steps.length, targets:new Set(steps.map(step=>step.target)).size}
      if (timed.length) {
        result.timedSteps = timed.length
        result.maxWaitSeconds = Math.max(...timed.map(step=>step.waitSeconds))
      }
      return result
    }
  },
  plandiff: {
    description: 'Count conflicts between billing and app access CSV snapshots. Returns totals and reason counts only.',
    fields: {billing: 'CSV with customer_id,status', access: 'CSV with customer_id,access_status'},
    run({billing,access}) {
      const counts = {match:0, review:0, conflict:0}
      const reasons = Object.create(null)
      const rows = reconcile(billing,access)
      for (const {kind,title} of rows) {
        counts[kind]++
        reasons[title] = (reasons[title] || 0) + 1
      }
      return {total:rows.length, counts, reasons}
    }
  },
  signofflink: {
    description: 'Check a saved review for internal consistency and summarize its latest stage. Does not authenticate signers.',
    fields: {snapshot:'An exported SignOffLink JSON review serialized as text'},
    async run({snapshot}) {
      const doc = await globalThis.Sign.parse(snapshot)
      return {state:globalThis.Sign.state(doc), version:doc.versions.length,
        stages:doc.roles.length, replies:doc.versions.at(-1).responses.length}
    }
  },
  csvdiff: {
    description: 'Compare two CSVs by one or two shared key columns. Return change counts and up to 50 row references without values.',
    fields: {before:'Original CSV text', after:'New CSV text', key:'Shared key column name'},
    optional: {ignoreColumns:'JSON string containing an array of distinct non-key header names to skip',secondKey:'Second distinct key column name for matching pairs'},
    run(args) {
      const ignoreColumns = args.ignoreColumns === undefined ? [] : JSON.parse(args.ignoreColumns)
      const {counts,events,truncated,ignoredColumnCount} = compare({...args,ignoreColumns})
      return {counts, ...(ignoredColumnCount ? {ignoredColumnCount} : {}), events:events.slice(0,50).map(({kind,beforeRow,afterRow})=>({kind,beforeRow,afterRow})),
        truncated:Boolean(truncated || events.length>50)}
    }
  },
  envdiff: {
    description: 'Compare two .env files for missing, extra, duplicate, placeholder, or mode-mismatched keys. Returns counts, line numbers, and flags without values or key names.',
    fields: {before:'Reference .env text', after:'Target .env text'},
    optional: {ignoreKeys:'JSON string containing an array of distinct valid key names to skip'},
    run(args) {
      const ignoreKeys = args.ignoreKeys === undefined ? [] : JSON.parse(args.ignoreKeys)
      const {counts,events,truncated,ignoredKeyCount} = compareEnv({...args,ignoreKeys})
      return {
        counts,
        ...(ignoredKeyCount ? {ignoredKeyCount} : {}),
        events: events.slice(0,50).map(({kind,beforeLine,afterLine,flags})=>({
          kind,
          ...(beforeLine !== undefined ? {beforeLine} : {}),
          ...(afterLine !== undefined ? {afterLine} : {}),
          ...(flags ? {flags} : {})
        })),
        truncated:Boolean(truncated || events.length>50)
      }
    }
  },
  webhookcheck: {
    description: 'Audit exported webhook delivery logs (JSON array or NDJSON) for failures, duplicate successes, unresolved failures, missing fields, and slow responses. Returns counts and record indices without event IDs or payloads.',
    fields: {logs:'JSON array or NDJSON string of webhook delivery records with event_id, status, and optional latency_ms'},
    optional: {maxLatencyMs:'Latency threshold in milliseconds as a string (default 5000, range 1–300000)'},
    run(args) {
      const maxLatencyMs = args.maxLatencyMs === undefined ? undefined : Number(args.maxLatencyMs)
      return checkWebhooks({logs:args.logs, ...(maxLatencyMs !== undefined ? {maxLatencyMs} : {})})
    }
  },
  headercheck: {
    description: 'Audit exported HTTP response headers (raw header text or JSON header map) for missing security headers, weak directives, CORS wildcards, leaky server headers, and insecure Set-Cookie flags without echoing values.',
    fields: {headers:'Raw HTTP response header block or JSON object mapping header names to values'},
    run(args) {
      return checkHeaders({headers:args.headers})
    }
  },
  leakcheck: {
    description: 'Scan exported logs, configs, diffs, or JSON text locally for unredacted provider keys, private key blocks, auth headers, credential URIs, JWTs, and inline secrets without echoing matched values.',
    fields: {text:'Exported log, config, diff, or JSON text to scan'},
    run(args) {
      return checkLeaks({text:args.text})
    }
  },
  croncheck: {
    description: 'Audit exported crontab text or JSON schedule arrays locally for syntax errors, out-of-range fields, impossible calendar dates, wildcard-minute pitfalls, high-frequency cadences, duplicates, and risky commands without echoing schedules or commands.',
    fields: {schedule:'Raw crontab text or JSON array of cron expressions or {expression, command?} objects'},
    run(args) {
      return checkCron({schedule:args.schedule})
    }
  },
  dockercheck: {
    description: 'Audit exported Dockerfile or Containerfile text locally for unpinned base images, root final stages, missing healthchecks, embedded secrets, ADD misuse, broad build-context copies, risky RUN commands, and insecure EXPOSE ports without echoing images, commands, or values.',
    fields: {dockerfile:'Exported Dockerfile or Containerfile text'},
    run(args) {
      return checkDocker({dockerfile:args.dockerfile})
    }
  },
  pkgcheck: {
    description: 'Audit exported package.json manifests locally for floating versions, unpinned git/tarball/file sources, insecure HTTP transport, lifecycle install scripts, risky script commands, duplicate dependencies, embedded secrets, and missing metadata without echoing package names, commands, URLs, or secrets.',
    fields: {manifest:'JSON-serialized package.json manifest text'},
    run(args) {
      return checkPkg({manifest:args.manifest})
    }
  },
  workflowcheck: {
    description: 'Audit exported GitHub Actions workflow YAML locally for unpinned actions, script injection, broad or missing permissions, unsafe pull_request_target checkouts, missing job timeouts, self-hosted runners, risky run commands, embedded secrets, and deprecated workflow commands without echoing names, actions, commands, or secrets.',
    fields: {workflow:'Exported GitHub Actions workflow YAML or JSON text'},
    run(args) {
      return checkWorkflow({workflow:args.workflow})
    }
  },
  composecheck: {
    description: 'Audit exported Docker Compose YAML locally for unpinned images, privileged containers, host namespaces, dangerous capabilities, weak security options, root users, Docker socket or sensitive host mounts, exposed sensitive ports, embedded secrets, risky commands, missing healthchecks, and insecure build contexts without echoing service names, images, volumes, ports, commands, or secrets.',
    fields: {compose:'Exported Docker Compose YAML or JSON text'},
    run(args) {
      return checkCompose({compose:args.compose})
    }
  },
  nginxcheck: {
    description: 'Audit exported Nginx configuration text locally for server_tokens exposure, weak TLS protocols or ciphers, missing HTTPS redirects, autoindex, missing security headers, CORS wildcards, insecure HTTP proxy_pass targets, exposed sensitive paths, embedded secrets, unbounded request bodies, and missing proxy forwarding headers without echoing server names, paths, upstream URLs, headers, ciphers, or secrets.',
    fields: {config:'Exported Nginx configuration text'},
    run(args) {
      return checkNginx({config:args.config})
    }
  },
  sqlcheck: {
    description: 'Audit exported SQL migration or DDL scripts locally for destructive DDL, unfiltered DELETE/UPDATE statements, risky table alterations or disabled integrity checks, excessive GRANT privileges, embedded passwords or provider secrets, dangerous OS/file execution, and unclosed transactions without echoing table names, columns, queries, or secrets.',
    fields: {sql:'Exported SQL migration or DDL script text'},
    run(args) {
      return checkSql({sql:args.sql})
    }
  },
  k8scheck: {
    description: 'Audit exported Kubernetes YAML or JSON manifests locally for unpinned images, privileged containers, privilege escalation, host namespaces, missing non-root constraints, dangerous capabilities, Docker socket and hostPath mounts, missing resource limits or probes, embedded secrets, risky commands, RBAC wildcards, and exposed services or TLS-free ingresses without echoing names, images, paths, or secrets.',
    fields: {manifest:'Exported Kubernetes YAML (single or multi-document) or JSON manifest text'},
    run(args) {
      return checkK8s({manifest:args.manifest})
    }
  },
  tfcheck: {
    description: 'Audit exported Terraform/OpenTofu HCL (.tf/.tfvars) or .tf.json configurations locally for open ingress CIDRs, public storage or DB exposure, disabled encryption or IMDSv1, IAM wildcard privileges, unpinned modules or providers, insecure HTTP URLs, embedded secrets, risky provisioners, and missing deletion protection without echoing resource names, CIDRs, URLs, commands, or secrets.',
    fields: {config:'Exported Terraform/OpenTofu HCL (.tf/.tfvars) or .tf.json configuration text'},
    run(args) {
      return checkTf({config:args.config})
    }
  },
  openapicheck: {
    description: 'Audit exported OpenAPI (3.0/3.1) or Swagger (2.0) YAML or JSON specifications locally for insecure HTTP servers or OAuth URLs, missing or weak authentication, sensitive query/path parameters, embedded secrets, unbounded or wildcard schemas, missing error responses, unresolved $ref pointers, and missing metadata without echoing paths, URLs, parameter names, schema names, examples, or secrets.',
    fields: {spec:'Exported OpenAPI (3.0/3.1) or Swagger (2.0) YAML or JSON specification text'},
    run(args) {
      return checkOpenApi({spec:args.spec})
    }
  },
  iamcheck: {
    description: 'Audit exported AWS IAM, resource, or trust JSON policies locally for admin wildcards, privilege escalation actions, broad PassRole, public or unguarded service principals, insecure transport conditions, unconditional destructive actions, embedded secrets, and policy hygiene issues without echoing Sids, principals, ARNs, account IDs, actions, resources, conditions, or secrets.',
    fields: {policy:'Exported IAM JSON policy document, PolicyDocument wrapper, or JSON array of policies'},
    run(args) {
      return checkIam({policy:args.policy})
    }
  },
  sshcheck: {
    description: 'Audit exported OpenSSH sshd_config or ssh_config text locally for weak authentication, legacy protocol v1 or weak ciphers/MACs/KEX/key algorithms, risky forwarding exposure, disabled host key verification, embedded secrets, risky commands, and session hygiene issues without echoing hosts, IPs, usernames, paths, commands, ciphers, or secrets.',
    fields: {config:'Exported OpenSSH sshd_config or ssh_config configuration text'},
    run(args) {
      return checkSsh({config:args.config})
    }
  },
  systemdcheck: {
    description: 'Audit exported systemd unit files (.service/.socket/.timer) locally for root execution, missing sandboxing, dangerous capabilities, permissive sockets, embedded secrets, risky ExecStart commands, and unit hygiene issues without echoing unit names, descriptions, users, paths, commands, env vars, or secrets.',
    fields: {unit:'Exported systemd unit configuration text'},
    run(args) {
      return checkSystemd({unit:args.unit})
    }
  },
  graphqlcheck: {
    description: 'Audit exported GraphQL SDL schemas locally for syntax or type errors, unauthenticated mutations, sensitive queries or output fields, unbounded or cyclic lists, permissive custom scalars, embedded secrets, and schema hygiene issues without echoing type names, field names, arguments, directives, descriptions, comments, or secrets.',
    fields: {schema:'Exported GraphQL SDL schema text'},
    run(args) {
      return checkGraphql({schema:args.schema})
    }
  },
  dnscheck: {
    description: 'Audit exported BIND DNS zone files or JSON DNS record exports locally for syntax errors, CNAME conflicts, missing or weak SPF/DMARC/DKIM, missing CAA, internal IP exposure, embedded secrets, and zone hygiene issues without echoing domains, hostnames, IPs, TXT payloads, emails, or secrets.',
    fields: {zone:'Exported BIND DNS zone file text or JSON DNS record export'},
    run(args) {
      return checkDns({zone:args.zone})
    }
  }
}

export const tools = Object.entries(definitions).map(([name,{description,fields,optional={}}])=>({
  name, description,
  inputSchema:{
    type:'object',
    properties:Object.fromEntries(Object.entries({...fields,...optional}).map(([key,description])=>
      [key,{type:'string',minLength:1,maxLength:['key','secondKey'].includes(key)?128:fieldLimit,description}])),
    required:Object.keys(fields), additionalProperties:false
  },
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}
}))

export const record = value => value !== null && typeof value==='object' && !Array.isArray(value)

export async function invoke(name,args) {
  const tool = tools.find(t=>t.name===name)
  if (!tool) throw new Error('Unknown tool. Choose plandiff, signofflink, csvdiff, pilotzero, demozero, envdiff, webhookcheck, headercheck, leakcheck, croncheck, dockercheck, pkgcheck, workflowcheck, composecheck, nginxcheck, sqlcheck, k8scheck, tfcheck, openapicheck, iamcheck, sshcheck, systemdcheck, graphqlcheck or dnscheck.')
  const {required,properties} = tool.inputSchema
  if (!record(args) || required.some(k=>!Object.hasOwn(args,k)) ||
    Object.entries(args).some(([k,v])=>{
      if (!Object.hasOwn(properties,k)) return true
      if (v===undefined && !required.includes(k)) return false
      return typeof v!=='string' || !v.trim() || Buffer.byteLength(v)>fieldLimit ||
        v.length>properties[k].maxLength || /\p{Cs}/u.test(v)
    })) {
    throw new Error('Supply nonempty UTF-8 strings up to 512 KiB each. Required fields are '+required.join(', ')+'.'+
      (name==='csvdiff'?' Optional secondKey. Limit each key name to 128 characters.':''))
  }
  // Never surface a parser exception containing submitted content to the client.
  try { return await definitions[name].run(args) }
  catch {
    throw new Error({
      demozero:'Check the image-free manifest format, step fields, percentage coordinates and mask counts. See API.md.',
      pilotzero:'Check the tour JSON, its name and 1–12 steps with target, title and body. See API.md.',
      plandiff:'Check CSV headers, customer IDs, amounts and row widths. See API.md.',
      signofflink:'Review failed consistency checks. Use an original SignOffLink JSON export.',
      csvdiff:'Check that both files contain the selected distinct key columns. Check excluded columns, headers, row widths and size limits. See API.md.',
      envdiff:'Check .env KEY=VALUE syntax, quote closure, key names, ignored keys and size limits. See API.md.',
      webhookcheck:'Check that logs is a valid JSON array or NDJSON of 1–5,000 records and optional maxLatencyMs is 1–300000. See API.md.',
      headercheck:'Check that headers is valid raw HTTP header text or a JSON header object with 1–500 entries. See API.md.',
      leakcheck:'Check that text is a nonempty UTF-8 string up to 512 KiB and 20,000 lines. See API.md.',
      croncheck:'Check that schedule is valid raw crontab text or a JSON array of 1–5,000 cron entries up to 512 KiB. See API.md.',
      dockercheck:'Check that dockerfile is nonempty UTF-8 Dockerfile text with at least one instruction up to 512 KiB. See API.md.',
      pkgcheck:'Check that manifest is a valid UTF-8 JSON package.json object with at most 5,000 entries up to 512 KiB. See API.md.',
      workflowcheck:'Check that workflow is valid UTF-8 GitHub Actions YAML or JSON with triggers and jobs up to 512 KiB. See API.md.',
      composecheck:'Check that compose is valid UTF-8 Docker Compose YAML or JSON up to 512 KiB. See API.md.',
      nginxcheck:'Check that config is valid UTF-8 Nginx configuration text with at least one directive or block up to 512 KiB. See API.md.',
      sqlcheck:'Check that sql is valid UTF-8 SQL text with at least one valid SQL statement up to 512 KiB. See API.md.',
      k8scheck:'Check that manifest is valid UTF-8 Kubernetes YAML or JSON with at least one resource up to 512 KiB. See API.md.',
      tfcheck:'Check that config is valid UTF-8 Terraform HCL or .tf.json with at least one block or attribute up to 512 KiB. See API.md.',
      openapicheck:'Check that spec is valid UTF-8 OpenAPI (3.0/3.1) or Swagger (2.0) YAML or JSON up to 512 KiB. See API.md.',
      iamcheck:'Check that policy is valid UTF-8 IAM policy JSON with Version/Statement up to 512 KiB. See API.md.',
      sshcheck:'Check that config is valid UTF-8 OpenSSH configuration text with at least one directive up to 512 KiB. See API.md.',
      systemdcheck:'Check that unit is valid UTF-8 systemd unit configuration text with at least one section or directive up to 512 KiB. See API.md.',
      graphqlcheck:'Check that schema is valid UTF-8 GraphQL SDL text with at least one definition up to 512 KiB. See API.md.',
      dnscheck:'Check that zone is valid UTF-8 BIND zone text or a JSON DNS record export (1–5,000 records) up to 512 KiB. See API.md.'
    }[name])
  }
}
