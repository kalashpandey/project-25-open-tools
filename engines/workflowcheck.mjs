// SPDX-License-Identifier: MIT
// Local GitHub Actions workflow hygiene & supply-chain risk checker. Parses
// exported workflow YAML (or JSON) in memory and returns redacted counts,
// 1-based line numbers, job/step indices, and enum flags without echoing job
// names, step names, actions, commands, env keys/values, URLs, or secrets.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxSteps = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const credUriRe = /\b(?:https?|git\+https?|git\+ssh|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|[\s;|&])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|token)\s*=\s*(['"]?)([^\s'";|&]{6,})\1/gi
const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}(?:\/(?:\s|$|[;&|])|~(?:\/|\s|$)|\*|\.\.?\/?)/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i
const deprecatedCmdRe = /::(?:set-output|save-state|set-env|add-path)\b/i
const untrustedExprRe = /\b(?:github\.head_ref|github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages\.[^.\s}]+\.page_name|commits\.[^.\s}]+\.(?:message|author\.(?:name|email))|head_commit\.(?:message|author\.(?:name|email))|workflow_run\.(?:head_branch|head_repository\.full_name)))\b/i
const untrustedRefRe = /\b(?:github\.head_ref|github\.event\.pull_request\.head\.(?:sha|ref)|github\.event\.workflow_run\.head_(?:sha|branch))\b/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{\{[^}]{1,128}\}\}?|\$\{[^}]{1,64}\}?|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}?\}?)$/i
const sha40Re = /^[0-9a-f]{40}$/i
const secretKeyRe = /(?:^|[_-])(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|secret_?key|token|auth_?token|client_?secret|signing_?key|encryption_?key)(?:[_-]|$)/i
const ghaExprOnlyRe = /^\$\{\{[\s\S]*\}\}$/
const elevatedWriteScopes = new Set(['actions', 'administration', 'contents', 'packages', 'security-events'])

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function stripQuotes(value) {
  const trimmed = value.trim()
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function isPlaceholder(value) {
  const inner = stripQuotes(String(value)).trim()
  return !inner || placeholderRe.test(inner)
}

function hasSecretInText(text) {
  if (!text || typeof text !== 'string') return false
  if (providerKeyRe.test(text)) return true

  credUriRe.lastIndex = 0
  let m
  while ((m = credUriRe.exec(text)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  inlineCredRe.lastIndex = 0
  while ((m = inlineCredRe.exec(text)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  return false
}

function stripInlineComment(line) {
  let inSingle = false
  let inDouble = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") i++
        else inSingle = false
      }
    } else if (inDouble) {
      if (ch === '\\') {
        i++
      } else if (ch === '"') {
        inDouble = false
      }
    } else if (ch === "'") {
      inSingle = true
    } else if (ch === '"') {
      inDouble = true
    } else if (ch === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i).replace(/[ \t]+$/, '')
    }
  }
  if (inSingle || inDouble) {
    throw Error('Unclosed quoted string in workflow YAML.')
  }
  return line.replace(/[ \t]+$/, '')
}

function unquoteScalar(raw) {
  const s = raw.trim()
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'")
  }
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    let out = ''
    for (let i = 1; i < s.length - 1; i++) {
      const ch = s[i]
      if (ch === '\\' && i + 1 < s.length - 1) {
        const next = s[++i]
        if (next === 'n') out += '\n'
        else if (next === 'r') out += '\r'
        else if (next === 't') out += '\t'
        else out += next
      } else {
        out += ch
      }
    }
    return out
  }
  return s
}

function splitTopLevel(inner) {
  const parts = []
  let start = 0
  let inSingle = false
  let inDouble = false
  let depthBracket = 0
  let depthBrace = 0

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]
    if (inSingle) {
      if (ch === "'") {
        if (inner[i + 1] === "'") i++
        else inSingle = false
      }
    } else if (inDouble) {
      if (ch === '\\') i++
      else if (ch === '"') inDouble = false
    } else if (ch === "'") {
      inSingle = true
    } else if (ch === '"') {
      inDouble = true
    } else if (ch === '[') {
      depthBracket++
    } else if (ch === ']') {
      depthBracket--
      if (depthBracket < 0) throw Error('Unbalanced bracket in workflow YAML.')
    } else if (ch === '{') {
      depthBrace++
    } else if (ch === '}') {
      depthBrace--
      if (depthBrace < 0) throw Error('Unbalanced brace in workflow YAML.')
    } else if (ch === ',' && depthBracket === 0 && depthBrace === 0) {
      parts.push(inner.slice(start, i))
      start = i + 1
    }
  }

  if (inSingle || inDouble || depthBracket !== 0 || depthBrace !== 0) {
    throw Error('Unclosed flow collection or quote in workflow YAML.')
  }
  const tail = inner.slice(start)
  if (tail.trim() || parts.length > 0) parts.push(tail)
  return parts
}

function splitKeyVal(text) {
  let inSingle = false
  let inDouble = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") i++
        else inSingle = false
      }
    } else if (inDouble) {
      if (ch === '\\') i++
      else if (ch === '"') inDouble = false
    } else if (ch === "'") {
      inSingle = true
    } else if (ch === '"') {
      inDouble = true
    } else if (ch === ':') {
      const next = text[i + 1]
      const keyPart = text.slice(0, i).trim()
      const quotedKey = (keyPart.startsWith('"') && keyPart.endsWith('"')) || (keyPart.startsWith("'") && keyPart.endsWith("'"))
      if (next === undefined || next === ' ' || next === '\t' || quotedKey) {
        if (!keyPart) throw Error('Empty mapping key in workflow YAML.')
        return {
          key: unquoteScalar(keyPart),
          rest: text.slice(i + 1).trimStart()
        }
      }
    }
  }
  return null
}

function parseFlowOrScalar(text, lineNum, depth = 0) {
  if (depth > 16) throw Error('Workflow nesting exceeds maximum depth.')
  const trimmed = text.trim()
  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) throw Error('Unclosed flow sequence in workflow YAML.')
    const inner = trimmed.slice(1, -1).trim()
    if (!inner) return { kind: 'seq', line: lineNum, items: [] }
    const items = splitTopLevel(inner)
      .filter(part => part.trim() !== '')
      .map(part => parseFlowOrScalar(part, lineNum, depth + 1))
    return { kind: 'seq', line: lineNum, items }
  }
  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) throw Error('Unclosed flow mapping in workflow YAML.')
    const inner = trimmed.slice(1, -1).trim()
    const entries = new Map()
    if (!inner) return { kind: 'map', line: lineNum, entries }
    for (const part of splitTopLevel(inner)) {
      if (!part.trim()) continue
      const kv = splitKeyVal(part.trim())
      if (!kv) throw Error('Invalid flow mapping entry in workflow YAML.')
      entries.set(kv.key, {
        keyLine: lineNum,
        val: kv.rest ? parseFlowOrScalar(kv.rest, lineNum, depth + 1) : { kind: 'scalar', line: lineNum, value: '' }
      })
    }
    return { kind: 'map', line: lineNum, entries }
  }
  if (trimmed === '~' || trimmed === 'null') {
    return { kind: 'scalar', line: lineNum, value: '' }
  }
  return { kind: 'scalar', line: lineNum, value: unquoteScalar(trimmed) }
}

function jsonToAst(value, depth = 0) {
  if (depth > 16) throw Error('Workflow nesting exceeds maximum depth.')
  if (Array.isArray(value)) {
    return { kind: 'seq', line: 1, items: value.map(item => jsonToAst(item, depth + 1)) }
  }
  if (isPlainObject(value)) {
    const entries = new Map()
    for (const [k, v] of Object.entries(value)) {
      entries.set(k, { keyLine: 1, val: jsonToAst(v, depth + 1) })
    }
    return { kind: 'map', line: 1, entries }
  }
  if (value === null || value === undefined) {
    return { kind: 'scalar', line: 1, value: '' }
  }
  return { kind: 'scalar', line: 1, value: String(value) }
}

function parseWorkflowAst(raw) {
  const clean = raw.replace(/^\uFEFF/, '')
  const rawLines = clean.split(/\r?\n/)
  if (rawLines.length > maxLines) {
    throw Error('Supply at most 20,000 lines.')
  }

  if (clean.trimStart().startsWith('{')) {
    const parsed = JSON.parse(clean)
    if (!isPlainObject(parsed)) {
      throw Error('Expected a workflow mapping.')
    }
    return { ast: jsonToAst(parsed), linesChecked: rawLines.length }
  }

  const countIndent = line => {
    let n = 0
    while (n < line.length) {
      if (line[n] === ' ') n++
      else if (line[n] === '\t') throw Error('Tabs are not allowed for YAML indentation.')
      else break
    }
    return n
  }

  let cursor = 0

  const peekLine = () => {
    while (cursor < rawLines.length) {
      const line = rawLines[cursor]
      const trimmed = line.trim()
      if (!trimmed || trimmed.startsWith('#')) {
        cursor++
        continue
      }
      const indent = countIndent(line)
      const after = line.slice(indent)
      if (indent === 0 && (after === '---' || after === '...' || after.startsWith('--- ') || after.startsWith('... '))) {
        cursor++
        continue
      }
      const stripped = stripInlineComment(after)
      if (!stripped) {
        cursor++
        continue
      }
      return { idx: cursor, lineNum: cursor + 1, indent, stripped }
    }
    return null
  }

  const parseBlockScalar = (header, parentIndent, lineNum) => {
    const style = header[0]
    const chomp = header.includes('-') ? 'strip' : header.includes('+') ? 'keep' : 'clip'
    const collected = []
    let contentIndent = null

    while (cursor < rawLines.length) {
      const rawLine = rawLines[cursor]
      if (!rawLine.trim()) {
        collected.push('')
        cursor++
        continue
      }
      const indent = countIndent(rawLine)
      if (contentIndent === null) {
        if (indent <= parentIndent) break
        contentIndent = indent
      } else if (indent < contentIndent) {
        break
      }
      collected.push(rawLine.slice(contentIndent))
      cursor++
    }

    while (collected.length && collected[collected.length - 1] === '' && chomp !== 'keep') {
      collected.pop()
    }
    if (contentIndent === null) {
      return { kind: 'scalar', line: lineNum, value: '' }
    }
    const text = style === '|' ? collected.join('\n') : collected.map(line => line.trim()).join(' ').trim()
    const suffix = chomp === 'strip' ? '' : '\n'
    return { kind: 'scalar', line: lineNum, value: text + suffix }
  }

  const isBlockScalarHeader = s => /^[|>][+-]?[1-9]?$/.test(s) || /^[|>][1-9]?[+-]?$/.test(s)

  const parseValueAfterColon = (rest, entryIndent, blockParentIndent, lineNum, depth) => {
    if (isBlockScalarHeader(rest)) {
      return parseBlockScalar(rest, blockParentIndent, lineNum)
    }
    if (rest) {
      return parseFlowOrScalar(rest, lineNum, depth)
    }
    const next = peekLine()
    if (!next || next.indent < entryIndent) {
      return { kind: 'scalar', line: lineNum, value: '' }
    }
    const isSeqItem = next.stripped === '-' || next.stripped.startsWith('- ')
    if (next.indent === entryIndent) {
      if (isSeqItem) return parseSeq(next.indent, depth + 1)
      return { kind: 'scalar', line: lineNum, value: '' }
    }
    if (isSeqItem) return parseSeq(next.indent, depth + 1)
    return parseMap(next.indent, depth + 1)
  }

  const parseSeq = (seqIndent, depth) => {
    if (depth > 16) throw Error('Workflow nesting exceeds maximum depth.')
    const items = []
    let seqLine = null

    while (true) {
      const next = peekLine()
      if (!next || next.indent < seqIndent) break
      if (next.indent > seqIndent) {
        throw Error('Unexpected indentation in workflow sequence.')
      }
      if (next.stripped !== '-' && !next.stripped.startsWith('- ')) break

      if (seqLine === null) seqLine = next.lineNum
      cursor++

      if (next.stripped === '-') {
        const inner = peekLine()
        if (!inner || inner.indent <= seqIndent) {
          items.push({ kind: 'scalar', line: next.lineNum, value: '' })
        } else if (inner.stripped === '-' || inner.stripped.startsWith('- ')) {
          items.push(parseSeq(inner.indent, depth + 1))
        } else {
          items.push(parseMap(inner.indent, depth + 1))
        }
        continue
      }

      const rawAfterDash = next.stripped.slice(1)
      const spaces = rawAfterDash.length - rawAfterDash.trimStart().length
      const afterDash = rawAfterDash.trimStart()
      const kv = splitKeyVal(afterDash)

      if (kv) {
        const itemIndent = seqIndent + 1 + spaces
        const entries = new Map()
        const firstVal = parseValueAfterColon(kv.rest, itemIndent, seqIndent, next.lineNum, depth + 1)
        entries.set(kv.key, { keyLine: next.lineNum, val: firstVal })

        while (true) {
          const follow = peekLine()
          if (!follow || follow.indent < itemIndent) break
          if (follow.indent > itemIndent) {
            throw Error('Unexpected indentation inside sequence mapping.')
          }
          if (follow.stripped === '-' || follow.stripped.startsWith('- ')) break
          const followKv = splitKeyVal(follow.stripped)
          if (!followKv) {
            throw Error('Expected mapping entry inside sequence item.')
          }
          cursor++
          const val = parseValueAfterColon(followKv.rest, itemIndent, itemIndent, follow.lineNum, depth + 1)
          entries.set(followKv.key, { keyLine: follow.lineNum, val })
        }
        items.push({ kind: 'map', line: next.lineNum, entries })
      } else {
        items.push(parseFlowOrScalar(afterDash, next.lineNum, depth + 1))
      }
    }

    return { kind: 'seq', line: seqLine ?? 1, items }
  }

  const parseMap = (mapIndent, depth) => {
    if (depth > 16) throw Error('Workflow nesting exceeds maximum depth.')
    const entries = new Map()
    let mapLine = null

    while (true) {
      const next = peekLine()
      if (!next || next.indent < mapIndent) break
      if (next.indent > mapIndent) {
        throw Error('Unexpected indentation in workflow mapping.')
      }
      if (next.stripped === '-' || next.stripped.startsWith('- ')) break
      const kv = splitKeyVal(next.stripped)
      if (!kv) {
        throw Error('Expected key: value mapping entry in workflow YAML.')
      }
      if (mapLine === null) mapLine = next.lineNum
      cursor++
      const val = parseValueAfterColon(kv.rest, mapIndent, mapIndent, next.lineNum, depth + 1)
      entries.set(kv.key, { keyLine: next.lineNum, val })
    }

    return { kind: 'map', line: mapLine ?? 1, entries }
  }

  const first = peekLine()
  if (!first) {
    throw Error('Workflow contains no mappings.')
  }
  if (first.stripped === '-' || first.stripped.startsWith('- ')) {
    throw Error('Expected a top-level workflow mapping.')
  }
  const ast = parseMap(first.indent, 0)
  if (peekLine() !== null) {
    throw Error('Trailing unparsed content in workflow YAML.')
  }
  return { ast, linesChecked: rawLines.length }
}

function collectTriggerNames(onNode) {
  if (!onNode) return []
  if (onNode.kind === 'scalar') {
    const v = onNode.value.trim()
    return v ? [v] : []
  }
  if (onNode.kind === 'seq') {
    return onNode.items
      .filter(item => item.kind === 'scalar' && item.value.trim())
      .map(item => item.value.trim())
  }
  if (onNode.kind === 'map') {
    return Array.from(onNode.entries.keys())
  }
  return null
}

function hasBroadPermissions(permNode) {
  if (!permNode) return false
  if (permNode.kind === 'scalar') {
    return permNode.value.trim().toLowerCase() === 'write-all'
  }
  if (permNode.kind === 'map') {
    let writeCount = 0
    for (const [scope, entry] of permNode.entries.entries()) {
      if (entry.val.kind !== 'scalar') continue
      const access = entry.val.value.trim().toLowerCase()
      if (access === 'write') {
        writeCount++
        if (elevatedWriteScopes.has(scope.toLowerCase())) return true
      }
    }
    return writeCount >= 3
  }
  return false
}

function collectMapSecrets(node, outLines = []) {
  if (!node) return outLines
  if (node.kind === 'map') {
    for (const [key, entry] of node.entries.entries()) {
      if (entry.val.kind === 'scalar') {
        const val = entry.val.value.trim()
        if (!val || ghaExprOnlyRe.test(val) || isPlaceholder(val)) continue
        if (hasSecretInText(val) || providerKeyRe.test(val) ||
            (secretKeyRe.test(key) && val.length >= 6 && !/^(?:true|false|null)$/i.test(val))) {
          outLines.push(entry.keyLine)
        }
      }
    }
  }
  return outLines
}

function analyzeUsesRef(usesVal) {
  const trimmed = usesVal.trim()
  if (!trimmed) return { invalid: true, flag: 'invalid_uses' }
  if (trimmed.startsWith('./') || trimmed.startsWith('../')) {
    return { invalid: false, local: true }
  }
  if (/^docker:\/\//i.test(trimmed)) {
    const rest = trimmed.slice('docker://'.length)
    const lastSlash = rest.lastIndexOf('/')
    const tail = lastSlash === -1 ? rest : rest.slice(lastSlash + 1)
    const colon = tail.indexOf(':')
    const tag = colon === -1 ? '' : tail.slice(colon + 1)
    if (!tag || tag.toLowerCase() === 'latest') {
      return { invalid: false, unpinned: true, flag: 'unpinned_docker_action' }
    }
    return { invalid: false }
  }
  const atIdx = trimmed.indexOf('@')
  if (atIdx <= 0 || atIdx === trimmed.length - 1) {
    return { invalid: true, flag: 'invalid_uses' }
  }
  const ref = trimmed.slice(atIdx + 1).trim()
  if (!sha40Re.test(ref)) {
    return { invalid: false, unpinned: true, flag: 'unpinned_action' }
  }
  return { invalid: false }
}

function hasScriptInjection(runText) {
  const exprRe = /\$\{\{([\s\S]*?)\}\}/g
  let m
  while ((m = exprRe.exec(runText)) !== null) {
    if (untrustedExprRe.test(m[1])) return true
  }
  return false
}

function hasSelfHostedRunner(runsOnNode) {
  if (!runsOnNode) return false
  if (runsOnNode.kind === 'scalar') {
    return /\bself-hosted\b/i.test(runsOnNode.value)
  }
  if (runsOnNode.kind === 'seq') {
    return runsOnNode.items.some(item => item.kind === 'scalar' && /\bself-hosted\b/i.test(item.value))
  }
  if (runsOnNode.kind === 'map') {
    const labels = runsOnNode.entries.get('labels')?.val
    const group = runsOnNode.entries.get('group')?.val
    return hasSelfHostedRunner(labels) || hasSelfHostedRunner(group)
  }
  return false
}

/**
 * Audit an exported GitHub Actions workflow YAML (or JSON) locally without
 * echoing job names, step names, actions, commands, env keys/values, or secrets.
 * Accepts `{ workflow }`.
 */
export function checkWorkflow(input) {
  if (!isPlainObject(input)) {
    throw Error('Supply an object with a workflow string.')
  }
  const raw = input.workflow
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply a valid UTF-8 workflow YAML string up to 512 KiB.')
  }

  const { ast, linesChecked } = parseWorkflowAst(raw)
  if (ast.kind !== 'map') {
    throw Error('Expected a workflow mapping.')
  }

  const counts = {
    linesChecked,
    jobsChecked: 0,
    stepsChecked: 0,
    triggersChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    unpinnedAction: 0,
    scriptInjection: 0,
    broadPermissions: 0,
    missingPermissions: 0,
    unsafePrTrigger: 0,
    missingTimeout: 0,
    selfHostedRunner: 0,
    riskyRun: 0,
    secretExposed: 0,
    deprecatedCommand: 0
  }

  const events = []
  let totalEvents = 0
  const pushEvent = (kind, details) => {
    totalEvents++
    if (kind === 'invalid_entry') counts.invalid++
    else counts.warnings++
    if (events.length < maxEvents) {
      events.push({ kind, ...details })
    }
  }

  const onEntry = ast.entries.get('on')
  const triggers = onEntry ? collectTriggerNames(onEntry.val) : []
  if (!onEntry || triggers === null || triggers.length === 0) {
    pushEvent('invalid_entry', { line: onEntry ? onEntry.keyLine : 1, flags: ['missing_triggers'] })
  } else {
    counts.triggersChecked = triggers.length
  }

  const hasRiskyTrigger = Array.isArray(triggers) &&
    triggers.some(t => t === 'pull_request_target' || t === 'workflow_run')

  const rootPerm = ast.entries.get('permissions')
  if (rootPerm && hasBroadPermissions(rootPerm.val)) {
    counts.broadPermissions++
    pushEvent('workflow_warning', { line: rootPerm.keyLine, flags: ['broad_permissions'] })
  }

  const rootEnv = ast.entries.get('env')
  if (rootEnv) {
    const secretLines = collectMapSecrets(rootEnv.val)
    for (const line of secretLines) {
      counts.secretExposed++
      pushEvent('workflow_warning', { line, flags: ['secret_in_env'] })
    }
  }

  const jobsEntry = ast.entries.get('jobs')
  if (!jobsEntry || jobsEntry.val.kind !== 'map' || jobsEntry.val.entries.size === 0) {
    pushEvent('invalid_entry', { line: jobsEntry ? jobsEntry.keyLine : 1, flags: ['missing_jobs'] })
    return { counts, events, truncated: totalEvents > maxEvents }
  }

  let anyJobMissingPerms = false
  let jobIndex = 0
  let stepBudget = 0

  for (const [, jobEntry] of jobsEntry.val.entries.entries()) {
    jobIndex++
    counts.jobsChecked++
    const jobLine = jobEntry.keyLine
    const jobNode = jobEntry.val

    if (jobNode.kind !== 'map') {
      pushEvent('invalid_entry', { line: jobLine, jobIndex, flags: ['invalid_job'] })
      continue
    }

    const jobFlags = []
    const jobPerm = jobNode.entries.get('permissions')
    if (!rootPerm && !jobPerm) {
      anyJobMissingPerms = true
    }
    if (jobPerm && hasBroadPermissions(jobPerm.val)) {
      counts.broadPermissions++
      jobFlags.push('broad_permissions')
    }

    const jobEnv = jobNode.entries.get('env')
    if (jobEnv && collectMapSecrets(jobEnv.val).length > 0) {
      counts.secretExposed++
      jobFlags.push('secret_in_env')
    }

    const jobUses = jobNode.entries.get('uses')
    if (jobUses) {
      if (jobUses.val.kind !== 'scalar') {
        pushEvent('invalid_entry', { line: jobUses.keyLine, jobIndex, flags: ['invalid_uses'] })
        continue
      }
      const usesRes = analyzeUsesRef(jobUses.val.value)
      if (usesRes.invalid) {
        pushEvent('invalid_entry', { line: jobUses.keyLine, jobIndex, flags: [usesRes.flag] })
        continue
      }
      counts.valid++
      if (usesRes.unpinned) {
        counts.unpinnedAction++
        jobFlags.push(usesRes.flag)
      }
      const jobWith = jobNode.entries.get('with')
      if (jobWith && collectMapSecrets(jobWith.val).length > 0) {
        counts.secretExposed++
        jobFlags.push('secret_in_env')
      }
      if (jobFlags.length) {
        pushEvent('job_warning', { line: jobLine, jobIndex, flags: jobFlags })
      }
      continue
    }

    const runsOn = jobNode.entries.get('runs-on')
    const stepsEntry = jobNode.entries.get('steps')
    if (!runsOn || !stepsEntry || stepsEntry.val.kind !== 'seq' || stepsEntry.val.items.length === 0) {
      const errFlags = []
      if (!runsOn) errFlags.push('missing_runs_on')
      if (!stepsEntry || stepsEntry.val.kind !== 'seq' || stepsEntry.val.items.length === 0) errFlags.push('missing_steps')
      pushEvent('invalid_entry', { line: jobLine, jobIndex, flags: errFlags })
      continue
    }

    counts.valid++
    if (hasSelfHostedRunner(runsOn.val)) {
      counts.selfHostedRunner++
      jobFlags.push('self_hosted_runner')
    }

    const timeoutEntry = jobNode.entries.get('timeout-minutes')
    const timeoutVal = timeoutEntry?.val.kind === 'scalar' ? Number(timeoutEntry.val.value.trim()) : NaN
    if (!timeoutEntry || !Number.isFinite(timeoutVal) || timeoutVal <= 0 || timeoutVal > 360) {
      counts.missingTimeout++
      jobFlags.push('missing_timeout')
    }

    if (jobFlags.length) {
      pushEvent('job_warning', { line: jobLine, jobIndex, flags: jobFlags })
    }

    let stepIndex = 0
    for (const stepNode of stepsEntry.val.items) {
      stepIndex++
      stepBudget++
      if (stepBudget > maxSteps) {
        throw Error('Supply at most 5,000 workflow steps.')
      }
      counts.stepsChecked++

      if (stepNode.kind !== 'map') {
        pushEvent('invalid_entry', { line: stepNode.line, jobIndex, stepIndex, flags: ['invalid_step'] })
        continue
      }

      const usesEntry = stepNode.entries.get('uses')
      const runEntry = stepNode.entries.get('run')
      if ((!usesEntry && !runEntry) || (usesEntry && runEntry)) {
        pushEvent('invalid_entry', { line: stepNode.line, jobIndex, stepIndex, flags: ['invalid_step'] })
        continue
      }

      const stepFlags = []

      if (usesEntry) {
        if (usesEntry.val.kind !== 'scalar') {
          pushEvent('invalid_entry', { line: usesEntry.keyLine, jobIndex, stepIndex, flags: ['invalid_uses'] })
          continue
        }
        const usesText = usesEntry.val.value.trim()
        const usesRes = analyzeUsesRef(usesText)
        if (usesRes.invalid) {
          pushEvent('invalid_entry', { line: usesEntry.keyLine, jobIndex, stepIndex, flags: [usesRes.flag] })
          continue
        }
        if (usesRes.unpinned) {
          counts.unpinnedAction++
          stepFlags.push(usesRes.flag)
        }
        if (hasRiskyTrigger && /^actions\/checkout@/i.test(usesText)) {
          const withNode = stepNode.entries.get('with')?.val
          const refVal = withNode?.kind === 'map' ? withNode.entries.get('ref')?.val : null
          if (refVal && refVal.kind === 'scalar' && untrustedRefRe.test(refVal.value)) {
            counts.unsafePrTrigger++
            stepFlags.push('unsafe_pr_checkout')
          }
        }
      }

      if (runEntry) {
        if (runEntry.val.kind !== 'scalar' || !runEntry.val.value.trim()) {
          pushEvent('invalid_entry', { line: runEntry.keyLine, jobIndex, stepIndex, flags: ['invalid_step'] })
          continue
        }
        const runText = runEntry.val.value
        if (hasScriptInjection(runText)) {
          counts.scriptInjection++
          stepFlags.push('script_injection')
        }
        let risky = false
        if (pipeToShellRe.test(runText)) {
          stepFlags.push('pipe_to_shell')
          risky = true
        }
        if (destructiveRmRe.test(runText)) {
          stepFlags.push('destructive_rm')
          risky = true
        }
        if (insecureChmodRe.test(runText)) {
          stepFlags.push('insecure_chmod')
          risky = true
        }
        if (hasSecretInText(runText)) {
          stepFlags.push('secret_in_run')
          counts.secretExposed++
          risky = true
        }
        if (risky) counts.riskyRun++
        if (deprecatedCmdRe.test(runText)) {
          counts.deprecatedCommand++
          stepFlags.push('deprecated_command')
        }
      }

      const stepEnv = stepNode.entries.get('env')
      const stepWith = stepNode.entries.get('with')
      if ((stepEnv && collectMapSecrets(stepEnv.val).length > 0) ||
          (stepWith && collectMapSecrets(stepWith.val).length > 0)) {
        counts.secretExposed++
        stepFlags.push('secret_in_env')
      }

      if (stepFlags.length) {
        pushEvent('step_warning', {
          line: (usesEntry ?? runEntry).keyLine,
          jobIndex,
          stepIndex,
          flags: stepFlags
        })
      }
    }
  }

  if (anyJobMissingPerms) {
    counts.missingPermissions++
    pushEvent('workflow_warning', { line: 1, flags: ['missing_permissions'] })
  }

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
