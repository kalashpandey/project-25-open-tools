// SPDX-License-Identifier: MIT
// Local Docker Compose hygiene & security checker. Parses exported Compose
// YAML (or JSON) in memory and returns redacted counts, 1-based line numbers,
// service indices, and enum flags without echoing service names, images,
// volumes, ports, commands, env keys/values, URLs, or secrets.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxServices = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|git\+https?|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|[\s;|&])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|token)\s*=\s*(['"]?)([^\s'";|&]{6,})\1/gi
const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}(?:\/(?:\s|$|[;&|])|~(?:\/|\s|$)|\*|\.\.?\/?)/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i
const envInterpOnlyRe = /^\$\{[^}]+\}$/
const secretKeyRe = /(?:^|[_-])(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|secret_?key|token|auth_?token|client_?secret|signing_?key|encryption_?key)(?:[_-]|$)/i
const sha256DigestRe = /@sha256:[0-9a-f]{64}$/i
const dangerousCaps = new Set([
  'ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE',
  'DAC_OVERRIDE', 'SYS_RAWIO', 'SYS_CHROOT', 'MKNOD'
])
const sensitivePorts = new Set([22, 23, 2375, 2376, 3306, 5432, 6379, 9200, 11211, 27017])
const localhostIps = new Set(['127.0.0.1', '::1', 'localhost'])

const isPlainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)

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
      if (ch === '\\') i++
      else if (ch === '"') inDouble = false
    } else if (ch === "'") {
      inSingle = true
    } else if (ch === '"') {
      inDouble = true
    } else if (ch === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i).replace(/[ \t]+$/, '')
    }
  }
  if (inSingle || inDouble) {
    throw Error('Unclosed quoted string in Compose YAML.')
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
      if (depthBracket < 0) throw Error('Unbalanced bracket in Compose YAML.')
    } else if (ch === '{') {
      depthBrace++
    } else if (ch === '}') {
      depthBrace--
      if (depthBrace < 0) throw Error('Unbalanced brace in Compose YAML.')
    } else if (ch === ',' && depthBracket === 0 && depthBrace === 0) {
      parts.push(inner.slice(start, i))
      start = i + 1
    }
  }

  if (inSingle || inDouble || depthBracket !== 0 || depthBrace !== 0) {
    throw Error('Unclosed flow collection or quote in Compose YAML.')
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
        if (!keyPart) throw Error('Empty mapping key in Compose YAML.')
        return { key: unquoteScalar(keyPart), rest: text.slice(i + 1).trimStart() }
      }
    }
  }
  return null
}

function parseFlowOrScalar(text, lineNum, depth = 0) {
  if (depth > 16) throw Error('Compose nesting exceeds maximum depth.')
  const trimmed = text.trim()
  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) throw Error('Unclosed flow sequence in Compose YAML.')
    const inner = trimmed.slice(1, -1).trim()
    if (!inner) return { kind: 'seq', line: lineNum, items: [] }
    const items = splitTopLevel(inner)
      .filter(part => part.trim() !== '')
      .map(part => parseFlowOrScalar(part, lineNum, depth + 1))
    return { kind: 'seq', line: lineNum, items }
  }
  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) throw Error('Unclosed flow mapping in Compose YAML.')
    const inner = trimmed.slice(1, -1).trim()
    const entries = new Map()
    if (!inner) return { kind: 'map', line: lineNum, entries }
    for (const part of splitTopLevel(inner)) {
      if (!part.trim()) continue
      const kv = splitKeyVal(part.trim())
      if (!kv) throw Error('Invalid flow mapping entry in Compose YAML.')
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
  if (depth > 16) throw Error('Compose nesting exceeds maximum depth.')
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

function parseComposeAst(raw) {
  const clean = raw.replace(/^\uFEFF/, '')
  const rawLines = clean.split(/\r?\n/)
  if (rawLines.length > maxLines) {
    throw Error('Supply at most 20,000 lines.')
  }

  if (clean.trimStart().startsWith('{')) {
    const parsed = JSON.parse(clean)
    if (!isPlainObject(parsed)) {
      throw Error('Expected a Compose mapping.')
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
    if (isBlockScalarHeader(rest)) return parseBlockScalar(rest, blockParentIndent, lineNum)
    if (rest) return parseFlowOrScalar(rest, lineNum, depth)
    const next = peekLine()
    if (!next || next.indent < entryIndent) return { kind: 'scalar', line: lineNum, value: '' }
    const isSeqItem = next.stripped === '-' || next.stripped.startsWith('- ')
    if (next.indent === entryIndent) {
      return isSeqItem ? parseSeq(next.indent, depth + 1) : { kind: 'scalar', line: lineNum, value: '' }
    }
    return isSeqItem ? parseSeq(next.indent, depth + 1) : parseMap(next.indent, depth + 1)
  }

  const parseSeq = (seqIndent, depth) => {
    if (depth > 16) throw Error('Compose nesting exceeds maximum depth.')
    const items = []
    let seqLine = null

    while (true) {
      const next = peekLine()
      if (!next || next.indent < seqIndent) break
      if (next.indent > seqIndent) throw Error('Unexpected indentation in Compose sequence.')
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
          if (follow.indent > itemIndent) throw Error('Unexpected indentation inside sequence mapping.')
          if (follow.stripped === '-' || follow.stripped.startsWith('- ')) break
          const followKv = splitKeyVal(follow.stripped)
          if (!followKv) throw Error('Expected mapping entry inside sequence item.')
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
    if (depth > 16) throw Error('Compose nesting exceeds maximum depth.')
    const entries = new Map()
    let mapLine = null

    while (true) {
      const next = peekLine()
      if (!next || next.indent < mapIndent) break
      if (next.indent > mapIndent) throw Error('Unexpected indentation in Compose mapping.')
      if (next.stripped === '-' || next.stripped.startsWith('- ')) break
      const kv = splitKeyVal(next.stripped)
      if (!kv) throw Error('Expected key: value mapping entry in Compose YAML.')
      if (mapLine === null) mapLine = next.lineNum
      cursor++
      const val = parseValueAfterColon(kv.rest, mapIndent, mapIndent, next.lineNum, depth + 1)
      entries.set(kv.key, { keyLine: next.lineNum, val })
    }

    return { kind: 'map', line: mapLine ?? 1, entries }
  }

  const first = peekLine()
  if (!first) throw Error('Compose file contains no mappings.')
  if (first.stripped === '-' || first.stripped.startsWith('- ')) {
    throw Error('Expected a top-level Compose mapping.')
  }
  const ast = parseMap(first.indent, 0)
  if (peekLine() !== null) throw Error('Trailing unparsed content in Compose YAML.')
  return { ast, linesChecked: rawLines.length }
}

const isTrueScalar = node => node?.kind === 'scalar' && node.value.trim().toLowerCase() === 'true'

function isUnpinnedImage(imageVal) {
  const trimmed = imageVal.trim()
  if (!trimmed) return false
  if (sha256DigestRe.test(trimmed)) return false
  if (envInterpOnlyRe.test(trimmed)) {
    return /:-latest\}?$/i.test(trimmed)
  }
  const lastSlash = trimmed.lastIndexOf('/')
  const tail = lastSlash === -1 ? trimmed : trimmed.slice(lastSlash + 1)
  const colon = tail.indexOf(':')
  if (colon === -1) return true
  const tag = tail.slice(colon + 1).trim()
  if (!tag || tag.toLowerCase() === 'latest') return true
  if (envInterpOnlyRe.test(tag)) return /:-latest\}$/i.test(tag)
  return false
}

function isInsecureBuildContext(buildNode) {
  if (!buildNode) return false
  const checkUrl = raw => {
    const val = raw.trim().toLowerCase()
    if (!val.startsWith('http://') && !val.startsWith('git://')) return false
    return !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/.test(val)
  }
  if (buildNode.kind === 'scalar') return checkUrl(buildNode.value)
  if (buildNode.kind === 'map') {
    const ctx = buildNode.entries.get('context')?.val
    return ctx?.kind === 'scalar' && checkUrl(ctx.value)
  }
  return false
}

function hasRootUser(userNode) {
  if (!userNode || userNode.kind !== 'scalar') return false
  const val = userNode.value.trim().toLowerCase()
  if (!val) return false
  const uid = val.split(':')[0].trim()
  return uid === 'root' || uid === '0'
}

function hasDangerousCap(capNode) {
  if (!capNode || capNode.kind !== 'seq') return false
  return capNode.items.some(item => {
    if (item.kind !== 'scalar') return false
    const norm = item.value.trim().toUpperCase().replace(/^CAP_/, '')
    return dangerousCaps.has(norm)
  })
}

function hasWeakSecurityOpt(secNode) {
  if (!secNode || secNode.kind !== 'seq') return false
  return secNode.items.some(item => {
    if (item.kind !== 'scalar') return false
    const norm = item.value.trim().toLowerCase().replace(/\s+/g, '')
    return norm === 'seccomp:unconfined' ||
      norm === 'seccomp=unconfined' ||
      norm === 'apparmor:unconfined' ||
      norm === 'apparmor=unconfined' ||
      norm === 'label:disable' ||
      norm === 'no-new-privileges:false' ||
      norm === 'no-new-privileges=false'
  })
}

function classifyHostPath(source) {
  const raw = source.trim()
  if (!raw) return null
  const isHostPath = raw.startsWith('/') || raw.startsWith('./') || raw.startsWith('../') || raw.startsWith('~')
  if (!isHostPath) return null

  const norm = raw.replace(/\/+/g, '/').replace(/\/$/, '') || '/'
  if (norm === '/var/run/docker.sock' || norm === '/run/docker.sock') {
    return 'docker_socket_mount'
  }
  if (
    norm === '/' ||
    norm === '/etc' || norm.startsWith('/etc/') ||
    norm === '/root' || norm.startsWith('/root/') ||
    norm === '/proc' || norm.startsWith('/proc/') ||
    norm === '/sys' || norm.startsWith('/sys/') ||
    norm === '/dev' || norm.startsWith('/dev/') ||
    norm === '/boot' || norm.startsWith('/boot/') ||
    norm === '/var/run' ||
    norm === '~/.ssh' || norm.endsWith('/.ssh') || norm.includes('/.ssh/')
  ) {
    return 'sensitive_host_mount'
  }
  return null
}

function portSpecExposesSensitive(specNode) {
  const portHasSensitive = portText => {
    const clean = String(portText).trim().replace(/\/(?:tcp|udp|sctp)$/i, '')
    if (!clean) return false
    const dash = clean.indexOf('-')
    if (dash === -1) {
      const n = Number(clean)
      return Number.isInteger(n) && sensitivePorts.has(n)
    }
    const start = Number(clean.slice(0, dash))
    const end = Number(clean.slice(dash + 1))
    if (!Number.isInteger(start) || !Number.isInteger(end) || end < start) return false
    for (const p of sensitivePorts) {
      if (p >= start && p <= end) return true
    }
    return false
  }

  if (specNode.kind === 'map') {
    const hostIpNode = specNode.entries.get('host_ip')?.val
    const hostIp = hostIpNode?.kind === 'scalar' ? hostIpNode.value.trim().toLowerCase() : ''
    if (hostIp && localhostIps.has(hostIp)) return false
    const published = specNode.entries.get('published')?.val
    return published?.kind === 'scalar' && portHasSensitive(published.value)
  }

  if (specNode.kind !== 'scalar') return false
  let raw = specNode.value.trim()
  if (!raw) return false
  raw = raw.replace(/\/(?:tcp|udp|sctp)$/i, '')

  let hostIp = ''
  if (raw.startsWith('[')) {
    const close = raw.indexOf(']')
    if (close === -1) return false
    hostIp = raw.slice(1, close).toLowerCase()
    raw = raw.slice(close + 1)
    if (raw.startsWith(':')) raw = raw.slice(1)
  }

  const parts = raw.split(':')
  if (parts.length === 1) return false
  if (parts.length === 2 && !hostIp) {
    return portHasSensitive(parts[0])
  }
  if (parts.length === 3 && !hostIp) {
    hostIp = parts[0].trim().toLowerCase()
    if (hostIp && localhostIps.has(hostIp)) return false
    return portHasSensitive(parts[1])
  }
  if (hostIp && localhostIps.has(hostIp)) return false
  return portHasSensitive(parts[0])
}

function hasEnvSecret(envNode) {
  if (!envNode) return false
  const checkKV = (key, val) => {
    const trimmed = val.trim()
    if (!trimmed || envInterpOnlyRe.test(trimmed) || isPlaceholder(trimmed)) return false
    if (hasSecretInText(trimmed)) return true
    return secretKeyRe.test(key) && trimmed.length >= 6 && !/^(?:true|false|null)$/i.test(trimmed)
  }

  if (envNode.kind === 'map') {
    for (const [key, entry] of envNode.entries.entries()) {
      if (entry.val.kind === 'scalar' && checkKV(key, entry.val.value)) return true
    }
  } else if (envNode.kind === 'seq') {
    for (const item of envNode.items) {
      if (item.kind !== 'scalar') continue
      const eq = item.value.indexOf('=')
      if (eq <= 0) continue
      const key = item.value.slice(0, eq).trim()
      const val = item.value.slice(eq + 1)
      if (checkKV(key, val)) return true
    }
  }
  return false
}

function hasRiskyCommand(cmdNode) {
  if (!cmdNode) return false
  let text = ''
  if (cmdNode.kind === 'scalar') text = cmdNode.value
  else if (cmdNode.kind === 'seq') {
    text = cmdNode.items.filter(i => i.kind === 'scalar').map(i => i.value).join(' ')
  }
  if (!text.trim()) return false
  return pipeToShellRe.test(text) || destructiveRmRe.test(text) || insecureChmodRe.test(text) || hasSecretInText(text)
}

/**
 * Audit an exported Docker Compose YAML (or JSON) file locally without
 * echoing service names, images, volumes, ports, commands, env keys/values, or secrets.
 * Accepts `{ compose }`.
 */
export function checkCompose(input) {
  if (!isPlainObject(input)) {
    throw Error('Supply an object with a compose string.')
  }
  const raw = input.compose
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply a valid UTF-8 Docker Compose YAML string up to 512 KiB.')
  }

  const { ast, linesChecked } = parseComposeAst(raw)
  if (ast.kind !== 'map') {
    throw Error('Expected a Compose mapping.')
  }

  const counts = {
    linesChecked,
    servicesChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    unpinnedImage: 0,
    privileged: 0,
    hostNamespace: 0,
    dangerousCapability: 0,
    weakSecurityOpt: 0,
    rootUser: 0,
    dockerSocketMount: 0,
    sensitiveHostMount: 0,
    exposedSensitivePort: 0,
    secretExposed: 0,
    riskyCommand: 0,
    missingHealthcheck: 0,
    insecureBuild: 0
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

  const servicesEntry = ast.entries.get('services')
  if (!servicesEntry || servicesEntry.val.kind !== 'map' || servicesEntry.val.entries.size === 0) {
    pushEvent('invalid_entry', { line: servicesEntry ? servicesEntry.keyLine : 1, flags: ['missing_services'] })
    return { counts, events, truncated: totalEvents > maxEvents }
  }

  let serviceIndex = 0
  for (const [, svcEntry] of servicesEntry.val.entries.entries()) {
    serviceIndex++
    if (serviceIndex > maxServices) {
      throw Error('Supply at most 5,000 services.')
    }
    counts.servicesChecked++
    const svcLine = svcEntry.keyLine
    const svcNode = svcEntry.val

    if (svcNode.kind !== 'map') {
      pushEvent('invalid_entry', { line: svcLine, serviceIndex, flags: ['invalid_service'] })
      continue
    }

    const imageEntry = svcNode.entries.get('image')
    const buildEntry = svcNode.entries.get('build')
    if (!imageEntry && !buildEntry) {
      pushEvent('invalid_entry', { line: svcLine, serviceIndex, flags: ['invalid_service'] })
      continue
    }

    const portsEntry = svcNode.entries.get('ports')
    if (portsEntry && portsEntry.val.kind !== 'seq') {
      pushEvent('invalid_entry', { line: portsEntry.keyLine, serviceIndex, flags: ['invalid_ports'] })
      continue
    }

    const volumesEntry = svcNode.entries.get('volumes')
    if (volumesEntry && volumesEntry.val.kind !== 'seq') {
      pushEvent('invalid_entry', { line: volumesEntry.keyLine, serviceIndex, flags: ['invalid_volumes'] })
      continue
    }

    counts.valid++
    const flags = []

    if (imageEntry && imageEntry.val.kind === 'scalar' && isUnpinnedImage(imageEntry.val.value)) {
      counts.unpinnedImage++
      flags.push('unpinned_image')
    }
    if (buildEntry && isInsecureBuildContext(buildEntry.val)) {
      counts.insecureBuild++
      flags.push('insecure_build_context')
    }
    if (isTrueScalar(svcNode.entries.get('privileged')?.val)) {
      counts.privileged++
      flags.push('privileged_container')
    }

    const nsKeys = ['network_mode', 'pid', 'ipc', 'userns_mode']
    if (nsKeys.some(k => svcNode.entries.get(k)?.val?.kind === 'scalar' && svcNode.entries.get(k).val.value.trim().toLowerCase() === 'host')) {
      counts.hostNamespace++
      flags.push('host_namespace')
    }
    if (hasDangerousCap(svcNode.entries.get('cap_add')?.val)) {
      counts.dangerousCapability++
      flags.push('dangerous_capability')
    }
    if (hasWeakSecurityOpt(svcNode.entries.get('security_opt')?.val)) {
      counts.weakSecurityOpt++
      flags.push('weak_security_opt')
    }
    if (hasRootUser(svcNode.entries.get('user')?.val)) {
      counts.rootUser++
      flags.push('root_user')
    }

    if (volumesEntry) {
      let hasDockerSock = false
      let hasSensitiveMount = false
      for (const item of volumesEntry.val.items) {
        let source = ''
        if (item.kind === 'scalar') {
          const colon = item.value.indexOf(':')
          if (colon > 0) source = item.value.slice(0, colon)
        } else if (item.kind === 'map') {
          const typeVal = item.entries.get('type')?.val
          const isBind = !typeVal || (typeVal.kind === 'scalar' && typeVal.value.trim().toLowerCase() === 'bind')
          const srcNode = item.entries.get('source')?.val
          if (isBind && srcNode?.kind === 'scalar') source = srcNode.value
        }
        const kind = classifyHostPath(source)
        if (kind === 'docker_socket_mount') hasDockerSock = true
        else if (kind === 'sensitive_host_mount') hasSensitiveMount = true
      }
      if (hasDockerSock) {
        counts.dockerSocketMount++
        flags.push('docker_socket_mount')
      }
      if (hasSensitiveMount) {
        counts.sensitiveHostMount++
        flags.push('sensitive_host_mount')
      }
    }

    if (portsEntry && portsEntry.val.items.some(portSpecExposesSensitive)) {
      counts.exposedSensitivePort++
      flags.push('exposed_sensitive_port')
    }

    if (hasEnvSecret(svcNode.entries.get('environment')?.val)) {
      counts.secretExposed++
      flags.push('secret_in_env')
    }

    if (hasRiskyCommand(svcNode.entries.get('command')?.val) || hasRiskyCommand(svcNode.entries.get('entrypoint')?.val)) {
      counts.riskyCommand++
      flags.push('risky_command')
    }

    if (!svcNode.entries.has('healthcheck')) {
      counts.missingHealthcheck++
      flags.push('missing_healthcheck')
    }

    if (flags.length) {
      pushEvent('service_warning', { line: svcLine, serviceIndex, flags })
    }
  }

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
