// SPDX-License-Identifier: MIT
// Local Kubernetes manifest hygiene & security checker. Parses exported YAML
// (single or multi-document) or JSON manifests in memory and returns redacted
// counts, 1-based line numbers, document/container indices, and enum flags
// without echoing resource names, namespaces, images, paths, env keys/values,
// RBAC subjects, hosts, commands, or secrets.
const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxDocuments = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|git\+https?|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const pemKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/
const inlineCredRe = /(?:^|[\s;|&])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|token)\s*=\s*(['"]?)([^\s'";|&]{6,})\1/gi
const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}(?:\/(?:\s|$|[;&|])|~(?:\/|\s|$)|\*|\.\.?\/?)/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$\([^)]{1,128}\)|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i
const k8sInterpOnlyRe = /^(?:\$\([^)]+\)|\$\{[^}]+\}|\{\{[^}]+\}\})$/
const secretKeyRe = /(?:^|[_-])(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|secret_?key|token|auth_?token|client_?secret|signing_?key|encryption_?key|connection_?string|dsn)(?:[_-]|$)/i
const sha256DigestRe = /@sha256:[0-9a-f]{64}$/i

const dangerousCaps = new Set([
  'ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE',
  'DAC_OVERRIDE', 'SYS_RAWIO', 'SYS_CHROOT', 'MKNOD', 'NET_RAW'
])

const podKinds = new Set([
  'Pod', 'Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet',
  'ReplicationController', 'Job', 'CronJob', 'PodTemplate'
])
const longRunningPodKinds = new Set([
  'Pod', 'Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet',
  'ReplicationController', 'PodTemplate'
])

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
  if (providerKeyRe.test(text) || pemKeyRe.test(text)) return true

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
    throw Error('Unclosed quoted string in Kubernetes YAML.')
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
      if (depthBracket < 0) throw Error('Unbalanced bracket in Kubernetes YAML.')
    } else if (ch === '{') {
      depthBrace++
    } else if (ch === '}') {
      depthBrace--
      if (depthBrace < 0) throw Error('Unbalanced brace in Kubernetes YAML.')
    } else if (ch === ',' && depthBracket === 0 && depthBrace === 0) {
      parts.push(inner.slice(start, i))
      start = i + 1
    }
  }

  if (inSingle || inDouble || depthBracket !== 0 || depthBrace !== 0) {
    throw Error('Unclosed flow collection or quote in Kubernetes YAML.')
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
        if (!keyPart) throw Error('Empty mapping key in Kubernetes YAML.')
        return { key: unquoteScalar(keyPart), rest: text.slice(i + 1).trimStart() }
      }
    }
  }
  return null
}

function parseFlowOrScalar(text, lineNum, depth = 0) {
  if (depth > 20) throw Error('Manifest nesting exceeds maximum depth.')
  const trimmed = text.trim()
  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) throw Error('Unclosed flow sequence in Kubernetes YAML.')
    const inner = trimmed.slice(1, -1).trim()
    if (!inner) return { kind: 'seq', line: lineNum, items: [] }
    const items = splitTopLevel(inner)
      .filter(part => part.trim() !== '')
      .map(part => parseFlowOrScalar(part, lineNum, depth + 1))
    return { kind: 'seq', line: lineNum, items }
  }
  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) throw Error('Unclosed flow mapping in Kubernetes YAML.')
    const inner = trimmed.slice(1, -1).trim()
    const entries = new Map()
    if (!inner) return { kind: 'map', line: lineNum, entries }
    for (const part of splitTopLevel(inner)) {
      if (!part.trim()) continue
      const kv = splitKeyVal(part.trim())
      if (!kv) throw Error('Invalid flow mapping entry in Kubernetes YAML.')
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
  if (depth > 20) throw Error('Manifest nesting exceeds maximum depth.')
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

const countIndent = line => {
  let n = 0
  while (n < line.length) {
    if (line[n] === ' ') n++
    else if (line[n] === '\t') throw Error('Tabs are not allowed for YAML indentation.')
    else break
  }
  return n
}

function parseYamlDocumentLines(rawLines, startOffset, endOffset) {
  let cursor = startOffset

  const peekLine = () => {
    while (cursor < endOffset) {
      const line = rawLines[cursor]
      const trimmed = line.trim()
      if (!trimmed || trimmed.startsWith('#')) {
        cursor++
        continue
      }
      const indent = countIndent(line)
      const after = line.slice(indent)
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

    while (cursor < endOffset) {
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
    const text = style === '|' ? collected.join('\n') : collected.join(' ')
    return { kind: 'scalar', line: lineNum, value: text }
  }

  const parseNode = (minIndent, depth = 0) => {
    if (depth > 20) throw Error('Manifest nesting exceeds maximum depth.')
    const first = peekLine()
    if (!first || first.indent < minIndent) return null
    if (first.stripped === '-' || first.stripped.startsWith('- ')) {
      return parseSequence(first.indent, depth)
    }
    if (splitKeyVal(first.stripped)) {
      return parseMapping(first.indent, depth)
    }
    cursor++
    return parseFlowOrScalar(first.stripped, first.lineNum, depth)
  }

  const parseSequence = (seqIndent, depth) => {
    if (depth > 20) throw Error('Manifest nesting exceeds maximum depth.')
    const items = []
    let startLine = null

    while (true) {
      const tok = peekLine()
      if (!tok || tok.indent < seqIndent) break
      if (tok.indent > seqIndent) throw Error('Unexpected indentation in Kubernetes YAML sequence.')
      if (!(tok.stripped === '-' || tok.stripped.startsWith('- '))) break

      if (startLine === null) startLine = tok.lineNum
      cursor++

      const afterDash = tok.stripped.slice(1).trimStart()
      if (!afterDash) {
        const child = parseNode(seqIndent + 1, depth + 1)
        items.push(child || { kind: 'scalar', line: tok.lineNum, value: '' })
        continue
      }

      if (afterDash === '|' || afterDash === '>' || afterDash === '|-' || afterDash === '|+' || afterDash === '>-' || afterDash === '>+') {
        items.push(parseBlockScalar(afterDash, seqIndent, tok.lineNum))
        continue
      }

      const kv = splitKeyVal(afterDash)
      if (kv) {
        const inlineItemIndent = tok.indent + (tok.stripped.length - afterDash.length)
        const entries = new Map()
        let firstVal
        if (!kv.rest) {
          const child = parseNode(inlineItemIndent + 1, depth + 1)
          firstVal = child || { kind: 'scalar', line: tok.lineNum, value: '' }
        } else if (kv.rest === '|' || kv.rest === '>' || kv.rest === '|-' || kv.rest === '|+' || kv.rest === '>-' || kv.rest === '>+') {
          firstVal = parseBlockScalar(kv.rest, inlineItemIndent, tok.lineNum)
        } else {
          firstVal = parseFlowOrScalar(kv.rest, tok.lineNum, depth + 1)
        }
        entries.set(kv.key, { keyLine: tok.lineNum, val: firstVal })

        while (true) {
          const nextTok = peekLine()
          if (!nextTok || nextTok.indent < inlineItemIndent) break
          if (nextTok.indent > inlineItemIndent) throw Error('Unexpected indentation in sequence item mapping.')
          if (nextTok.stripped === '-' || nextTok.stripped.startsWith('- ')) break
          const nextKv = splitKeyVal(nextTok.stripped)
          if (!nextKv) throw Error('Expected key: value in sequence item mapping.')
          cursor++
          let nextVal
          if (!nextKv.rest) {
            const child = parseNode(inlineItemIndent + 1, depth + 1)
            nextVal = child || { kind: 'scalar', line: nextTok.lineNum, value: '' }
          } else if (nextKv.rest === '|' || nextKv.rest === '>' || nextKv.rest === '|-' || nextKv.rest === '|+' || nextKv.rest === '>-' || nextKv.rest === '>+') {
            nextVal = parseBlockScalar(nextKv.rest, inlineItemIndent, nextTok.lineNum)
          } else {
            nextVal = parseFlowOrScalar(nextKv.rest, nextTok.lineNum, depth + 1)
          }
          entries.set(nextKv.key, { keyLine: nextTok.lineNum, val: nextVal })
        }

        items.push({ kind: 'map', line: tok.lineNum, entries })
        continue
      }

      items.push(parseFlowOrScalar(afterDash, tok.lineNum, depth + 1))
    }

    return { kind: 'seq', line: startLine || 1, items }
  }

  const parseMapping = (mapIndent, depth) => {
    if (depth > 20) throw Error('Manifest nesting exceeds maximum depth.')
    const entries = new Map()
    let startLine = null

    while (true) {
      const tok = peekLine()
      if (!tok || tok.indent < mapIndent) break
      if (tok.indent > mapIndent) throw Error('Unexpected indentation in Kubernetes YAML mapping.')
      if (tok.stripped === '-' || tok.stripped.startsWith('- ')) break

      const kv = splitKeyVal(tok.stripped)
      if (!kv) throw Error('Expected key: value mapping entry in Kubernetes YAML.')
      if (startLine === null) startLine = tok.lineNum
      cursor++

      let valNode
      if (!kv.rest) {
        const nextTok = peekLine()
        if (nextTok && nextTok.indent === mapIndent && (nextTok.stripped === '-' || nextTok.stripped.startsWith('- '))) {
          valNode = parseSequence(mapIndent, depth + 1)
        } else {
          valNode = parseNode(mapIndent + 1, depth + 1) || { kind: 'scalar', line: tok.lineNum, value: '' }
        }
      } else if (kv.rest === '|' || kv.rest === '>' || kv.rest === '|-' || kv.rest === '|+' || kv.rest === '>-' || kv.rest === '>+') {
        valNode = parseBlockScalar(kv.rest, mapIndent, tok.lineNum)
      } else {
        valNode = parseFlowOrScalar(kv.rest, tok.lineNum, depth + 1)
      }

      entries.set(kv.key, { keyLine: tok.lineNum, val: valNode })
    }

    return { kind: 'map', line: startLine || 1, entries }
  }

  const ast = parseNode(0, 0)
  const trailing = peekLine()
  if (trailing) {
    throw Error('Unexpected trailing content in Kubernetes YAML.')
  }
  return ast
}

function splitYamlDocRanges(rawLines) {
  const ranges = []
  let start = 0
  let inBlock = false
  let blockParentIndent = 0

  for (let i = 0; i < rawLines.length; i++) {
    const rawLine = rawLines[i]
    if (inBlock) {
      if (!rawLine.trim()) continue
      const indent = countIndent(rawLine)
      if (indent > blockParentIndent) continue
      inBlock = false
    }

    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue

    const indent = countIndent(rawLine)
    const after = rawLine.slice(indent)
    if (indent === 0 && (after === '---' || after.startsWith('--- ') || after.startsWith('---\t'))) {
      if (i > start) ranges.push([start, i])
      start = i + 1
      continue
    }
    if (indent === 0 && (after === '...' || after.startsWith('... ') || after.startsWith('...\t'))) {
      if (i > start) ranges.push([start, i])
      start = i + 1
      continue
    }

    const stripped = stripInlineComment(after)
    const kv = splitKeyVal(stripped)
    if (kv && (kv.rest === '|' || kv.rest === '>' || kv.rest === '|-' || kv.rest === '|+' || kv.rest === '>-' || kv.rest === '>+')) {
      inBlock = true
      blockParentIndent = indent
    }
  }

  if (start < rawLines.length) ranges.push([start, rawLines.length])
  return ranges
}

function parseManifestDocuments(raw) {
  const clean = raw.replace(/^\uFEFF/, '')
  const rawLines = clean.split(/\r?\n/)
  if (rawLines.length > maxLines) {
    throw Error('Supply at most 20,000 lines.')
  }

  const trimmed = clean.trimStart()
  let rawDocs = []

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(clean)
    if (Array.isArray(parsed)) {
      rawDocs = parsed.map(item => jsonToAst(item))
    } else if (isPlainObject(parsed)) {
      rawDocs = [jsonToAst(parsed)]
    } else {
      throw Error('Expected a Kubernetes JSON object or array.')
    }
  } else {
    const ranges = splitYamlDocRanges(rawLines)
    for (const [start, end] of ranges) {
      const ast = parseYamlDocumentLines(rawLines, start, end)
      if (ast) rawDocs.push(ast)
    }
  }

  if (rawDocs.length === 0) {
    throw Error('Supply at least one Kubernetes manifest document.')
  }

  const expanded = []
  for (const doc of rawDocs) {
    if (doc.kind === 'map') {
      const kindNode = doc.entries.get('kind')?.val
      if (kindNode?.kind === 'scalar' && kindNode.value.trim() === 'List') {
        const itemsNode = doc.entries.get('items')?.val
        if (itemsNode?.kind === 'seq') {
          for (const item of itemsNode.items) {
            expanded.push(item)
            if (expanded.length > maxDocuments) throw Error('Supply at most 5,000 Kubernetes resources.')
          }
          continue
        }
      }
    }
    expanded.push(doc)
    if (expanded.length > maxDocuments) throw Error('Supply at most 5,000 Kubernetes resources.')
  }

  if (expanded.length === 0) {
    throw Error('Supply at least one Kubernetes resource.')
  }

  return { documents: expanded, linesChecked: rawLines.length }
}

function getMapNode(mapNode, path) {
  let cur = mapNode
  for (const key of path) {
    if (!cur || cur.kind !== 'map') return null
    const entry = cur.entries.get(key)
    if (!entry) return null
    cur = entry.val
  }
  return cur
}

function scalarText(node) {
  return node && node.kind === 'scalar' ? node.value.trim() : ''
}

function isTrueScalar(node) {
  if (!node || node.kind !== 'scalar') return false
  return node.value.trim().toLowerCase() === 'true'
}

function isFalseScalar(node) {
  if (!node || node.kind !== 'scalar') return false
  return node.value.trim().toLowerCase() === 'false'
}

function parseIntScalar(node) {
  if (!node || node.kind !== 'scalar') return null
  const s = node.value.trim()
  if (!/^-?\d+$/.test(s)) return null
  const n = Number(s)
  return Number.isSafeInteger(n) ? n : null
}

function isUnpinnedImage(image) {
  const s = image.trim()
  if (!s) return true
  if (sha256DigestRe.test(s)) return false
  const lastSlash = s.lastIndexOf('/')
  const colon = s.lastIndexOf(':')
  if (colon <= lastSlash) return true
  const tag = s.slice(colon + 1).trim().toLowerCase()
  return !tag || tag === 'latest'
}

function hasDangerousCap(capNode) {
  if (!capNode || capNode.kind !== 'seq') return false
  return capNode.items.some(item => {
    if (item.kind !== 'scalar') return false
    const norm = item.value.trim().toUpperCase().replace(/^CAP_/, '')
    return dangerousCaps.has(norm)
  })
}

function isDockerSocketPath(pathText) {
  const norm = pathText.trim().replace(/\/+/g, '/').replace(/\/$/, '')
  return (
    norm === '/var/run/docker.sock' ||
    norm === '/run/docker.sock' ||
    norm.endsWith('/docker.sock') ||
    norm.endsWith('/containerd.sock') ||
    norm.endsWith('/crio.sock')
  )
}

function hasEnvSecret(envNode) {
  if (!envNode || envNode.kind !== 'seq') return false
  for (const item of envNode.items) {
    if (item.kind !== 'map') continue
    if (item.entries.has('valueFrom')) continue
    const name = scalarText(item.entries.get('name')?.val)
    const valNode = item.entries.get('value')?.val
    if (!valNode || valNode.kind !== 'scalar') continue
    const val = valNode.value.trim()
    if (!val || k8sInterpOnlyRe.test(val) || isPlaceholder(val)) continue
    if (hasSecretInText(val)) return true
    if (secretKeyRe.test(name) && val.length >= 6 && !/^(?:true|false|null)$/i.test(val)) return true
  }
  return false
}

function hasRiskyContainerCommand(containerNode) {
  for (const key of ['command', 'args']) {
    const node = containerNode.entries.get(key)?.val
    if (!node) continue
    let text = ''
    if (node.kind === 'scalar') text = node.value
    else if (node.kind === 'seq') {
      text = node.items.filter(i => i.kind === 'scalar').map(i => i.value).join(' ')
    }
    if (!text.trim()) continue
    if (pipeToShellRe.test(text) || destructiveRmRe.test(text) || insecureChmodRe.test(text) || hasSecretInText(text)) {
      return true
    }
  }
  return false
}

function decodeBase64IfPrintable(raw) {
  const s = raw.trim()
  if (!s || s.length % 4 !== 0 || !/^[A-Za-z0-9+/=]+$/.test(s)) return null
  try {
    const decoded = Buffer.from(s, 'base64').toString('utf8')
    if (!decoded || invalidChars.test(decoded)) return null
    return decoded
  } catch {
    return null
  }
}

function hasDataSecret(mapNode, isK8sSecret) {
  if (!mapNode || mapNode.kind !== 'map') return false
  for (const [key, entry] of mapNode.entries.entries()) {
    if (entry.val.kind !== 'scalar') continue
    const rawVal = entry.val.value.trim()
    if (!rawVal || k8sInterpOnlyRe.test(rawVal) || isPlaceholder(rawVal)) continue

    if (isK8sSecret) {
      const decoded = decodeBase64IfPrintable(rawVal)
      if (decoded !== null && isPlaceholder(decoded)) continue
      return true
    }

    if (hasSecretInText(rawVal)) return true
    if (secretKeyRe.test(key) && rawVal.length >= 6 && !/^(?:true|false|null)$/i.test(rawVal)) {
      return true
    }
  }
  return false
}

function getWorkloadPodSpec(kind, doc) {
  if (kind === 'Pod') {
    const spec = doc.entries.get('spec')?.val
    return { spec, line: doc.entries.get('spec')?.keyLine || doc.line }
  }
  if (kind === 'PodTemplate') {
    const spec = getMapNode(doc, ['template', 'spec'])
    const line = doc.entries.get('template')?.keyLine || doc.line
    return { spec, line }
  }
  if (kind === 'CronJob') {
    const spec = getMapNode(doc, ['spec', 'jobTemplate', 'spec', 'template', 'spec'])
    const line = doc.entries.get('spec')?.keyLine || doc.line
    return { spec, line }
  }
  const spec = getMapNode(doc, ['spec', 'template', 'spec'])
  const line = doc.entries.get('spec')?.keyLine || doc.line
  return { spec, line }
}

/**
 * Audit exported Kubernetes YAML or JSON manifests locally without echoing
 * resource names, namespaces, images, paths, env keys/values, RBAC subjects,
 * hosts, commands, or secrets.
 * Accepts `{ manifest }`.
 */
export function checkK8s(input) {
  if (!isPlainObject(input)) {
    throw Error('Supply an object with a manifest string.')
  }
  const raw = input.manifest
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalidChars.test(raw)) {
    throw Error('Supply a valid UTF-8 Kubernetes YAML or JSON manifest string up to 512 KiB.')
  }

  const { documents, linesChecked } = parseManifestDocuments(raw)

  const counts = {
    linesChecked,
    documentsChecked: documents.length,
    workloadsChecked: 0,
    containersChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    unpinnedImage: 0,
    privileged: 0,
    privilegeEscalation: 0,
    hostNamespace: 0,
    missingNonRoot: 0,
    dangerousCapability: 0,
    dockerSocketMount: 0,
    hostPathMount: 0,
    missingResourceLimits: 0,
    missingProbes: 0,
    secretExposed: 0,
    riskyCommand: 0,
    rbacWildcard: 0,
    exposedNetwork: 0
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

  for (let i = 0; i < documents.length; i++) {
    const documentIndex = i + 1
    const doc = documents[i]
    if (!doc || doc.kind !== 'map') {
      pushEvent('invalid_entry', { line: doc?.line || 1, documentIndex, flags: ['invalid_resource'] })
      continue
    }

    const kind = scalarText(doc.entries.get('kind')?.val)
    const apiVersion = scalarText(doc.entries.get('apiVersion')?.val)
    if (!kind || !apiVersion) {
      pushEvent('invalid_entry', { line: doc.line, documentIndex, flags: ['missing_kind_or_api_version'] })
      continue
    }

    if (podKinds.has(kind)) {
      counts.workloadsChecked++
      const { spec: podSpec, line: podSpecLine } = getWorkloadPodSpec(kind, doc)
      if (!podSpec || podSpec.kind !== 'map') {
        pushEvent('invalid_entry', { line: podSpecLine, documentIndex, flags: ['missing_pod_spec'] })
        continue
      }

      const containersNode = podSpec.entries.get('containers')?.val
      const initContainersNode = podSpec.entries.get('initContainers')?.val
      if (!containersNode || containersNode.kind !== 'seq' || containersNode.items.length === 0) {
        pushEvent('invalid_entry', { line: podSpec.line, documentIndex, flags: ['missing_containers'] })
        continue
      }
      if (initContainersNode && initContainersNode.kind !== 'seq') {
        pushEvent('invalid_entry', { line: initContainersNode.line, documentIndex, flags: ['invalid_containers'] })
        continue
      }

      counts.valid++

      const podFlags = []
      const hostNsKeys = ['hostNetwork', 'hostPID', 'hostIPC']
      if (
        hostNsKeys.some(k => isTrueScalar(podSpec.entries.get(k)?.val)) ||
        isFalseScalar(podSpec.entries.get('hostUsers')?.val)
      ) {
        counts.hostNamespace++
        podFlags.push('host_namespace')
      }

      const volumesNode = podSpec.entries.get('volumes')?.val
      if (volumesNode && volumesNode.kind === 'seq') {
        let hasDockerSock = false
        let hasHostPath = false
        for (const vol of volumesNode.items) {
          if (vol.kind !== 'map') continue
          const hostPathNode = vol.entries.get('hostPath')?.val
          if (!hostPathNode || hostPathNode.kind !== 'map') continue
          const pathText = scalarText(hostPathNode.entries.get('path')?.val)
          if (pathText && isDockerSocketPath(pathText)) hasDockerSock = true
          else hasHostPath = true
        }
        if (hasDockerSock) {
          counts.dockerSocketMount++
          podFlags.push('docker_socket_mount')
        }
        if (hasHostPath) {
          counts.hostPathMount++
          podFlags.push('host_path_mount')
        }
      }

      if (podFlags.length) {
        pushEvent('pod_warning', { line: podSpec.line, documentIndex, flags: podFlags })
      }

      const podSecCtx = podSpec.entries.get('securityContext')?.val
      const podRunAsNonRootNode = podSecCtx?.kind === 'map' ? podSecCtx.entries.get('runAsNonRoot')?.val : null
      const podRunAsUser = podSecCtx?.kind === 'map' ? parseIntScalar(podSecCtx.entries.get('runAsUser')?.val) : null

      const allContainers = [
        ...containersNode.items.map(node => ({ node, isInit: false })),
        ...(initContainersNode ? initContainersNode.items.map(node => ({ node, isInit: true })) : [])
      ]

      let containerIndex = 0
      for (const { node: cNode, isInit } of allContainers) {
        containerIndex++
        counts.containersChecked++
        if (!cNode || cNode.kind !== 'map') {
          pushEvent('invalid_entry', { line: cNode?.line || podSpec.line, documentIndex, containerIndex, flags: ['invalid_container'] })
          continue
        }

        const cFlags = []
        const imageText = scalarText(cNode.entries.get('image')?.val)
        if (!imageText || isUnpinnedImage(imageText)) {
          counts.unpinnedImage++
          cFlags.push('unpinned_image')
        }

        const secCtx = cNode.entries.get('securityContext')?.val
        const isPrivileged = secCtx?.kind === 'map' && isTrueScalar(secCtx.entries.get('privileged')?.val)
        if (isPrivileged) {
          counts.privileged++
          cFlags.push('privileged_container')
        }

        const allowEscNode = secCtx?.kind === 'map' ? secCtx.entries.get('allowPrivilegeEscalation')?.val : null
        const procMount = secCtx?.kind === 'map' ? scalarText(secCtx.entries.get('procMount')?.val).toLowerCase() : ''
        if (isTrueScalar(allowEscNode) || procMount === 'unmasked') {
          counts.privilegeEscalation++
          cFlags.push(procMount === 'unmasked' && !isTrueScalar(allowEscNode) ? 'unmasked_proc_mount' : 'privilege_escalation')
        }

        const cRunAsNonRootNode = secCtx?.kind === 'map' ? secCtx.entries.get('runAsNonRoot')?.val : null
        const cRunAsUser = secCtx?.kind === 'map' ? parseIntScalar(secCtx.entries.get('runAsUser')?.val) : null
        const effRunAsNonRoot = cRunAsNonRootNode
          ? (isTrueScalar(cRunAsNonRootNode) ? true : isFalseScalar(cRunAsNonRootNode) ? false : null)
          : (podRunAsNonRootNode ? (isTrueScalar(podRunAsNonRootNode) ? true : isFalseScalar(podRunAsNonRootNode) ? false : null) : null)
        const effRunAsUser = cRunAsUser !== null ? cRunAsUser : podRunAsUser

        if (effRunAsUser === 0 || effRunAsNonRoot === false || (effRunAsNonRoot !== true && !(effRunAsUser !== null && effRunAsUser > 0))) {
          counts.missingNonRoot++
          cFlags.push('missing_non_root')
        }

        const capAdd = secCtx?.kind === 'map' ? getMapNode(secCtx, ['capabilities', 'add']) : null
        if (hasDangerousCap(capAdd)) {
          counts.dangerousCapability++
          cFlags.push('dangerous_capability')
        }

        const limits = getMapNode(cNode, ['resources', 'limits'])
        const hasCpuLimit = limits?.kind === 'map' && Boolean(scalarText(limits.entries.get('cpu')?.val))
        const hasMemLimit = limits?.kind === 'map' && Boolean(scalarText(limits.entries.get('memory')?.val))
        if (!hasCpuLimit || !hasMemLimit) {
          counts.missingResourceLimits++
          cFlags.push('missing_resource_limits')
        }

        if (!isInit && longRunningPodKinds.has(kind)) {
          if (!cNode.entries.has('livenessProbe') && !cNode.entries.has('readinessProbe')) {
            counts.missingProbes++
            cFlags.push('missing_probes')
          }
        }

        if (hasEnvSecret(cNode.entries.get('env')?.val)) {
          counts.secretExposed++
          cFlags.push('secret_in_env')
        }

        if (hasRiskyContainerCommand(cNode)) {
          counts.riskyCommand++
          cFlags.push('risky_command')
        }

        if (cFlags.length) {
          pushEvent('container_warning', { line: cNode.line, documentIndex, containerIndex, flags: cFlags })
        }
      }
      continue
    }

    counts.valid++

    if (kind === 'Role' || kind === 'ClusterRole') {
      const rules = doc.entries.get('rules')?.val
      if (rules && rules.kind === 'seq') {
        let hasWildcard = false
        for (const rule of rules.items) {
          if (rule.kind !== 'map') continue
          for (const field of ['verbs', 'resources', 'apiGroups']) {
            const seq = rule.entries.get(field)?.val
            if (seq?.kind === 'seq' && seq.items.some(item => scalarText(item) === '*')) {
              hasWildcard = true
            }
          }
        }
        if (hasWildcard) {
          counts.rbacWildcard++
          pushEvent('rbac_warning', { line: doc.entries.get('rules').keyLine, documentIndex, flags: ['rbac_wildcard'] })
        }
      }
      continue
    }

    if (kind === 'RoleBinding' || kind === 'ClusterRoleBinding') {
      const roleName = scalarText(getMapNode(doc, ['roleRef', 'name']))
      if (roleName === 'cluster-admin') {
        counts.rbacWildcard++
        pushEvent('rbac_warning', { line: doc.entries.get('roleRef').keyLine, documentIndex, flags: ['cluster_admin_binding'] })
      }
      continue
    }

    if (kind === 'Service') {
      const spec = doc.entries.get('spec')?.val
      if (spec && spec.kind === 'map') {
        const svcType = scalarText(spec.entries.get('type')?.val)
        const extIps = spec.entries.get('externalIPs')?.val
        if (svcType === 'LoadBalancer' || svcType === 'NodePort' || (extIps?.kind === 'seq' && extIps.items.length > 0)) {
          counts.exposedNetwork++
          pushEvent('network_warning', { line: doc.entries.get('spec').keyLine, documentIndex, flags: ['exposed_service'] })
        }
      }
      continue
    }

    if (kind === 'Ingress') {
      const spec = doc.entries.get('spec')?.val
      if (spec && spec.kind === 'map') {
        const rules = spec.entries.get('rules')?.val
        const tls = spec.entries.get('tls')?.val
        if (rules?.kind === 'seq' && rules.items.length > 0 && (!tls || tls.kind !== 'seq' || tls.items.length === 0)) {
          counts.exposedNetwork++
          pushEvent('network_warning', { line: doc.entries.get('spec').keyLine, documentIndex, flags: ['insecure_ingress'] })
        }
      }
      continue
    }

    if (kind === 'ConfigMap') {
      if (hasDataSecret(doc.entries.get('data')?.val, false) || hasDataSecret(doc.entries.get('binaryData')?.val, false)) {
        counts.secretExposed++
        pushEvent('manifest_warning', { line: doc.line, documentIndex, flags: ['secret_in_configmap'] })
      }
      continue
    }

    if (kind === 'Secret') {
      if (hasDataSecret(doc.entries.get('data')?.val, true) || hasDataSecret(doc.entries.get('stringData')?.val, true)) {
        counts.secretExposed++
        pushEvent('manifest_warning', { line: doc.line, documentIndex, flags: ['secret_in_k8s_secret'] })
      }
    }
  }

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
