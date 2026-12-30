// SPDX-License-Identifier: MIT
// Local OpenAPI (3.0/3.1) and Swagger (2.0) YAML/JSON hygiene & security checker.
// Parses exported specifications in memory and returns redacted counts, 1-based
// line numbers, path/operation indices, and enum flags without echoing paths,
// server URLs, operationIds, parameter names, schema names, examples, or secrets.

const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxEntries = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const pemKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/
const jwtRe = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/
const authHeaderRe = /\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+([^\s'"]{8,})/i
const bearerTokenRe = /\bBearer\s+(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[A-Za-z0-9._~+/=-]{16,})/i
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|git\+https?|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|[\s;|&,?])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|client_?secret|token)\s*=\s*(['"]?)([^\s'",;|&]{6,})\1/gi
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example(?:[_-][a-z0-9_-]*)?|sample(?:[_-][a-z0-9_-]*)?|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$\([^)]{1,128}\)|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i

const sensitiveParamNameRe = /^(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|session[_-]?id|ssn|social[_-]?security|credit[_-]?card|card[_-]?number|cvv|cvc|pin)$/i
const sensitiveSchemaFieldRe = /(?:^|[_-])(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|secret_?key|client_?secret|api_?token|auth_?token|access_?token|refresh_?token|id_?token|bearer_?token|session_?token|signing_?key|encryption_?key)(?:[_-]|$)/i

const httpMethods = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'])
const mutatingMethods = new Set(['put', 'post', 'delete', 'patch'])
const safeStringFormats = new Set(['uuid', 'date', 'date-time', 'time', 'duration', 'ipv4', 'ipv6'])
const localhostUrlRe = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:\/|$|\?)/i
const httpUrlRe = /^http:\/\//i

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
  if (providerKeyRe.test(text) || pemKeyRe.test(text) || jwtRe.test(text)) return true

  let m
  authHeaderRe.lastIndex = 0
  if ((m = authHeaderRe.exec(text)) !== null && !isPlaceholder(m[1])) return true

  bearerTokenRe.lastIndex = 0
  if ((m = bearerTokenRe.exec(text)) !== null && !isPlaceholder(m[1])) return true

  credUriRe.lastIndex = 0
  while ((m = credUriRe.exec(text)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  inlineCredRe.lastIndex = 0
  while ((m = inlineCredRe.exec(text)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  return false
}

function isInsecureHttpUrl(url) {
  if (!url || typeof url !== 'string') return false
  const trimmed = url.trim()
  return httpUrlRe.test(trimmed) && !localhostUrlRe.test(trimmed)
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
    throw Error('Unclosed quoted string in OpenAPI YAML.')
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
      if (depthBracket < 0) throw Error('Unbalanced bracket in OpenAPI YAML.')
    } else if (ch === '{') {
      depthBrace++
    } else if (ch === '}') {
      depthBrace--
      if (depthBrace < 0) throw Error('Unbalanced brace in OpenAPI YAML.')
    } else if (ch === ',' && depthBracket === 0 && depthBrace === 0) {
      parts.push(inner.slice(start, i))
      start = i + 1
    }
  }

  if (inSingle || inDouble || depthBracket !== 0 || depthBrace !== 0) {
    throw Error('Unclosed flow collection or quote in OpenAPI YAML.')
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
        if (!keyPart) throw Error('Empty mapping key in OpenAPI YAML.')
        return { key: unquoteScalar(keyPart), rest: text.slice(i + 1).trimStart() }
      }
    }
  }
  return null
}

function isFlowBalanced(text) {
  let inSingle = false
  let inDouble = false
  let depthBracket = 0
  let depthBrace = 0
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
    } else if (ch === '[') {
      depthBracket++
    } else if (ch === ']') {
      depthBracket--
    } else if (ch === '{') {
      depthBrace++
    } else if (ch === '}') {
      depthBrace--
    }
  }
  return !inSingle && !inDouble && depthBracket <= 0 && depthBrace <= 0
}

function parseFlowOrScalar(text, lineNum, depth = 0) {
  if (depth > 30) throw Error('OpenAPI nesting exceeds maximum depth.')
  const trimmed = text.trim()
  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) throw Error('Unclosed flow sequence in OpenAPI YAML.')
    const inner = trimmed.slice(1, -1).trim()
    if (!inner) return { kind: 'seq', line: lineNum, items: [] }
    const items = splitTopLevel(inner)
      .filter(part => part.trim() !== '')
      .map(part => parseFlowOrScalar(part, lineNum, depth + 1))
    return { kind: 'seq', line: lineNum, items }
  }
  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) throw Error('Unclosed flow mapping in OpenAPI YAML.')
    const inner = trimmed.slice(1, -1).trim()
    const entries = new Map()
    if (!inner) return { kind: 'map', line: lineNum, entries }
    for (const part of splitTopLevel(inner)) {
      if (!part.trim()) continue
      const kv = splitKeyVal(part.trim())
      if (!kv) throw Error('Invalid flow mapping entry in OpenAPI YAML.')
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
  if (depth > 30) throw Error('OpenAPI nesting exceeds maximum depth.')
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

function parseYamlDocument(rawLines) {
  let cursor = 0
  const endOffset = rawLines.length
  let seenDocStart = false
  let seenDocEnd = false
  let seenContent = false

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
      if (indent === 0 && stripped === '---') {
        if (seenDocStart || seenContent) throw Error('Multiple YAML documents are not supported in a single OpenAPI spec.')
        seenDocStart = true
        cursor++
        continue
      }
      if (indent === 0 && stripped === '...') {
        seenDocEnd = true
        cursor++
        continue
      }
      if (seenDocEnd) {
        throw Error('Unexpected content after YAML document end marker.')
      }
      seenContent = true
      return { idx: cursor, lineNum: cursor + 1, indent, stripped }
    }
    return null
  }

  const consumeFlowRest = (initialRest, lineNum) => {
    let combined = initialRest
    if ((combined.startsWith('[') || combined.startsWith('{')) && !isFlowBalanced(combined)) {
      while (cursor < endOffset && !isFlowBalanced(combined)) {
        const nextRaw = rawLines[cursor]
        cursor++
        const trimmed = nextRaw.trim()
        if (!trimmed || trimmed.startsWith('#')) continue
        const stripped = stripInlineComment(trimmed)
        if (!stripped) continue
        combined += ' ' + stripped
      }
    }
    return parseFlowOrScalar(combined, lineNum)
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
    if (depth > 30) throw Error('OpenAPI nesting exceeds maximum depth.')
    const first = peekLine()
    if (!first || first.indent < minIndent) return null
    if (first.stripped === '-' || first.stripped.startsWith('- ')) {
      return parseSequence(first.indent, depth)
    }
    if (splitKeyVal(first.stripped)) {
      return parseMapping(first.indent, depth)
    }
    cursor++
    return consumeFlowRest(first.stripped, first.lineNum)
  }

  const parseSequence = (seqIndent, depth) => {
    if (depth > 30) throw Error('OpenAPI nesting exceeds maximum depth.')
    const items = []
    let startLine = null

    while (true) {
      const tok = peekLine()
      if (!tok || tok.indent < seqIndent) break
      if (tok.indent > seqIndent) throw Error('Unexpected indentation in OpenAPI YAML sequence.')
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
          const nextTok = peekLine()
          if (nextTok && nextTok.indent === inlineItemIndent && (nextTok.stripped === '-' || nextTok.stripped.startsWith('- '))) {
            firstVal = parseSequence(inlineItemIndent, depth + 1)
          } else {
            const child = parseNode(inlineItemIndent + 1, depth + 1)
            firstVal = child || { kind: 'scalar', line: tok.lineNum, value: '' }
          }
        } else if (kv.rest === '|' || kv.rest === '>' || kv.rest === '|-' || kv.rest === '|+' || kv.rest === '>-' || kv.rest === '>+') {
          firstVal = parseBlockScalar(kv.rest, inlineItemIndent, tok.lineNum)
        } else {
          firstVal = consumeFlowRest(kv.rest, tok.lineNum)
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
            const afterNext = peekLine()
            if (afterNext && afterNext.indent === inlineItemIndent && (afterNext.stripped === '-' || afterNext.stripped.startsWith('- '))) {
              nextVal = parseSequence(inlineItemIndent, depth + 1)
            } else {
              const child = parseNode(inlineItemIndent + 1, depth + 1)
              nextVal = child || { kind: 'scalar', line: nextTok.lineNum, value: '' }
            }
          } else if (nextKv.rest === '|' || nextKv.rest === '>' || nextKv.rest === '|-' || nextKv.rest === '|+' || nextKv.rest === '>-' || nextKv.rest === '>+') {
            nextVal = parseBlockScalar(nextKv.rest, inlineItemIndent, nextTok.lineNum)
          } else {
            nextVal = consumeFlowRest(nextKv.rest, nextTok.lineNum)
          }
          entries.set(nextKv.key, { keyLine: nextTok.lineNum, val: nextVal })
        }

        items.push({ kind: 'map', line: tok.lineNum, entries })
        continue
      }

      items.push(consumeFlowRest(afterDash, tok.lineNum))
    }

    return { kind: 'seq', line: startLine || 1, items }
  }

  const parseMapping = (mapIndent, depth) => {
    if (depth > 30) throw Error('OpenAPI nesting exceeds maximum depth.')
    const entries = new Map()
    let startLine = null

    while (true) {
      const tok = peekLine()
      if (!tok || tok.indent < mapIndent) break
      if (tok.indent > mapIndent) throw Error('Unexpected indentation in OpenAPI YAML mapping.')
      if (tok.stripped === '-' || tok.stripped.startsWith('- ')) break

      const kv = splitKeyVal(tok.stripped)
      if (!kv) throw Error('Expected key: value mapping entry in OpenAPI YAML.')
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
        valNode = consumeFlowRest(kv.rest, tok.lineNum)
      }

      entries.set(kv.key, { keyLine: tok.lineNum, val: valNode })
    }

    return { kind: 'map', line: startLine || 1, entries }
  }

  const ast = parseNode(0, 0)
  const trailing = peekLine()
  if (trailing) {
    throw Error('Unexpected trailing content in OpenAPI YAML.')
  }
  return ast
}

const getEntry = (mapNode, key) => (mapNode?.kind === 'map' ? mapNode.entries.get(key) : undefined)
const getStr = node => (node?.kind === 'scalar' ? node.value : undefined)
const getBool = node => {
  if (node?.kind !== 'scalar') return undefined
  const lower = node.value.trim().toLowerCase()
  if (lower === 'true') return true
  if (lower === 'false') return false
  return undefined
}

function decodePointerSegment(seg) {
  return seg.replace(/~1/g, '/').replace(/~0/g, '~')
}

function resolveLocalRef(rootAst, refStr) {
  if (typeof refStr !== 'string' || !refStr.startsWith('#/')) return undefined
  const parts = refStr.slice(2).split('/').map(decodePointerSegment)
  let current = rootAst
  for (const part of parts) {
    if (!current) return undefined
    if (current.kind === 'map') {
      const entry = current.entries.get(part)
      current = entry ? entry.val : undefined
    } else if (current.kind === 'seq') {
      if (!/^\d+$/.test(part)) return undefined
      const idx = Number(part)
      current = current.items[idx]
    } else {
      return undefined
    }
  }
  return current
}

function resolveNode(rootAst, node, seen = new Set()) {
  let cur = node
  while (cur?.kind === 'map') {
    const refEntry = getEntry(cur, '$ref')
    const refStr = getStr(refEntry?.val)
    if (!refStr || !refStr.startsWith('#/')) break
    if (seen.has(refStr)) break
    seen.add(refStr)
    const target = resolveLocalRef(rootAst, refStr)
    if (!target) break
    cur = target
  }
  return cur
}

export function checkOpenApi({ spec } = {}) {
  if (typeof spec !== 'string' || !spec.trim()) {
    throw Error('OpenAPI specification input must be a nonempty UTF-8 string.')
  }
  if (bytes(spec) > maxBytes) {
    throw Error('OpenAPI specification exceeds 512 KiB limit.')
  }
  if (invalidChars.test(spec)) {
    throw Error('OpenAPI specification contains unsupported characters.')
  }

  const normalized = spec.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
  const rawLines = normalized.split('\n')
  if (rawLines.length > maxLines) {
    throw Error('OpenAPI specification exceeds 20,000 lines.')
  }

  const trimmed = normalized.trim()
  let rootAst
  let linesChecked = 0

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed
    try {
      parsed = JSON.parse(normalized)
    } catch {
      throw Error('Invalid JSON in OpenAPI specification.')
    }
    if (!isPlainObject(parsed)) {
      throw Error('OpenAPI JSON root must be an object.')
    }
    rootAst = jsonToAst(parsed)
    linesChecked = rawLines.filter(l => l.trim() !== '').length
  } else {
    rootAst = parseYamlDocument(rawLines)
    if (!rootAst || rootAst.kind !== 'map') {
      throw Error('OpenAPI YAML root must be a mapping.')
    }
    linesChecked = rawLines.filter(l => {
      const t = l.trim()
      return t !== '' && !t.startsWith('#') && t !== '---' && t !== '...'
    }).length
  }

  const counts = {
    linesChecked,
    pathsChecked: 0,
    operationsChecked: 0,
    schemasChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    insecureTransport: 0,
    missingAuth: 0,
    weakAuth: 0,
    sensitiveParam: 0,
    secretExposed: 0,
    schemaHygiene: 0,
    missingMetadata: 0
  }

  const events = []
  let totalEvents = 0

  const pushEvent = (kind, details) => {
    totalEvents++
    if (kind.endsWith('_warning')) counts.warnings++
    else counts.invalid++
    if (events.length < maxEvents) {
      events.push({ kind, ...details })
    }
  }

  const addFlag = (set, flag, counterKey) => {
    if (!set.has(flag)) {
      set.add(flag)
      if (counterKey) counts[counterKey]++
    }
  }

  // Track $ref resolution and secret scans across the AST (once per node).
  let totalNodesVisited = 0
  const secretFlaggedLines = new Set()
  const refChecked = new Set()

  const scanNodeSecretsAndRefs = (node, contextKey = '', parentLine = 1, pathIndex, operationIndex) => {
    if (!node || typeof node !== 'object') return
    totalNodesVisited++
    if (totalNodesVisited > 50000) {
      throw Error('OpenAPI specification exceeds maximum complexity.')
    }

    if (node.kind === 'scalar') {
      const val = node.value
      const isExampleOrDefault = contextKey === 'example' || contextKey === 'default' || contextKey === 'value'
      const secretHit = hasSecretInText(val) ||
        (isExampleOrDefault && sensitiveSchemaFieldRe.test(contextKey) && val.trim().length >= 6 && !isPlaceholder(val))
      if (secretHit && !secretFlaggedLines.has(node.line)) {
        secretFlaggedLines.add(node.line)
        counts.secretExposed++
        pushEvent('spec_warning', {
          line: node.line,
          ...(pathIndex !== undefined ? { pathIndex } : {}),
          ...(operationIndex !== undefined ? { operationIndex } : {}),
          flags: ['secret_exposed']
        })
      }
      return
    }

    if (node.kind === 'seq') {
      for (const item of node.items) {
        scanNodeSecretsAndRefs(item, contextKey, item.line || parentLine, pathIndex, operationIndex)
      }
      return
    }

    if (node.kind === 'map') {
      const refEntry = getEntry(node, '$ref')
      if (refEntry && refEntry.val?.kind === 'scalar') {
        const refVal = refEntry.val.value.trim()
        const refId = `${refEntry.keyLine}:${refVal}`
        if (!refChecked.has(refId)) {
          refChecked.add(refId)
          if (refVal.startsWith('#/')) {
            if (!resolveLocalRef(rootAst, refVal)) {
              pushEvent('spec_error', {
                line: refEntry.keyLine,
                ...(pathIndex !== undefined ? { pathIndex } : {}),
                ...(operationIndex !== undefined ? { operationIndex } : {}),
                flags: ['unresolved_ref']
              })
            }
          } else if (isInsecureHttpUrl(refVal)) {
            counts.insecureTransport++
            pushEvent('spec_warning', {
              line: refEntry.keyLine,
              ...(pathIndex !== undefined ? { pathIndex } : {}),
              ...(operationIndex !== undefined ? { operationIndex } : {}),
              flags: ['insecure_ref_url']
            })
          }
        }
      }

      for (const [k, entry] of node.entries) {
        // Check example/default scalar when parent key in properties is sensitive, or sensitive x-* extensions
        if (((k === 'example' || k === 'default') && sensitiveSchemaFieldRe.test(contextKey)) ||
            (k.toLowerCase().startsWith('x-') && sensitiveSchemaFieldRe.test(k))) {
          if (entry.val?.kind === 'scalar') {
            const val = entry.val.value
            if (val.trim().length >= 6 && !isPlaceholder(val) && !secretFlaggedLines.has(entry.val.line)) {
              secretFlaggedLines.add(entry.val.line)
              counts.secretExposed++
              pushEvent('spec_warning', {
                line: entry.val.line,
                ...(pathIndex !== undefined ? { pathIndex } : {}),
                ...(operationIndex !== undefined ? { operationIndex } : {}),
                flags: ['secret_exposed']
              })
            }
          }
        }
        const nextKey = (k === 'example' || k === 'default' || k === 'examples' || k === 'value') ? (contextKey || k) : k
        scanNodeSecretsAndRefs(entry.val, nextKey, entry.keyLine, pathIndex, operationIndex)
      }
    }
  }

  // 1. Validate spec version & root metadata
  const openapiEntry = getEntry(rootAst, 'openapi')
  const swaggerEntry = getEntry(rootAst, 'swagger')
  const openapiVer = getStr(openapiEntry?.val)?.trim()
  const swaggerVer = getStr(swaggerEntry?.val)?.trim()
  const isOpenApi3 = Boolean(openapiVer)
  const isSwagger2 = !isOpenApi3 && Boolean(swaggerVer)

  if (!openapiVer && !swaggerVer) {
    pushEvent('spec_error', { line: rootAst.line, flags: ['missing_spec_version'] })
  } else if (isOpenApi3 && !/^3\.[01]\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(openapiVer)) {
    pushEvent('spec_error', { line: openapiEntry.keyLine, flags: ['unsupported_spec_version'] })
  } else if (isSwagger2 && swaggerVer !== '2.0') {
    pushEvent('spec_error', { line: swaggerEntry.keyLine, flags: ['unsupported_spec_version'] })
  }

  const infoEntry = getEntry(rootAst, 'info')
  if (!infoEntry || infoEntry.val?.kind !== 'map') {
    pushEvent('spec_error', { line: infoEntry?.keyLine || rootAst.line, flags: ['missing_info'] })
  } else {
    const infoFlags = new Set()
    const titleStr = getStr(getEntry(infoEntry.val, 'title')?.val)?.trim()
    const verStr = getStr(getEntry(infoEntry.val, 'version')?.val)?.trim()
    if (!titleStr) addFlag(infoFlags, 'missing_info_title', 'missingMetadata')
    if (!verStr) addFlag(infoFlags, 'missing_info_version', 'missingMetadata')
    if (infoFlags.size) {
      pushEvent('spec_warning', { line: infoEntry.keyLine, flags: [...infoFlags] })
    }
  }

  // 2. Check global servers / Swagger host & schemes
  const checkServersNode = (serversEntry, pathIndex, operationIndex) => {
    if (!serversEntry) return
    if (serversEntry.val?.kind !== 'seq') {
      pushEvent('spec_error', {
        line: serversEntry.keyLine,
        ...(pathIndex !== undefined ? { pathIndex } : {}),
        ...(operationIndex !== undefined ? { operationIndex } : {}),
        flags: ['invalid_servers']
      })
      return
    }
    for (const srv of serversEntry.val.items) {
      if (srv.kind !== 'map') continue
      const urlEntry = getEntry(srv, 'url')
      const url = getStr(urlEntry?.val)?.trim()
      if (url && isInsecureHttpUrl(url)) {
        counts.insecureTransport++
        pushEvent('server_warning', {
          line: urlEntry.keyLine,
          ...(pathIndex !== undefined ? { pathIndex } : {}),
          ...(operationIndex !== undefined ? { operationIndex } : {}),
          flags: ['insecure_server_url']
        })
      }
    }
  }

  checkServersNode(getEntry(rootAst, 'servers'))

  if (isSwagger2) {
    const hostVal = getStr(getEntry(rootAst, 'host')?.val)?.trim() || ''
    const hostIsLocal = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(hostVal)
    const schemesEntry = getEntry(rootAst, 'schemes')
    if (schemesEntry?.val?.kind === 'seq') {
      const hasHttp = schemesEntry.val.items.some(it => getStr(it)?.trim().toLowerCase() === 'http')
      if (hasHttp && !hostIsLocal) {
        counts.insecureTransport++
        pushEvent('server_warning', { line: schemesEntry.keyLine, flags: ['http_scheme_enabled'] })
      }
    }
  }

  // 3. Check securitySchemes / securityDefinitions
  const componentsEntry = getEntry(rootAst, 'components')
  const secSchemesEntry = isSwagger2
    ? getEntry(rootAst, 'securityDefinitions')
    : getEntry(componentsEntry?.val, 'securitySchemes')

  if (secSchemesEntry?.val?.kind === 'map') {
    for (const [, schemeEntry] of secSchemesEntry.val.entries) {
      const scheme = resolveNode(rootAst, schemeEntry.val)
      if (!scheme || scheme.kind !== 'map') continue
      const schemeType = getStr(getEntry(scheme, 'type')?.val)?.trim().toLowerCase()
      const schemeFlags = new Set()

      if (schemeType === 'basic') {
        addFlag(schemeFlags, 'http_basic_auth', 'weakAuth')
      } else if (schemeType === 'http') {
        const httpScheme = getStr(getEntry(scheme, 'scheme')?.val)?.trim().toLowerCase()
        if (httpScheme === 'basic') addFlag(schemeFlags, 'http_basic_auth', 'weakAuth')
      } else if (schemeType === 'apikey') {
        const loc = getStr(getEntry(scheme, 'in')?.val)?.trim().toLowerCase()
        if (loc === 'query') addFlag(schemeFlags, 'api_key_in_query', 'weakAuth')
      } else if (schemeType === 'oauth2') {
        if (isSwagger2) {
          const flow = getStr(getEntry(scheme, 'flow')?.val)?.trim().toLowerCase()
          if (flow === 'implicit') addFlag(schemeFlags, 'oauth2_implicit_flow', 'weakAuth')
          else if (flow === 'password') addFlag(schemeFlags, 'oauth2_password_flow', 'weakAuth')
          const authUrl = getStr(getEntry(scheme, 'authorizationUrl')?.val)
          const tokUrl = getStr(getEntry(scheme, 'tokenUrl')?.val)
          if (isInsecureHttpUrl(authUrl) || isInsecureHttpUrl(tokUrl)) {
            addFlag(schemeFlags, 'insecure_oauth_url', 'insecureTransport')
          }
        } else {
          const flows = getEntry(scheme, 'flows')?.val
          if (flows?.kind === 'map') {
            if (getEntry(flows, 'implicit')) addFlag(schemeFlags, 'oauth2_implicit_flow', 'weakAuth')
            if (getEntry(flows, 'password')) addFlag(schemeFlags, 'oauth2_password_flow', 'weakAuth')
            for (const [, flowEntry] of flows.entries) {
              if (flowEntry.val?.kind !== 'map') continue
              const authUrl = getStr(getEntry(flowEntry.val, 'authorizationUrl')?.val)
              const tokUrl = getStr(getEntry(flowEntry.val, 'tokenUrl')?.val)
              const refUrl = getStr(getEntry(flowEntry.val, 'refreshUrl')?.val)
              if (isInsecureHttpUrl(authUrl) || isInsecureHttpUrl(tokUrl) || isInsecureHttpUrl(refUrl)) {
                addFlag(schemeFlags, 'insecure_oauth_url', 'insecureTransport')
              }
            }
          }
        }
      } else if (schemeType === 'openidconnect') {
        const oidcUrl = getStr(getEntry(scheme, 'openIdConnectUrl')?.val)
        if (isInsecureHttpUrl(oidcUrl)) {
          addFlag(schemeFlags, 'insecure_oauth_url', 'insecureTransport')
        }
      }

      if (schemeFlags.size) {
        pushEvent('security_scheme_warning', { line: schemeEntry.keyLine, flags: [...schemeFlags] })
      }
    }
  }

  // Evaluate global security
  const analyzeSecurityEntry = secEntry => {
    if (!secEntry) return { state: 'missing' }
    if (secEntry.val?.kind !== 'seq') return { state: 'invalid' }
    const items = secEntry.val.items
    if (items.length === 0) return { state: 'empty_array' }
    const hasEmptyObj = items.some(it => it.kind === 'map' && it.entries.size === 0)
    const hasNamedScheme = items.some(it => it.kind === 'map' && it.entries.size > 0)
    if (hasEmptyObj) return { state: 'empty_object_entry' }
    if (hasNamedScheme) return { state: 'required' }
    return { state: 'missing' }
  }

  const globalSecEntry = getEntry(rootAst, 'security')
  const globalSec = analyzeSecurityEntry(globalSecEntry)
  if (globalSec.state === 'empty_object_entry') {
    counts.missingAuth++
    pushEvent('spec_warning', { line: globalSecEntry.keyLine, flags: ['empty_security_override'] })
  } else if (globalSec.state === 'invalid') {
    pushEvent('spec_error', { line: globalSecEntry.keyLine, flags: ['invalid_security'] })
  }

  // Helper to inspect schemas recursively (without looping on cyclic $ref)
  const inspectSchemaFlags = (schemaNode, flags, inRequestContext, visited = new Set()) => {
    const resolved = resolveNode(rootAst, schemaNode)
    if (!resolved || resolved.kind !== 'map') return
    if (visited.has(resolved)) return
    visited.add(resolved)
    if (visited.size > 200) return

    const schemaType = getStr(getEntry(resolved, 'type')?.val)?.trim().toLowerCase()
    const propsEntry = getEntry(resolved, 'properties')
    const itemsEntry = getEntry(resolved, 'items')
    const addPropsEntry = getEntry(resolved, 'additionalProperties')

    if (schemaType === 'array' || (!schemaType && itemsEntry)) {
      if (!getEntry(resolved, 'maxItems')) {
        addFlag(flags, 'unbounded_array_schema', 'schemaHygiene')
      }
      if (itemsEntry) {
        inspectSchemaFlags(itemsEntry.val, flags, inRequestContext, visited)
      }
    }

    if (inRequestContext && schemaType === 'string') {
      const format = getStr(getEntry(resolved, 'format')?.val)?.trim().toLowerCase() || ''
      const hasBound = Boolean(
        getEntry(resolved, 'maxLength') ||
        getEntry(resolved, 'enum') ||
        getEntry(resolved, 'const') ||
        getEntry(resolved, 'pattern') ||
        safeStringFormats.has(format)
      )
      if (!hasBound) {
        addFlag(flags, 'unbounded_string_input', 'schemaHygiene')
      }
    }

    if (schemaType === 'object' || propsEntry) {
      if (addPropsEntry) {
        const addBool = getBool(addPropsEntry.val)
        if (addBool === true) {
          addFlag(flags, 'permissive_additional_properties', 'schemaHygiene')
        }
      } else if (propsEntry?.val?.kind === 'map' && propsEntry.val.entries.size > 0) {
        addFlag(flags, 'missing_additional_properties_false', 'schemaHygiene')
      }

      if (propsEntry?.val?.kind === 'map') {
        for (const [, propEntry] of propsEntry.val.entries) {
          // Only inspect inline nested schemas here; $ref to component schemas are checked once at component level
          if (!getEntry(propEntry.val, '$ref')) {
            inspectSchemaFlags(propEntry.val, flags, inRequestContext, visited)
          }
        }
      }
    }

    for (const combiner of ['allOf', 'anyOf', 'oneOf']) {
      const combEntry = getEntry(resolved, combiner)
      if (combEntry?.val?.kind === 'seq') {
        for (const sub of combEntry.val.items) {
          if (!getEntry(sub, '$ref')) {
            inspectSchemaFlags(sub, flags, inRequestContext, visited)
          }
        }
      }
    }
  }

  // 4. Inspect component schemas / Swagger definitions once each
  const schemasMapEntry = isSwagger2
    ? getEntry(rootAst, 'definitions')
    : getEntry(componentsEntry?.val, 'schemas')

  if (schemasMapEntry?.val?.kind === 'map') {
    for (const [, schemaEntry] of schemasMapEntry.val.entries) {
      counts.schemasChecked++
      if (counts.schemasChecked > maxEntries) {
        throw Error('OpenAPI specification exceeds 5,000 schemas.')
      }
      const schemaFlags = new Set()
      inspectSchemaFlags(schemaEntry.val, schemaFlags, true)
      if (schemaFlags.size) {
        pushEvent('schema_warning', { line: schemaEntry.keyLine, flags: [...schemaFlags] })
      }
    }
  }

  // 5. Inspect paths & webhooks
  const pathsEntry = getEntry(rootAst, 'paths')
  const webhooksEntry = getEntry(rootAst, 'webhooks')

  if (!pathsEntry && !webhooksEntry) {
    pushEvent('spec_error', { line: rootAst.line, flags: ['missing_paths'] })
  }

  const rootConsumes = getEntry(rootAst, 'consumes')?.val
  const rootProduces = getEntry(rootAst, 'produces')?.val

  const checkMediaTypeList = (seqNode, flags) => {
    if (seqNode?.kind !== 'seq') return
    for (const item of seqNode.items) {
      const mt = getStr(item)?.trim().toLowerCase()
      if (mt === '*/*') addFlag(flags, 'wildcard_media_type', 'schemaHygiene')
    }
  }

  const checkParamNode = (paramNode, opFlags) => {
    const p = resolveNode(rootAst, paramNode)
    if (!p || p.kind !== 'map') return
    const pIn = getStr(getEntry(p, 'in')?.val)?.trim().toLowerCase()
    const pName = getStr(getEntry(p, 'name')?.val)?.trim() || ''

    if ((pIn === 'query' || pIn === 'path') && sensitiveParamNameRe.test(pName)) {
      addFlag(opFlags, 'sensitive_param_in_url', 'sensitiveParam')
    }

    if (pIn === 'body') {
      const schemaEntry = getEntry(p, 'schema')
      if (!schemaEntry) {
        addFlag(opFlags, 'missing_request_schema', 'schemaHygiene')
      } else if (!getEntry(schemaEntry.val, '$ref')) {
        inspectSchemaFlags(schemaEntry.val, opFlags, true)
      }
      return
    }

    const schemaNode = getEntry(p, 'schema')?.val || p
    if (!getEntry(schemaNode, '$ref')) {
      inspectSchemaFlags(schemaNode, opFlags, true)
    }
  }

  const inspectOperationMap = (containerEntry, requireLeadingSlash) => {
    if (!containerEntry) return
    if (containerEntry.val?.kind !== 'map') {
      pushEvent('spec_error', { line: containerEntry.keyLine, flags: ['invalid_paths'] })
      return
    }

    for (const [pathKey, pathEntry] of containerEntry.val.entries) {
      counts.pathsChecked++
      if (counts.pathsChecked > maxEntries) {
        throw Error('OpenAPI specification exceeds 5,000 paths.')
      }
      const pathIndex = counts.pathsChecked

      if (requireLeadingSlash && !pathKey.startsWith('/')) {
        pushEvent('spec_error', { line: pathEntry.keyLine, pathIndex, flags: ['invalid_path_key'] })
        continue
      }

      const pathItem = resolveNode(rootAst, pathEntry.val)
      if (!pathItem || pathItem.kind !== 'map') {
        pushEvent('spec_error', { line: pathEntry.keyLine, pathIndex, flags: ['invalid_path_item'] })
        continue
      }

      checkServersNode(getEntry(pathItem, 'servers'), pathIndex)
      const pathParamsEntry = getEntry(pathItem, 'parameters')

      for (const [methodKey, opEntry] of pathItem.entries) {
        const methodLower = methodKey.toLowerCase()
        if (!httpMethods.has(methodLower)) continue

        counts.operationsChecked++
        if (counts.operationsChecked > maxEntries) {
          throw Error('OpenAPI specification exceeds 5,000 operations.')
        }
        const operationIndex = counts.operationsChecked

        if (opEntry.val?.kind !== 'map') {
          pushEvent('operation_error', { line: opEntry.keyLine, pathIndex, operationIndex, flags: ['invalid_operation'] })
          continue
        }

        const op = opEntry.val
        const opFlags = new Set()

        // Metadata
        const opId = getStr(getEntry(op, 'operationId')?.val)?.trim()
        if (!opId) {
          addFlag(opFlags, 'missing_operation_id', 'missingMetadata')
        }

        // Operation servers
        checkServersNode(getEntry(op, 'servers'), pathIndex, operationIndex)

        // Operation security
        const opSecEntry = getEntry(op, 'security')
        if (opSecEntry) {
          const opSec = analyzeSecurityEntry(opSecEntry)
          if (opSec.state === 'invalid') {
            pushEvent('operation_error', { line: opSecEntry.keyLine, pathIndex, operationIndex, flags: ['invalid_security'] })
          } else if (opSec.state === 'empty_object_entry') {
            addFlag(opFlags, 'empty_security_override', 'missingAuth')
          } else if (opSec.state === 'empty_array' && mutatingMethods.has(methodLower)) {
            addFlag(opFlags, 'unauthenticated_write_operation', 'missingAuth')
          }
        } else if (globalSec.state !== 'required') {
          addFlag(opFlags, 'missing_operation_security', 'missingAuth')
        }

        // Parameters (path-level + operation-level)
        if (pathParamsEntry?.val?.kind === 'seq') {
          for (const pNode of pathParamsEntry.val.items) {
            checkParamNode(pNode, opFlags)
          }
        }
        const opParamsEntry = getEntry(op, 'parameters')
        if (opParamsEntry?.val?.kind === 'seq') {
          for (const pNode of opParamsEntry.val.items) {
            checkParamNode(pNode, opFlags)
          }
        }

        // Swagger 2.0 consumes/produces
        if (isSwagger2) {
          checkMediaTypeList(getEntry(op, 'consumes')?.val || rootConsumes, opFlags)
          checkMediaTypeList(getEntry(op, 'produces')?.val || rootProduces, opFlags)
        }

        // OpenAPI 3.x requestBody
        const reqBodyEntry = getEntry(op, 'requestBody')
        if (reqBodyEntry) {
          const reqBody = resolveNode(rootAst, reqBodyEntry.val)
          if (reqBody?.kind === 'map') {
            const contentEntry = getEntry(reqBody, 'content')
            if (!contentEntry || contentEntry.val?.kind !== 'map' || contentEntry.val.entries.size === 0) {
              addFlag(opFlags, 'missing_request_schema', 'schemaHygiene')
            } else {
              for (const [mediaType, mediaEntry] of contentEntry.val.entries) {
                if (mediaType.trim().toLowerCase() === '*/*') {
                  addFlag(opFlags, 'wildcard_media_type', 'schemaHygiene')
                }
                const mediaMap = mediaEntry.val
                if (mediaMap?.kind === 'map') {
                  const schemaEntry = getEntry(mediaMap, 'schema')
                  if (!schemaEntry) {
                    addFlag(opFlags, 'missing_request_schema', 'schemaHygiene')
                  } else if (!getEntry(schemaEntry.val, '$ref')) {
                    inspectSchemaFlags(schemaEntry.val, opFlags, true)
                  }
                }
              }
            }
          }
        }

        // Responses
        const responsesEntry = getEntry(op, 'responses')
        if (!responsesEntry || responsesEntry.val?.kind !== 'map' || responsesEntry.val.entries.size === 0) {
          pushEvent('operation_error', {
            line: responsesEntry?.keyLine || opEntry.keyLine,
            pathIndex,
            operationIndex,
            flags: ['missing_responses']
          })
          continue
        }

        counts.valid++

        let hasErrorResponse = false
        for (const [statusKey, respEntry] of responsesEntry.val.entries) {
          const statusNorm = statusKey.trim().toLowerCase()
          if (statusNorm === 'default' || /^[45](?:\d\d|xx)$/.test(statusNorm)) {
            hasErrorResponse = true
          }
          const resp = resolveNode(rootAst, respEntry.val)
          if (!resp || resp.kind !== 'map') continue
          const contentEntry = getEntry(resp, 'content')
          if (contentEntry?.val?.kind === 'map') {
            for (const [mediaType, mediaEntry] of contentEntry.val.entries) {
              if (mediaType.trim().toLowerCase() === '*/*') {
                addFlag(opFlags, 'wildcard_media_type', 'schemaHygiene')
              }
              const schemaEntry = getEntry(mediaEntry.val, 'schema')
              if (schemaEntry && !getEntry(schemaEntry.val, '$ref')) {
                inspectSchemaFlags(schemaEntry.val, opFlags, false)
              }
            }
          } else {
            const respSchemaEntry = getEntry(resp, 'schema')
            if (respSchemaEntry && !getEntry(respSchemaEntry.val, '$ref')) {
              inspectSchemaFlags(respSchemaEntry.val, opFlags, false)
            }
          }
        }

        if (!hasErrorResponse) {
          addFlag(opFlags, 'missing_error_responses', 'schemaHygiene')
        }

        if (opFlags.size) {
          pushEvent('operation_warning', {
            line: opEntry.keyLine,
            pathIndex,
            operationIndex,
            flags: [...opFlags]
          })
        }
      }
    }
  }

  inspectOperationMap(pathsEntry, true)
  inspectOperationMap(webhooksEntry, false)

  // 6. Scan entire AST for embedded secrets and unresolved/insecure $ref
  scanNodeSecretsAndRefs(rootAst, '', rootAst.line)

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
