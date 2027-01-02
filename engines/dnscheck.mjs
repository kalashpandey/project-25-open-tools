// SPDX-License-Identifier: MIT
// Local DNS zone & record hygiene checker (BIND zone files and JSON record exports).
// Parses DNS records in memory and returns redacted counts, 1-based line numbers,
// optional record indices, and enum flags without echoing domain names, hostnames,
// IP addresses, TXT payloads, SPF/DMARC/DKIM strings, emails, comments, or secrets.

const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxItems = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const pemKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/
const jwtRe = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/
const authHeaderRe = /\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+([^\s'"]{8,})/i
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|git\+https?|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|[\s;|&,?])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|client_?secret|token)\s*=\s*(['"]?)([^\s'",;|&]{4,})\1/gi
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example(?:[_-][a-z0-9_-]*)?|sample(?:[_-][a-z0-9_-]*)?|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$\([^)]{1,128}\)|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i
const nonLocalHttpRe = /http:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\]|::1)(?:[:/?#\s"']|$))[^\s"'<>]+/i

const knownClasses = new Set(['IN', 'CH', 'HS'])
const knownTypes = new Set([
  'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA', 'PTR', 'SOA',
  'ALIAS', 'HTTPS', 'SVCB', 'SPF', 'HINFO', 'WKS', 'RP', 'DS', 'DNSKEY',
  'NAPTR', 'SSHFP', 'TLSA', 'URI', 'LOC', 'CERT', 'DNAME'
])
const deprecatedTypes = new Set(['SPF', 'HINFO', 'WKS', 'RP'])

function isPlaceholder(value) {
  const s = String(value || '').trim()
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const inner = s.slice(1, -1).trim()
    return !inner || placeholderRe.test(inner)
  }
  return !s || placeholderRe.test(s)
}

function hasSecretInText(text) {
  if (!text || typeof text !== 'string') return false
  if (providerKeyRe.test(text) || pemKeyRe.test(text) || jwtRe.test(text)) return true

  const authMatch = authHeaderRe.exec(text)
  if (authMatch && !isPlaceholder(authMatch[1])) return true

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

function parseBindTtl(raw) {
  if (raw === undefined || raw === null || raw === '') return null
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 0 || raw > 2147483647) return NaN
    return raw
  }
  const s = String(raw).trim()
  if (/^\d+$/.test(s)) {
    const n = Number(s)
    return n <= 2147483647 ? n : NaN
  }
  if (!/^(?:\d+[smhdw])+$/i.test(s)) return NaN
  const mult = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }
  let total = 0
  const re = /(\d+)([smhdw])/gi
  let m
  while ((m = re.exec(s)) !== null) {
    total += Number(m[1]) * mult[m[2].toLowerCase()]
    if (total > 2147483647) return NaN
  }
  return total
}

function looksLikeTtl(tok) {
  return /^(?:\d+|\d+[smhdw](?:\d+[smhdw])*)$/i.test(tok)
}

function parseIpv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim())
  if (!m) return null
  const octets = []
  for (let i = 1; i <= 4; i++) {
    const seg = m[i]
    if (seg.length > 1 && seg.startsWith('0')) return null
    const v = Number(seg)
    if (v < 0 || v > 255) return null
    octets.push(v)
  }
  return octets
}

function isInternalIpv4(octets) {
  const [a, b] = octets
  if (a === 10) return true
  if (a === 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a === 0) return true
  return false
}

function parseIpv6(ip) {
  const s = ip.trim().toLowerCase()
  if (!s || !s.includes(':')) return null
  if (s.includes(':::')) return null
  const halves = s.split('::')
  if (halves.length > 2) return null

  const parseGroups = (part, allowV4) => {
    if (!part) return []
    const items = part.split(':')
    const out = []
    for (let i = 0; i < items.length; i++) {
      const seg = items[i]
      if (!seg) return null
      if (allowV4 && i === items.length - 1 && seg.includes('.')) {
        const v4 = parseIpv4(seg)
        if (!v4) return null
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(seg)) return null
        out.push(parseInt(seg, 16))
      }
    }
    return out
  }

  const left = parseGroups(halves[0], halves.length === 1)
  if (left === null) return null
  if (halves.length === 1) {
    return left.length === 8 ? left : null
  }
  const right = parseGroups(halves[1], true)
  if (right === null) return null
  const total = left.length + right.length
  if (total >= 8) return null
  const missing = 8 - total
  return [...left, ...new Array(missing).fill(0), ...right]
}

function isInternalIpv6(groups) {
  const allZero = groups.every(g => g === 0)
  if (allZero) return true
  const isLoopback = groups.slice(0, 7).every(g => g === 0) && groups[7] === 1
  if (isLoopback) return true
  // fc00::/7 (Unique Local Addresses)
  if ((groups[0] & 0xfe00) === 0xfc00) return true
  // fe80::/10 (Link-local)
  if ((groups[0] & 0xffc0) === 0xfe80) return true
  // ::ffff:0:0/96 mapped IPv4
  if (groups.slice(0, 5).every(g => g === 0) && groups[5] === 0xffff) {
    const octets = [(groups[6] >> 8) & 0xff, groups[6] & 0xff, (groups[7] >> 8) & 0xff, groups[7] & 0xff]
    return isInternalIpv4(octets)
  }
  return false
}

function normalizeOrigin(origin) {
  if (!origin) return ''
  let s = origin.trim().toLowerCase()
  if (s === '.' || s === '@') return '.'
  if (!s.endsWith('.')) s += '.'
  return s
}

function normalizeOwner(rawOwner, origin) {
  const o = String(rawOwner || '').trim().toLowerCase()
  if (!o || o === '@') return origin || '@'
  if (o.endsWith('.')) return o
  if (origin && origin !== '.') return `${o}.${origin}`
  return o
}

function isApexOwner(owner, rawOwner, origin) {
  if (String(rawOwner || '').trim() === '@') return true
  const norm = owner.toLowerCase()
  if (origin && origin !== '.') {
    return norm === origin || norm === origin.slice(0, -1)
  }
  return norm === '@' || norm === '.'
}

function hasMissingTrailingDot(nameToken, origin) {
  if (!origin || origin === '.' || !nameToken) return false
  const raw = nameToken.trim().toLowerCase()
  if (!raw || raw === '@' || raw.endsWith('.')) return false
  const originNoDot = origin.endsWith('.') ? origin.slice(0, -1) : origin
  if (!originNoDot || !originNoDot.includes('.')) return false
  return raw === originNoDot || raw.endsWith(`.${originNoDot}`)
}

function isValidDomainToken(tok) {
  if (!tok || tok.length > 255) return false
  if (tok === '@' || tok === '.') return true
  const stripped = tok.endsWith('.') ? tok.slice(0, -1) : tok
  if (!stripped) return false
  const labels = stripped.split('.')
  return labels.every(lbl => {
    if (!lbl || lbl.length > 63) return false
    if (lbl === '*') return true
    return /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(lbl)
  })
}

function tokenizeRdata(rdata) {
  const tokens = []
  let i = 0
  const n = rdata.length
  while (i < n) {
    while (i < n && (rdata[i] === ' ' || rdata[i] === '\t' || rdata[i] === '\n')) i++
    if (i >= n) break
    if (rdata[i] === '"') {
      i++
      let val = ''
      let closed = false
      while (i < n) {
        const ch = rdata[i]
        if (ch === '\\' && i + 1 < n) {
          val += rdata[i + 1]
          i += 2
          continue
        }
        if (ch === '"') {
          closed = true
          i++
          break
        }
        val += ch
        i++
      }
      if (!closed) return { error: true, tokens }
      tokens.push({ kind: 'quoted', value: val })
    } else {
      const start = i
      while (i < n && rdata[i] !== ' ' && rdata[i] !== '\t' && rdata[i] !== '\n') {
        if (rdata[i] === '"') break
        i++
      }
      tokens.push({ kind: 'word', value: rdata.slice(start, i) })
    }
  }
  return { error: false, tokens }
}

function parseBindZone(source) {
  const comments = []
  const statements = []
  const parseErrors = []
  const lines = source.split('\n')

  let currentTokens = []
  let currentStartLine = 0
  let currentLeadingSpace = false
  let parenDepth = 0
  let parenStartLine = 0
  let inQuote = false
  let quoteStartLine = 0
  let tokenBuf = ''
  let tokenHasContent = false
  let seenDirectiveOrParen = false

  const flushStatement = () => {
    if (currentTokens.length > 0) {
      statements.push({
        line: currentStartLine,
        leadingSpace: currentLeadingSpace,
        tokens: currentTokens
      })
    }
    currentTokens = []
    currentStartLine = 0
    currentLeadingSpace = false
  }

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const lineNum = lineIdx + 1
    const lineStr = lines[lineIdx]

    if (parenDepth === 0 && !inQuote && currentTokens.length === 0) {
      currentLeadingSpace = lineStr.length > 0 && (lineStr[0] === ' ' || lineStr[0] === '\t')
    }

    let i = 0
    while (i < lineStr.length) {
      const ch = lineStr[i]

      if (inQuote) {
        if (ch === '\\' && i + 1 < lineStr.length) {
          tokenBuf += ch + lineStr[i + 1]
          i += 2
          continue
        }
        if (ch === '"') {
          tokenBuf += '"'
          inQuote = false
          i++
          continue
        }
        tokenBuf += ch
        i++
        continue
      }

      if (ch === ';') {
        comments.push({ line: lineNum, text: lineStr.slice(i + 1) })
        break
      }

      if (ch === '"') {
        if (!tokenHasContent) {
          if (currentStartLine === 0) currentStartLine = lineNum
          tokenHasContent = true
        }
        tokenBuf += '"'
        inQuote = true
        quoteStartLine = lineNum
        i++
        continue
      }

      if (ch === '(') {
        if (tokenHasContent) {
          currentTokens.push(tokenBuf)
          tokenBuf = ''
          tokenHasContent = false
        }
        if (parenDepth === 0) {
          parenStartLine = lineNum
          if (currentStartLine === 0) currentStartLine = lineNum
        }
        parenDepth++
        seenDirectiveOrParen = true
        i++
        continue
      }

      if (ch === ')') {
        if (tokenHasContent) {
          currentTokens.push(tokenBuf)
          tokenBuf = ''
          tokenHasContent = false
        }
        if (parenDepth === 0) {
          parseErrors.push({ line: lineNum, flag: 'invalid_syntax' })
        } else {
          parenDepth--
        }
        i++
        continue
      }

      if (ch === ' ' || ch === '\t') {
        if (tokenHasContent) {
          currentTokens.push(tokenBuf)
          tokenBuf = ''
          tokenHasContent = false
        }
        i++
        continue
      }

      if (!tokenHasContent) {
        if (currentStartLine === 0) currentStartLine = lineNum
        tokenHasContent = true
      }
      tokenBuf += ch
      i++
    }

    if (inQuote) {
      parseErrors.push({ line: quoteStartLine, flag: 'invalid_syntax' })
      inQuote = false
      tokenBuf = ''
      tokenHasContent = false
      currentTokens = []
      currentStartLine = 0
      parenDepth = 0
      continue
    }

    if (tokenHasContent) {
      currentTokens.push(tokenBuf)
      tokenBuf = ''
      tokenHasContent = false
    }

    if (parenDepth === 0) {
      flushStatement()
    }
  }

  if (parenDepth > 0) {
    parseErrors.push({ line: parenStartLine || lines.length, flag: 'invalid_syntax' })
    flushStatement()
  }

  let origin = ''
  let defaultTtl = null
  let lastOwner = ''
  const records = []

  for (const stmt of statements) {
    const toks = stmt.tokens
    if (!toks.length) continue
    const first = toks[0]

    if (first.startsWith('$')) {
      const dir = first.toUpperCase()
      seenDirectiveOrParen = true
      if (dir === '$ORIGIN') {
        if (toks.length !== 2 || !isValidDomainToken(toks[1])) {
          parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
        } else {
          origin = normalizeOrigin(toks[1])
        }
      } else if (dir === '$TTL') {
        if (toks.length !== 2) {
          parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
        } else {
          const ttlVal = parseBindTtl(toks[1])
          if (Number.isNaN(ttlVal)) {
            parseErrors.push({ line: stmt.line, flag: 'invalid_ttl' })
          } else {
            defaultTtl = ttlVal
          }
        }
      } else if (dir === '$INCLUDE' || dir === '$GENERATE') {
        if (toks.length < 2) {
          parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
        }
      } else {
        parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
      }
      continue
    }

    let idx = 0
    let rawOwner = ''
    if (stmt.leadingSpace) {
      if (!lastOwner) {
        parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
        continue
      }
      rawOwner = lastOwner
    } else {
      rawOwner = toks[idx++]
      lastOwner = rawOwner
    }

    let ttl = defaultTtl
    let ttlExplicit = false
    let ttlError = false
    let rclass = 'IN'

    // Parse optional TTL and CLASS in either order
    for (let step = 0; step < 2 && idx < toks.length; step++) {
      const tok = toks[idx]
      const up = tok.toUpperCase()
      if (knownClasses.has(up)) {
        rclass = up
        idx++
      } else if (!knownTypes.has(up) && (looksLikeTtl(tok) || (step === 0 && idx + 1 < toks.length &&
        (knownClasses.has(toks[idx + 1].toUpperCase()) || knownTypes.has(toks[idx + 1].toUpperCase()))))) {
        const parsedTtl = parseBindTtl(tok)
        if (Number.isNaN(parsedTtl)) {
          ttlError = true
        } else {
          ttl = parsedTtl
          ttlExplicit = true
        }
        idx++
      } else {
        break
      }
    }

    if (idx >= toks.length) {
      parseErrors.push({ line: stmt.line, flag: ttlError ? 'invalid_ttl' : 'invalid_syntax' })
      continue
    }

    const typeTok = toks[idx++].toUpperCase()
    if (!knownTypes.has(typeTok)) {
      parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
      continue
    }

    const rdataTokens = toks.slice(idx)
    if (rdataTokens.length === 0) {
      parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
      continue
    }

    const rdataRaw = rdataTokens.join(' ')
    const parsedRdata = tokenizeRdata(rdataRaw)
    if (parsedRdata.error) {
      parseErrors.push({ line: stmt.line, flag: 'invalid_syntax' })
      continue
    }

    const normalizedOwner = normalizeOwner(rawOwner, origin)
    records.push({
      line: stmt.line,
      recordIndex: records.length + 1,
      rawOwner,
      owner: normalizedOwner,
      isApex: isApexOwner(normalizedOwner, rawOwner, origin),
      ttl,
      ttlExplicit,
      ttlError,
      rclass,
      type: typeTok,
      rdataRaw,
      rdataTokens: parsedRdata.tokens,
      originAtRecord: origin
    })
  }

  return {
    mode: 'bind',
    origin,
    defaultTtl,
    comments,
    records,
    parseErrors,
    hasAnyContent: records.length > 0 || parseErrors.length > 0 || seenDirectiveOrParen
  }
}

function locateJsonRecordLines(source) {
  // Locate the 1-based line number of each `{` record element in the primary array.
  const lines = []
  let i = 0
  const n = source.length
  let line = 1
  let inStr = false
  let bracketDepth = 0
  let braceDepth = 0
  let targetBracketDepth = -1

  while (i < n) {
    const ch = source[i]
    if (ch === '\n') {
      line++
      i++
      continue
    }
    if (inStr) {
      if (ch === '\\' && i + 1 < n) {
        if (source[i + 1] === '\n') line++
        i += 2
        continue
      }
      if (ch === '"') inStr = false
      i++
      continue
    }
    if (ch === '"') {
      inStr = true
      i++
      continue
    }
    if (ch === '[') {
      bracketDepth++
      if (targetBracketDepth === -1 && braceDepth <= 1) {
        targetBracketDepth = bracketDepth
      }
    } else if (ch === ']') {
      if (bracketDepth === targetBracketDepth) targetBracketDepth = -2
      bracketDepth--
    } else if (ch === '{') {
      if (bracketDepth === targetBracketDepth && braceDepth === (source.trimStart().startsWith('{') ? 1 : 0)) {
        lines.push(line)
      }
      braceDepth++
    } else if (ch === '}') {
      braceDepth--
    }
    i++
  }
  return lines
}

function parseJsonZone(source) {
  const parsed = JSON.parse(source)
  let origin = ''
  let defaultTtl = null
  let rawRecords = null

  if (Array.isArray(parsed)) {
    rawRecords = parsed
  } else if (parsed && typeof parsed === 'object' && Array.isArray(parsed.records)) {
    if (typeof parsed.origin === 'string' && parsed.origin.trim()) {
      origin = normalizeOrigin(parsed.origin)
    }
    if (parsed.ttl !== undefined) {
      const t = parseBindTtl(parsed.ttl)
      if (Number.isNaN(t)) throw new Error('Invalid JSON TTL')
      defaultTtl = t
    }
    rawRecords = parsed.records
  } else {
    throw new Error('Expected JSON array or { records: [...] } object')
  }

  if (rawRecords.length === 0 || rawRecords.length > maxItems) {
    throw new Error('Invalid JSON record count')
  }

  const lineMap = locateJsonRecordLines(source)
  const records = []
  const parseErrors = []
  const comments = []

  for (let idx = 0; idx < rawRecords.length; idx++) {
    const rec = rawRecords[idx]
    const lineNum = lineMap[idx] || 1
    const recNum = idx + 1

    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
      parseErrors.push({ line: lineNum, recordIndex: recNum, flag: 'invalid_syntax' })
      continue
    }

    if (typeof rec.comment === 'string' && rec.comment.trim()) {
      comments.push({ line: lineNum, text: rec.comment })
    }

    const rawOwner = typeof rec.name === 'string' ? rec.name.trim()
      : (typeof rec.owner === 'string' ? rec.owner.trim() : '')
    const rawType = typeof rec.type === 'string' ? rec.type.trim().toUpperCase() : ''

    if (!rawOwner || !rawType || !knownTypes.has(rawType)) {
      parseErrors.push({ line: lineNum, recordIndex: recNum, flag: 'invalid_syntax' })
      continue
    }

    let ttl = defaultTtl
    let ttlExplicit = false
    let ttlError = false
    if (rec.ttl !== undefined && rec.ttl !== null && rec.ttl !== '') {
      const parsedTtl = parseBindTtl(rec.ttl)
      if (Number.isNaN(parsedTtl)) {
        ttlError = true
      } else {
        ttl = parsedTtl
        ttlExplicit = true
      }
    }

    let content = rec.content ?? rec.value ?? rec.data ?? ''
    if (typeof content === 'number') content = String(content)
    if (typeof content !== 'string') {
      parseErrors.push({ line: lineNum, recordIndex: recNum, flag: 'invalid_syntax' })
      continue
    }

    let rdataRaw = content.trim()
    if (rawType === 'MX' && rec.priority !== undefined) {
      if (!/^\d+$/.test(String(rec.priority))) {
        parseErrors.push({ line: lineNum, recordIndex: recNum, flag: 'invalid_syntax' })
        continue
      }
      if (!/^\d+\s+/.test(rdataRaw)) {
        rdataRaw = `${rec.priority} ${rdataRaw}`
      }
    }
    if (rawType === 'SRV' && rec.priority !== undefined && rec.weight !== undefined && rec.port !== undefined) {
      if (!/^\d+\s+\d+\s+\d+\s+/.test(rdataRaw)) {
        rdataRaw = `${rec.priority} ${rec.weight} ${rec.port} ${rdataRaw}`
      }
    }

    if (!rdataRaw) {
      parseErrors.push({ line: lineNum, recordIndex: recNum, flag: 'invalid_syntax' })
      continue
    }

    let rdataTokens
    if (rawType === 'TXT') {
      const tokRes = tokenizeRdata(rdataRaw)
      if (!tokRes.error && tokRes.tokens.length > 0 && tokRes.tokens.some(t => t.kind === 'quoted')) {
        rdataTokens = tokRes.tokens
      } else {
        rdataTokens = [{ kind: 'quoted', value: rdataRaw }]
      }
    } else {
      const tokRes = tokenizeRdata(rdataRaw)
      if (tokRes.error) {
        parseErrors.push({ line: lineNum, recordIndex: recNum, flag: 'invalid_syntax' })
        continue
      }
      rdataTokens = tokRes.tokens
    }

    const normalizedOwner = normalizeOwner(rawOwner, origin)
    records.push({
      line: lineNum,
      recordIndex: recNum,
      rawOwner,
      owner: normalizedOwner,
      isApex: isApexOwner(normalizedOwner, rawOwner, origin),
      ttl,
      ttlExplicit,
      ttlError,
      rclass: 'IN',
      type: rawType,
      rdataRaw,
      rdataTokens,
      originAtRecord: origin
    })
  }

  return {
    mode: 'json',
    origin,
    defaultTtl,
    comments,
    records,
    parseErrors,
    hasAnyContent: records.length > 0 || parseErrors.length > 0
  }
}

function validateSpf(txt) {
  const errFlags = []
  const warnFlags = []
  const parts = txt.trim().split(/\s+/).filter(Boolean)
  if (!parts.length || parts[0].toLowerCase() !== 'v=spf1') {
    return { isSpf: false, errFlags, warnFlags }
  }

  let lookups = 0
  let hasAll = false
  let hasRedirect = false
  let seenExp = false

  for (let i = 1; i < parts.length; i++) {
    let tok = parts[i]
    let qualifier = '+'
    if (/^[+\-~?]$/.test(tok[0])) {
      qualifier = tok[0]
      tok = tok.slice(1)
    }
    const lower = tok.toLowerCase()

    if (lower === 'all') {
      hasAll = true
      if (qualifier === '+' || qualifier === '?') {
        warnFlags.push('weak_spf_policy')
      }
      continue
    }

    if (lower.startsWith('redirect=')) {
      const target = tok.slice(9)
      if (!target || hasRedirect) {
        errFlags.push('invalid_spf_syntax')
      } else {
        hasRedirect = true
        lookups++
      }
      continue
    }

    if (lower.startsWith('exp=')) {
      const target = tok.slice(4)
      if (!target || seenExp) errFlags.push('invalid_spf_syntax')
      else seenExp = true
      continue
    }

    if (lower.startsWith('include:')) {
      const dom = tok.slice(8)
      if (!dom || dom.includes('/')) errFlags.push('invalid_spf_syntax')
      else lookups++
      continue
    }

    if (lower === 'a' || lower.startsWith('a:') || lower.startsWith('a/')) {
      lookups++
      continue
    }

    if (lower === 'mx' || lower.startsWith('mx:') || lower.startsWith('mx/')) {
      lookups++
      continue
    }

    if (lower === 'ptr' || lower.startsWith('ptr:')) {
      lookups++
      warnFlags.push('weak_spf_policy')
      continue
    }

    if (lower.startsWith('exists:')) {
      const dom = tok.slice(7)
      if (!dom) errFlags.push('invalid_spf_syntax')
      else lookups++
      continue
    }

    if (lower.startsWith('ip4:')) {
      const rest = tok.slice(4)
      const [addr, prefix] = rest.split('/')
      if (!addr || !parseIpv4(addr) || rest.split('/').length > 2) {
        errFlags.push('invalid_spf_syntax')
      } else if (prefix !== undefined && (!/^\d{1,2}$/.test(prefix) || Number(prefix) > 32)) {
        errFlags.push('invalid_spf_syntax')
      }
      continue
    }

    if (lower.startsWith('ip6:')) {
      const rest = tok.slice(4)
      const slashIdx = rest.indexOf('/')
      const addr = slashIdx === -1 ? rest : rest.slice(0, slashIdx)
      const prefix = slashIdx === -1 ? undefined : rest.slice(slashIdx + 1)
      if (!addr || !parseIpv6(addr)) {
        errFlags.push('invalid_spf_syntax')
      } else if (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > 128)) {
        errFlags.push('invalid_spf_syntax')
      }
      continue
    }

    errFlags.push('invalid_spf_syntax')
  }

  if (!hasAll && !hasRedirect) {
    warnFlags.push('weak_spf_policy')
  }
  if (lookups > 10) {
    warnFlags.push('spf_lookup_limit_exceeded')
  }

  return { isSpf: true, errFlags, warnFlags }
}

function validateDmarc(txt) {
  const errFlags = []
  const warnFlags = []
  const trimmed = txt.trim()
  if (!/^v=DMARC1(?:\s*;|\s|$)/i.test(trimmed)) {
    return { isDmarc: false, errFlags, warnFlags }
  }

  const tags = Object.create(null)
  const segments = trimmed.split(';').map(s => s.trim()).filter(Boolean)
  for (const seg of segments) {
    const eq = seg.indexOf('=')
    if (eq <= 0) {
      errFlags.push('invalid_dmarc_syntax')
      continue
    }
    const k = seg.slice(0, eq).trim().toLowerCase()
    const v = seg.slice(eq + 1).trim()
    tags[k] = v
  }

  const policy = (tags.p || '').toLowerCase()
  if (!['none', 'quarantine', 'reject'].includes(policy)) {
    errFlags.push('invalid_dmarc_syntax')
  } else if (policy === 'none') {
    warnFlags.push('weak_dmarc_policy')
  }

  if (tags.sp !== undefined) {
    const sp = tags.sp.toLowerCase()
    if (!['none', 'quarantine', 'reject'].includes(sp)) {
      errFlags.push('invalid_dmarc_syntax')
    } else if (sp === 'none') {
      warnFlags.push('weak_dmarc_policy')
    }
  }

  if (tags.pct !== undefined) {
    if (!/^\d{1,3}$/.test(tags.pct) || Number(tags.pct) > 100) {
      errFlags.push('invalid_dmarc_syntax')
    } else if (Number(tags.pct) < 100) {
      warnFlags.push('weak_dmarc_policy')
    }
  }

  if (!tags.rua) {
    warnFlags.push('weak_dmarc_policy')
  } else {
    const uris = tags.rua.split(',').map(u => u.trim()).filter(Boolean)
    if (!uris.length || uris.some(u => !/^mailto:[^\s@]+@[^\s@]+$/i.test(u))) {
      errFlags.push('invalid_dmarc_syntax')
    }
  }

  if (tags.ruf !== undefined) {
    const uris = tags.ruf.split(',').map(u => u.trim()).filter(Boolean)
    if (!uris.length || uris.some(u => !/^mailto:[^\s@]+@[^\s@]+$/i.test(u))) {
      errFlags.push('invalid_dmarc_syntax')
    }
  }

  return { isDmarc: true, errFlags, warnFlags }
}

function validateDkim(txt, owner) {
  const warnFlags = []
  const trimmed = txt.trim()
  const isDkimOwner = owner.toLowerCase().includes('_domainkey')
  const hasDkimTag = /^v=DKIM1(?:\s*;|\s|$)/i.test(trimmed) || (isDkimOwner && /(?:^|;\s*)p=/.test(trimmed))
  if (!hasDkimTag) return { isDkim: false, warnFlags }

  const tags = Object.create(null)
  for (const seg of trimmed.split(';')) {
    const eq = seg.indexOf('=')
    if (eq > 0) {
      const k = seg.slice(0, eq).trim().toLowerCase()
      const v = seg.slice(eq + 1).trim()
      tags[k] = v
    }
  }

  if (tags.t && tags.t.toLowerCase().split(':').includes('y')) {
    warnFlags.push('weak_dkim_key')
  }

  if (tags.h) {
    const hashes = tags.h.toLowerCase().split(':').map(s => s.trim()).filter(Boolean)
    if (hashes.length > 0 && hashes.every(h => h === 'sha1')) {
      warnFlags.push('weak_dkim_key')
    }
  }

  const keyType = (tags.k || 'rsa').toLowerCase()
  if (tags.p !== undefined && tags.p !== '' && keyType === 'rsa') {
    const cleanB64 = tags.p.replace(/\s+/g, '')
    if (/^[A-Za-z0-9+/=]+$/.test(cleanB64)) {
      const pad = cleanB64.endsWith('==') ? 2 : (cleanB64.endsWith('=') ? 1 : 0)
      const decodedBytes = Math.floor((cleanB64.length * 3) / 4) - pad
      if (decodedBytes < 128) {
        warnFlags.push('weak_dkim_key')
      }
    }
  }

  return { isDkim: true, warnFlags }
}

export function checkDns({ zone } = {}) {
  if (typeof zone !== 'string' || !zone.trim() || invalidChars.test(zone) || bytes(zone) > maxBytes) {
    throw new Error('Invalid zone input')
  }

  const normalized = zone.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
  const lineList = normalized.split('\n')
  if (lineList.length > maxLines) {
    throw new Error('Zone exceeds maximum line limit')
  }

  const trimmedStart = normalized.trimStart()
  const isJsonInput = trimmedStart.startsWith('[') || trimmedStart.startsWith('{')
  const parsed = isJsonInput ? parseJsonZone(normalized) : parseBindZone(normalized)

  if (!parsed.hasAnyContent) {
    throw new Error('Zone contains no DNS records or directives')
  }
  if (parsed.records.length > maxItems) {
    throw new Error('Zone exceeds maximum record limit')
  }

  const counts = {
    linesChecked: lineList.length,
    recordsChecked: parsed.records.length,
    valid: 0,
    invalid: 0,
    warnings: 0,
    emailAuthExposure: 0,
    networkExposure: 0,
    secretExposed: 0,
    zoneHygiene: 0
  }

  const errorEvents = []
  const warningEvents = []
  const addEvent = (kind, line, flags, recordIndex) => {
    const uniq = [...new Set(flags)]
    const evt = {
      kind,
      line,
      ...(recordIndex !== undefined ? { recordIndex } : {}),
      flags: uniq
    }
    if (kind === 'error') errorEvents.push(evt)
    else warningEvents.push(evt)
  }

  for (const err of parsed.parseErrors) {
    counts.invalid++
    addEvent('error', err.line, [err.flag], err.recordIndex)
  }

  // Scan comments for embedded secrets
  for (const c of parsed.comments) {
    if (hasSecretInText(c.text)) {
      counts.secretExposed++
      counts.warnings++
      addEvent('warning', c.line, ['secret_exposed'])
    }
  }

  // Index records by normalized owner for cross-record checks (CNAME conflict, SPF count, DMARC, CAA, NS)
  const typesByOwner = new Map()
  const spfOwners = new Map() // owner -> array of recordIndex
  const duplicateSpfIds = new Set()
  const mxFirstByOwner = new Map() // owner -> first MX recordIndex
  let hasDmarcRecord = false
  let hasCaaRecord = false
  let apexNsCount = 0
  let firstApexNs = null
  let firstZoneAnchor = null
  let hasApexZoneStructure = false

  for (const rec of parsed.records) {
    if (!typesByOwner.has(rec.owner)) typesByOwner.set(rec.owner, new Set())
    typesByOwner.get(rec.owner).add(rec.type)

    if (rec.isApex) {
      if (!firstZoneAnchor) firstZoneAnchor = rec
      if (rec.type === 'SOA' || rec.type === 'NS' || rec.type === 'A' || rec.type === 'AAAA' || rec.type === 'MX') {
        hasApexZoneStructure = true
      }
      if (rec.type === 'NS') {
        apexNsCount++
        if (!firstApexNs) firstApexNs = rec
      }
    }
    if (rec.type === 'MX') {
      if (!mxFirstByOwner.has(rec.owner)) mxFirstByOwner.set(rec.owner, rec.recordIndex)
      if (!firstZoneAnchor) firstZoneAnchor = rec
    }
    if (rec.type === 'CAA') hasCaaRecord = true
    if (rec.type === 'TXT') {
      const txtValue = rec.rdataTokens.map(t => t.value).join('').trim()
      if (/^v=spf1(?:\s|$)/i.test(txtValue)) {
        if (!spfOwners.has(rec.owner)) spfOwners.set(rec.owner, [])
        const list = spfOwners.get(rec.owner)
        list.push(rec.recordIndex)
        if (list.length > 1) duplicateSpfIds.add(rec.recordIndex)
        if (!firstZoneAnchor) firstZoneAnchor = rec
      }
      if (/^v=DMARC1(?:\s*;|\s|$)/i.test(txtValue) &&
        (rec.owner.toLowerCase().startsWith('_dmarc.') || rec.rawOwner.toLowerCase() === '_dmarc')) {
        hasDmarcRecord = true
      }
    }
  }

  for (const rec of parsed.records) {
    const errFlags = []
    const warnFlags = []

    if (rec.ttlError) {
      errFlags.push('invalid_ttl')
    } else if (rec.ttlExplicit && rec.type !== 'SOA' && (rec.ttl === 0 || rec.ttl > 604800)) {
      warnFlags.push('zero_or_excessive_ttl')
      counts.zoneHygiene++
    }

    if (parsed.mode === 'bind' && hasMissingTrailingDot(rec.rawOwner, rec.originAtRecord)) {
      warnFlags.push('missing_trailing_dot')
      counts.zoneHygiene++
    }

    if (deprecatedTypes.has(rec.type)) {
      warnFlags.push('deprecated_record_type')
      counts.zoneHygiene++
    }

    if (rec.type === 'A') {
      if (rec.rdataTokens.length !== 1) {
        errFlags.push('invalid_syntax')
      } else {
        const octets = parseIpv4(rec.rdataTokens[0].value)
        if (!octets) {
          errFlags.push('invalid_ip')
        } else if (isInternalIpv4(octets)) {
          warnFlags.push('internal_ip_exposed')
          counts.networkExposure++
        }
      }
    } else if (rec.type === 'AAAA') {
      if (rec.rdataTokens.length !== 1) {
        errFlags.push('invalid_syntax')
      } else {
        const groups = parseIpv6(rec.rdataTokens[0].value)
        if (!groups) {
          errFlags.push('invalid_ip')
        } else if (isInternalIpv6(groups)) {
          warnFlags.push('internal_ip_exposed')
          counts.networkExposure++
        }
      }
    } else if (rec.type === 'CNAME') {
      if (rec.rdataTokens.length !== 1 || !isValidDomainToken(rec.rdataTokens[0].value)) {
        errFlags.push('invalid_syntax')
      } else {
        if (parsed.mode === 'bind' && hasMissingTrailingDot(rec.rdataTokens[0].value, rec.originAtRecord)) {
          warnFlags.push('missing_trailing_dot')
          counts.zoneHygiene++
        }
      }
      if (rec.isApex) {
        errFlags.push('cname_at_apex')
      }
      const ownerTypes = typesByOwner.get(rec.owner)
      if (ownerTypes && ownerTypes.size > 1) {
        errFlags.push('cname_conflict')
      }
      if (rec.rawOwner.startsWith('*.') || rec.rawOwner === '*') {
        warnFlags.push('wildcard_mx_or_ns')
        counts.networkExposure++
      }
    } else if (rec.type === 'MX') {
      if (rec.rdataTokens.length !== 2 || !/^\d+$/.test(rec.rdataTokens[0].value) ||
        Number(rec.rdataTokens[0].value) > 65535 || !isValidDomainToken(rec.rdataTokens[1].value)) {
        errFlags.push('invalid_syntax')
      } else if (parsed.mode === 'bind' && hasMissingTrailingDot(rec.rdataTokens[1].value, rec.originAtRecord)) {
        warnFlags.push('missing_trailing_dot')
        counts.zoneHygiene++
      }
      if (rec.rawOwner.startsWith('*.') || rec.rawOwner === '*') {
        warnFlags.push('wildcard_mx_or_ns')
        counts.networkExposure++
      }
      if (mxFirstByOwner.get(rec.owner) === rec.recordIndex && !spfOwners.has(rec.owner)) {
        warnFlags.push('missing_spf')
        counts.emailAuthExposure++
      }
    } else if (rec.type === 'NS') {
      if (rec.rdataTokens.length !== 1 || !isValidDomainToken(rec.rdataTokens[0].value)) {
        errFlags.push('invalid_syntax')
      } else if (parsed.mode === 'bind' && hasMissingTrailingDot(rec.rdataTokens[0].value, rec.originAtRecord)) {
        warnFlags.push('missing_trailing_dot')
        counts.zoneHygiene++
      }
      if (rec.rawOwner.startsWith('*.') || rec.rawOwner === '*') {
        warnFlags.push('wildcard_mx_or_ns')
        counts.networkExposure++
      }
      if (apexNsCount === 1 && firstApexNs === rec) {
        warnFlags.push('single_ns_record')
        counts.zoneHygiene++
      }
    } else if (rec.type === 'SRV') {
      if (rec.rdataTokens.length !== 4 ||
        !/^\d+$/.test(rec.rdataTokens[0].value) ||
        !/^\d+$/.test(rec.rdataTokens[1].value) ||
        !/^\d+$/.test(rec.rdataTokens[2].value) ||
        Number(rec.rdataTokens[0].value) > 65535 ||
        Number(rec.rdataTokens[1].value) > 65535 ||
        Number(rec.rdataTokens[2].value) > 65535 ||
        !isValidDomainToken(rec.rdataTokens[3].value)) {
        errFlags.push('invalid_syntax')
      } else if (parsed.mode === 'bind' && hasMissingTrailingDot(rec.rdataTokens[3].value, rec.originAtRecord)) {
        warnFlags.push('missing_trailing_dot')
        counts.zoneHygiene++
      }
    } else if (rec.type === 'CAA') {
      if (rec.rdataTokens.length < 3 || !/^\d+$/.test(rec.rdataTokens[0].value) || Number(rec.rdataTokens[0].value) > 255) {
        errFlags.push('invalid_syntax')
      } else {
        const tag = rec.rdataTokens[1].value.toLowerCase()
        const val = rec.rdataTokens.slice(2).map(t => t.value).join(' ').trim()
        if (!['issue', 'issuewild', 'iodef'].includes(tag)) {
          errFlags.push('invalid_syntax')
        } else if ((tag === 'issue' || tag === 'issuewild') && (val === '*' || val === '')) {
          warnFlags.push('permissive_caa')
          counts.networkExposure++
        } else if (tag === 'iodef' && nonLocalHttpRe.test(val)) {
          warnFlags.push('insecure_txt_http_url')
          counts.zoneHygiene++
        }
      }
    } else if (rec.type === 'TXT') {
      const txtValue = rec.rdataTokens.map(t => t.value).join('')
      if (!txtValue.trim()) {
        warnFlags.push('empty_txt_record')
        counts.zoneHygiene++
      } else {
        let flaggedEmail = false
        let flaggedSecret = false

        const spfRes = validateSpf(txtValue)
        if (spfRes.isSpf) {
          if (duplicateSpfIds.has(rec.recordIndex)) {
            errFlags.push('multiple_spf_records')
          }
          for (const f of spfRes.errFlags) errFlags.push(f)
          for (const f of spfRes.warnFlags) {
            warnFlags.push(f)
            flaggedEmail = true
          }
        }

        const dmarcRes = validateDmarc(txtValue)
        if (dmarcRes.isDmarc || rec.owner.toLowerCase().startsWith('_dmarc.') || rec.rawOwner.toLowerCase() === '_dmarc') {
          if (dmarcRes.isDmarc) {
            for (const f of dmarcRes.errFlags) errFlags.push(f)
            for (const f of dmarcRes.warnFlags) {
              warnFlags.push(f)
              flaggedEmail = true
            }
          } else if (rec.owner.toLowerCase().startsWith('_dmarc.') || rec.rawOwner.toLowerCase() === '_dmarc') {
            errFlags.push('invalid_dmarc_syntax')
          }
        }

        const dkimRes = validateDkim(txtValue, rec.owner)
        if (dkimRes.isDkim) {
          for (const f of dkimRes.warnFlags) {
            warnFlags.push(f)
            flaggedEmail = true
          }
        }

        if (flaggedEmail) counts.emailAuthExposure++

        if (hasSecretInText(txtValue)) {
          warnFlags.push('secret_exposed')
          counts.secretExposed++
          flaggedSecret = true
        }

        if (!flaggedSecret && nonLocalHttpRe.test(txtValue)) {
          warnFlags.push('insecure_txt_http_url')
          counts.zoneHygiene++
        }
      }
    } else if (rec.type === 'SOA') {
      if (rec.rdataTokens.length < 7) {
        errFlags.push('invalid_syntax')
      } else {
        for (let t = 2; t < 7; t++) {
          if (Number.isNaN(parseBindTtl(rec.rdataTokens[t].value))) {
            errFlags.push('invalid_syntax')
            break
          }
        }
      }
    } else if (rec.type === 'RP' || rec.type === 'HINFO' || rec.type === 'URI' || rec.type === 'SVCB' || rec.type === 'HTTPS') {
      if (hasSecretInText(rec.rdataRaw)) {
        warnFlags.push('secret_exposed')
        counts.secretExposed++
      }
      if (nonLocalHttpRe.test(rec.rdataRaw)) {
        warnFlags.push('insecure_txt_http_url')
        counts.zoneHygiene++
      }
    }

    if (errFlags.length > 0) {
      counts.invalid++
      addEvent('error', rec.line, errFlags, rec.recordIndex)
    }
    if (warnFlags.length > 0) {
      counts.warnings++
      addEvent('warning', rec.line, warnFlags, rec.recordIndex)
    }
    if (errFlags.length === 0 && warnFlags.length === 0) {
      counts.valid++
    }
  }

  // Zone-level email auth & CAA checks when zone apex or mail structure is present
  if ((mxFirstByOwner.size > 0 || spfOwners.size > 0 || hasApexZoneStructure) && !hasDmarcRecord) {
    const anchor = firstZoneAnchor || parsed.records[0]
    counts.emailAuthExposure++
    counts.warnings++
    addEvent('warning', anchor.line, ['missing_dmarc'])
  }

  if (hasApexZoneStructure && !hasCaaRecord) {
    const anchor = firstZoneAnchor || parsed.records[0]
    counts.networkExposure++
    counts.warnings++
    addEvent('warning', anchor.line, ['missing_caa'])
  }

  const allEvents = [...errorEvents, ...warningEvents]
  return {
    counts,
    events: allEvents.slice(0, maxEvents),
    truncated: allEvents.length > maxEvents
  }
}
