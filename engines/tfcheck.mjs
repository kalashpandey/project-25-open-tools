// SPDX-License-Identifier: MIT
// Local Terraform / OpenTofu HCL (.tf / .tfvars) and .tf.json hygiene &
// security checker. Parses configurations in memory and returns redacted
// counts, 1-based line numbers, block indices, and enum flags without echoing
// resource names, labels, bucket names, CIDRs, variable names/values, URLs,
// commands, or secrets.

const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxBlocks = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|git\+https?|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const pemKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/
const inlineCredRe = /(?:^|[\s;|&])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|token)\s*=\s*(['"]?)([^\s'";|&]{6,})\1/gi
const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}(?:\/(?:\s|$|[;&|])|~(?:\/|\s|$)|\*|\.\.?\/?)/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$\([^)]{1,128}\)|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i
const pureInterpRe = /^\$\{[^}]+\}$/
const secretKeyRe = /(?:^|[_-])(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|secret_?key|token|auth_?token|client_?secret|signing_?key|encryption_?key|connection_?string|dsn|sas_?token|ssh_?key)(?:[_-]|$)/i
const urlKeyRe = /(?:^|[_-])(?:source|endpoint|url|uri|webhook_?url|callback_?url|base_?url|address|host)(?:[_-]|$)/i
const httpUrlRe = /\bhttp:\/\/([^\s/"'<>]+)/gi
const safeHttpHostRe = /^(?:localhost|127\.0\.0\.1|\[::1\]|::1|169\.254\.169\.254|www\.w3\.org|json-schema\.org|schemas\.[a-z0-9.-]+)(?::\d+)?$/i
const weakTlsRe = /^(?:TLS1_0|TLS1_1|TLSv1(?:\.0|\.1)?|SSLv3|ELBSecurityPolicy-201[56]-\d{2}|ELBSecurityPolicy-TLS-1-[01]-\d{4}-\d{2})$/i
const sensitivePorts = new Set([22, 23, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 27017])
const publicCidrSet = new Set(['0.0.0.0/0', '::/0', '*', 'Internet'])
const unpinnedRefRe = /[?&]ref=(?:main|master|HEAD|latest|default)(?:&|$)/i
const remoteSourceRe = /^(?:git::|hg::|s3::|gcs::|https?:\/\/|github\.com\/|bitbucket\.org\/)/i
const topLevelBlockTypes = new Set([
  'resource', 'data', 'module', 'variable', 'locals', 'terraform',
  'provider', 'output', 'moved', 'import', 'removed', 'check', 'assert'
])

const isPlainObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)

function isPlaceholder(value) {
  const s = String(value).trim()
  return !s || placeholderRe.test(s) || pureInterpRe.test(s)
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

function hasRiskyShell(text) {
  if (!text || typeof text !== 'string') return false
  return pipeToShellRe.test(text) || destructiveRmRe.test(text) || insecureChmodRe.test(text) || hasSecretInText(text)
}

function hasInsecureHttpUrl(text) {
  if (!text || typeof text !== 'string') return false
  httpUrlRe.lastIndex = 0
  let m
  while ((m = httpUrlRe.exec(text)) !== null) {
    if (!safeHttpHostRe.test(m[1])) return true
  }
  return false
}

// Tokenizer for Terraform HCL2
function tokenizeHcl(src) {
  const tokens = []
  let i = 0
  let line = 1
  const n = src.length

  while (i < n) {
    const ch = src[i]

    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i++
      continue
    }
    if (ch === '\n') {
      line++
      i++
      continue
    }

    // Comments: # or // or /* ... */
    if (ch === '#' || (ch === '/' && src[i + 1] === '/')) {
      while (i < n && src[i] !== '\n') i++
      continue
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2
      let closed = false
      while (i < n) {
        if (src[i] === '\n') line++
        if (src[i] === '*' && src[i + 1] === '/') {
          i += 2
          closed = true
          break
        }
        i++
      }
      if (!closed) throw Error('Unclosed block comment')
      continue
    }

    const startLine = line

    // Heredoc: <<EOF or <<-EOF
    if (ch === '<' && src[i + 1] === '<') {
      let j = i + 2
      const indented = src[j] === '-'
      if (indented) j++
      let delim = ''
      while (j < n && /[A-Za-z0-9_-]/.test(src[j])) {
        delim += src[j++]
      }
      if (delim) {
        while (j < n && (src[j] === ' ' || src[j] === '\t' || src[j] === '\r')) j++
        if (j < n && src[j] === '\n') {
          j++
          line++
          const linesOut = []
          let closed = false
          while (j <= n) {
            const nl = src.indexOf('\n', j)
            const end = nl === -1 ? n : nl
            const row = src.slice(j, end).replace(/\r$/, '')
            const candidate = indented ? row.trim() : row
            if (candidate === delim) {
              closed = true
              j = nl === -1 ? n : nl + 1
              if (nl !== -1) line++
              break
            }
            linesOut.push(row)
            if (nl === -1) break
            j = nl + 1
            line++
          }
          if (!closed) throw Error('Unclosed heredoc')
          const value = linesOut.join('\n')
          tokens.push({
            type: 'str',
            value,
            interpolated: value.includes('${'),
            line: startLine
          })
          i = j
          continue
        }
      }
    }

    // Quoted string "..." with ${...} / %{...} interpolation tracking
    if (ch === '"') {
      i++
      let value = ''
      let interpDepth = 0
      let interpolated = false
      let closed = false

      while (i < n) {
        const c = src[i]
        if (c === '\\' && i + 1 < n) {
          const next = src[i + 1]
          if (next === 'n') value += '\n'
          else if (next === 't') value += '\t'
          else if (next === 'r') value += '\r'
          else value += next
          i += 2
          continue
        }
        if (c === '\n') {
          if (interpDepth === 0) throw Error('Unclosed string literal')
          line++
          value += c
          i++
          continue
        }
        if (c === '"' && interpDepth === 0) {
          i++
          closed = true
          break
        }
        if ((c === '$' || c === '%') && src[i + 1] === '{') {
          interpolated = true
          interpDepth++
          value += c + '{'
          i += 2
          continue
        }
        if (interpDepth > 0) {
          if (c === '{') interpDepth++
          else if (c === '}') interpDepth--
          else if (c === '"') {
            // Nested string inside ${...}
            value += c
            i++
            while (i < n) {
              const nc = src[i]
              if (nc === '\\' && i + 1 < n) {
                value += nc + src[i + 1]
                i += 2
                continue
              }
              if (nc === '\n') line++
              value += nc
              i++
              if (nc === '"') break
            }
            continue
          }
        }
        value += c
        i++
      }

      if (!closed) throw Error('Unclosed string literal')
      tokens.push({ type: 'str', value, interpolated, line: startLine })
      continue
    }

    // Multi-char operators
    const two = src.slice(i, i + 2)
    if (two === '==' || two === '!=' || two === '<=' || two === '>=' || two === '&&' || two === '||' || two === '=>') {
      tokens.push({ type: 'op', value: two, line: startLine })
      i += 2
      continue
    }
    if (src.slice(i, i + 3) === '...') {
      tokens.push({ type: 'op', value: '...', line: startLine })
      i += 3
      continue
    }

    // Punctuation
    if ('{}[]()=:,.;?+-*/%!<>'.includes(ch)) {
      const type = '{}[]()=:,'.includes(ch) ? 'punct' : 'op'
      tokens.push({ type, value: ch, line: startLine })
      i++
      continue
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      let raw = ''
      while (i < n && /[0-9.]/.test(src[i])) raw += src[i++]
      tokens.push({ type: 'num', value: Number(raw), raw, line: startLine })
      continue
    }

    // Identifiers
    if (/[A-Za-z_]/.test(ch)) {
      let id = ''
      while (i < n && /[A-Za-z0-9_-]/.test(src[i])) id += src[i++]
      tokens.push({ type: 'ident', value: id, line: startLine })
      continue
    }

    throw Error('Unexpected token in HCL')
  }

  return tokens
}

const binaryContinuationOps = new Set(['.', '+', '-', '*', '/', '%', '==', '!=', '<', '>', '<=', '>=', '&&', '||', '?', ':', '=>'])

function parseHclTokens(tokens) {
  let pos = 0
  const len = tokens.length
  const peek = (offset = 0) => tokens[pos + offset]
  const next = () => tokens[pos++]

  function parseExpression(inCollection) {
    const first = peek()
    if (!first) throw Error('Expected expression')

    // Direct map literal { ... }
    if (first.type === 'punct' && first.value === '{') {
      return parseMapOrBlockExpr()
    }
    // Direct list literal [ ... ]
    if (first.type === 'punct' && first.value === '[') {
      return parseListExpr()
    }

    // Check for jsonencode( <arg> )
    if (first.type === 'ident' && first.value === 'jsonencode' &&
        peek(1)?.type === 'punct' && peek(1).value === '(') {
      const fnLine = first.line
      next() // jsonencode
      next() // (
      const inner = parseExpression(true)
      if (peek()?.type === 'punct' && peek().value === ')') {
        next()
        // If nothing trails at same expression, unwrap as jsonencode node
        const trail = peek()
        if (!trail || trail.line !== fnLine || trail.value === ',' || trail.value === '}' || trail.value === ']') {
          return { kind: 'jsonencode', arg: inner, line: fnLine }
        }
      }
      // Fall through: consume remaining expr tokens if trailed
      return consumeGenericExpr(fnLine, inCollection, [first])
    }

    return consumeGenericExpr(first.line, inCollection, [])
  }

  function consumeGenericExpr(startLine, inCollection, seed) {
    const collected = [...seed]
    let depth = 0
    let lastTok = seed.at(-1) || null

    while (pos < len) {
      const tok = peek()
      if (depth === 0) {
        if (tok.type === 'punct' && (tok.value === '}' || tok.value === ']' || tok.value === ')')) break
        if (inCollection && tok.type === 'punct' && tok.value === ',') break
        if (lastTok && tok.line > lastTok.line) {
          const prevCont = lastTok.type === 'op' && binaryContinuationOps.has(lastTok.value)
          const nextCont = tok.type === 'op' && binaryContinuationOps.has(tok.value)
          if (!prevCont && !nextCont) break
        }
      }
      next()
      collected.push(tok)
      if (tok.type === 'punct') {
        if (tok.value === '(' || tok.value === '[' || tok.value === '{') depth++
        else if (tok.value === ')' || tok.value === ']' || tok.value === '}') depth--
      } else if (tok.type === 'op' && tok.value === ':' && depth === 0) {
        // ternary or for-expr colon
      }
      lastTok = tok
    }

    if (depth !== 0) throw Error('Unbalanced delimiters in expression')
    if (collected.length === 1) {
      const t = collected[0]
      if (t.type === 'str') return { kind: 'str', value: t.value, interpolated: t.interpolated, line: t.line }
      if (t.type === 'num') return { kind: 'num', value: t.value, line: t.line }
      if (t.type === 'ident') {
        if (t.value === 'true' || t.value === 'false') return { kind: 'bool', value: t.value === 'true', line: t.line }
        if (t.value === 'null') return { kind: 'null', value: null, line: t.line }
        return { kind: 'ref', value: t.value, line: t.line }
      }
    }
    return { kind: 'expr', tokens: collected, line: startLine }
  }

  function parseListExpr() {
    const open = next() // [
    // Check if it's a `for` comprehension
    if (peek()?.type === 'ident' && peek().value === 'for') {
      let depth = 1
      const collected = [open]
      while (pos < len && depth > 0) {
        const t = next()
        collected.push(t)
        if (t.type === 'punct') {
          if (t.value === '[') depth++
          else if (t.value === ']') depth--
        }
      }
      if (depth !== 0) throw Error('Unclosed list')
      return { kind: 'expr', tokens: collected, line: open.line }
    }

    const items = []
    while (pos < len) {
      const tok = peek()
      if (tok.type === 'punct' && tok.value === ']') {
        next()
        return { kind: 'list', items, line: open.line }
      }
      if (tok.type === 'punct' && tok.value === ',') {
        next()
        continue
      }
      items.push(parseExpression(true))
    }
    throw Error('Unclosed list')
  }

  function parseMapOrBlockExpr() {
    const open = next() // {
    if (peek()?.type === 'ident' && peek().value === 'for') {
      let depth = 1
      const collected = [open]
      while (pos < len && depth > 0) {
        const t = next()
        collected.push(t)
        if (t.type === 'punct') {
          if (t.value === '{') depth++
          else if (t.value === '}') depth--
        }
      }
      if (depth !== 0) throw Error('Unclosed map')
      return { kind: 'expr', tokens: collected, line: open.line }
    }

    const entries = new Map()
    const order = []
    while (pos < len) {
      const tok = peek()
      if (tok.type === 'punct' && tok.value === '}') {
        next()
        return { kind: 'map', entries, order, line: open.line }
      }
      if (tok.type === 'punct' && tok.value === ',') {
        next()
        continue
      }
      if (tok.type !== 'ident' && tok.type !== 'str') {
        throw Error('Expected map key')
      }
      const keyTok = next()
      const sep = peek()
      if (!sep || (sep.value !== '=' && sep.value !== ':')) {
        throw Error('Expected = or : after map key')
      }
      next()
      const val = parseExpression(true)
      const entry = { key: keyTok.value, val, line: keyTok.line }
      entries.set(keyTok.value, entry)
      order.push(entry)
    }
    throw Error('Unclosed map')
  }

  function parseBody(stopOnBrace) {
    const blocks = []
    const attrs = new Map()
    const attrList = []

    while (pos < len) {
      const tok = peek()
      if (stopOnBrace && tok.type === 'punct' && tok.value === '}') {
        next()
        return { blocks, attrs, attrList }
      }
      if (tok.type !== 'ident') {
        throw Error('Expected block or attribute identifier')
      }
      const first = next()
      const sep = peek()
      if (sep && sep.type === 'punct' && sep.value === '=') {
        next()
        const val = parseExpression(false)
        const attr = { name: first.value, val, line: first.line }
        attrs.set(first.value, attr)
        attrList.push(attr)
        continue
      }

      // Otherwise must be a block: type [labels...] { ... }
      const labels = []
      while (pos < len) {
        const ltok = peek()
        if (ltok.type === 'punct' && ltok.value === '{') break
        if (ltok.type !== 'ident' && ltok.type !== 'str') {
          throw Error('Invalid block header')
        }
        labels.push(next().value)
      }
      if (peek()?.type !== 'punct' || peek().value !== '{') {
        throw Error('Expected { to open block')
      }
      next()
      const body = parseBody(true)
      blocks.push({
        type: first.value,
        labels,
        line: first.line,
        blocks: body.blocks,
        attrs: body.attrs,
        attrList: body.attrList
      })
    }

    if (stopOnBrace) throw Error('Unclosed block')
    return { blocks, attrs, attrList }
  }

  return parseBody(false)
}

function jsonToAstNode(val, line = 1) {
  if (val === null) return { kind: 'null', value: null, line }
  if (typeof val === 'boolean') return { kind: 'bool', value: val, line }
  if (typeof val === 'number') return { kind: 'num', value: val, line }
  if (typeof val === 'string') {
    return { kind: 'str', value: val, interpolated: val.includes('${'), line }
  }
  if (Array.isArray(val)) {
    return { kind: 'list', items: val.map(v => jsonToAstNode(v, line)), line }
  }
  if (isPlainObject(val)) {
    const entries = new Map()
    const order = []
    for (const [k, v] of Object.entries(val)) {
      const entry = { key: k, val: jsonToAstNode(v, line), line }
      entries.set(k, entry)
      order.push(entry)
    }
    return { kind: 'map', entries, order, line }
  }
  return { kind: 'null', value: null, line }
}

function jsonObjectToBody(obj, line = 1) {
  const blocks = []
  const attrs = new Map()
  const attrList = []

  const addBlock = (type, labels, content) => {
    const body = isPlainObject(content) ? mapToBlockBody(content, line) : { blocks: [], attrs: new Map(), attrList: [] }
    blocks.push({ type, labels, line, ...body })
  }

  for (const [section, value] of Object.entries(obj)) {
    if (section === '//') continue
    if (section === 'resource' || section === 'data') {
      if (!isPlainObject(value)) throw Error('Invalid resource section')
      for (const [resType, named] of Object.entries(value)) {
        if (!isPlainObject(named)) throw Error('Invalid resource map')
        for (const [resName, cfg] of Object.entries(named)) {
          const items = Array.isArray(cfg) ? cfg : [cfg]
          for (const item of items) addBlock(section, [resType, resName], item)
        }
      }
    } else if (section === 'module' || section === 'variable' || section === 'output' || section === 'provider') {
      if (isPlainObject(value)) {
        for (const [label, cfg] of Object.entries(value)) {
          const items = Array.isArray(cfg) ? cfg : [cfg]
          for (const item of items) addBlock(section, [label], item)
        }
      } else if (Array.isArray(value)) {
        for (const entry of value) {
          if (isPlainObject(entry)) {
            for (const [label, cfg] of Object.entries(entry)) {
              addBlock(section, [label], cfg)
            }
          }
        }
      }
    } else if (section === 'locals' || section === 'terraform') {
      const items = Array.isArray(value) ? value : [value]
      for (const item of items) addBlock(section, [], item)
    } else {
      const node = jsonToAstNode(value, line)
      const attr = { name: section, val: node, line }
      attrs.set(section, attr)
      attrList.push(attr)
    }
  }

  return { blocks, attrs, attrList }
}

function mapToBlockBody(obj, line = 1) {
  const blocks = []
  const attrs = new Map()
  const attrList = []
  const nestedBlockKeys = new Set([
    'ingress', 'egress', 'statement', 'lifecycle', 'versioning', 'required_providers',
    'vpc_config', 'metadata_options', 'node_to_node_encryption', 'encrypt_at_rest',
    'security_rule', 'allow', 'provisioner', 'content', 'inline_policy', 'backend'
  ])

  for (const [k, v] of Object.entries(obj)) {
    if (k === '//') continue
    if (k === 'provisioner') {
      const entries = Array.isArray(v) ? v : (isPlainObject(v) ? [v] : [])
      for (const entry of entries) {
        if (!isPlainObject(entry)) continue
        for (const [ptype, pcfg] of Object.entries(entry)) {
          const items = Array.isArray(pcfg) ? pcfg : [pcfg]
          for (const item of items) {
            const b = isPlainObject(item) ? mapToBlockBody(item, line) : { blocks: [], attrs: new Map(), attrList: [] }
            blocks.push({ type: 'provisioner', labels: [ptype], line, ...b })
          }
        }
      }
      continue
    }
    if (k === 'dynamic' && isPlainObject(v)) {
      for (const [dname, dcfg] of Object.entries(v)) {
        const items = Array.isArray(dcfg) ? dcfg : [dcfg]
        for (const item of items) {
          const b = isPlainObject(item) ? mapToBlockBody(item, line) : { blocks: [], attrs: new Map(), attrList: [] }
          blocks.push({ type: 'dynamic', labels: [dname], line, ...b })
        }
      }
      continue
    }
    if (nestedBlockKeys.has(k) && (isPlainObject(v) || Array.isArray(v))) {
      const items = Array.isArray(v) ? v : [v]
      if (k === 'required_providers' && isPlainObject(v)) {
        const b = mapToBlockBody(v, line)
        blocks.push({ type: k, labels: [], line, ...b })
        continue
      }
      if (items.every(isPlainObject)) {
        for (const item of items) {
          const b = mapToBlockBody(item, line)
          blocks.push({ type: k, labels: [], line, ...b })
        }
        continue
      }
    }
    const attr = { name: k, val: jsonToAstNode(v, line), line }
    attrs.set(k, attr)
    attrList.push(attr)
  }
  return { blocks, attrs, attrList }
}

function getStr(node) {
  if (!node) return null
  if (node.kind === 'str') return node.value
  return null
}

function getBool(node) {
  if (!node) return null
  if (node.kind === 'bool') return node.value
  return null
}

function getNum(node) {
  if (!node) return null
  if (node.kind === 'num' && Number.isFinite(node.value)) return node.value
  if (node.kind === 'expr' && node.tokens?.length === 2 &&
      node.tokens[0].value === '-' && node.tokens[1].type === 'num') {
    return -node.tokens[1].value
  }
  return null
}

function getStrList(node) {
  if (!node) return []
  if (node.kind === 'str') return [node.value]
  if (node.kind === 'list') {
    const out = []
    for (const item of node.items) {
      if (item.kind === 'str') out.push(item.value)
    }
    return out
  }
  return []
}

function getPortValues(node) {
  const out = []
  if (!node) return out
  const num = getNum(node)
  if (num !== null) return [String(num)]
  if (node.kind === 'str') return [node.value]
  if (node.kind === 'list') {
    for (const item of node.items) {
      const n = getNum(item)
      if (n !== null) out.push(String(n))
      else if (item.kind === 'str') out.push(item.value)
    }
  }
  return out
}

function isSensitivePortSpec(fromPort, toPort, protocol, portSpecs = []) {
  const proto = protocol ? String(protocol).toLowerCase() : ''
  if (proto === '-1' || proto === 'all') return true

  if (fromPort !== null || toPort !== null) {
    const lo = fromPort ?? toPort
    const hi = toPort ?? fromPort
    if (lo <= 0 && (hi >= 65535 || hi === 0)) return true
    for (const p of sensitivePorts) {
      if (lo <= p && p <= hi) return true
    }
    return false
  }

  if (portSpecs.length === 0) return true
  for (const spec of portSpecs) {
    const s = String(spec).trim()
    if (s === '*' || s.toLowerCase() === 'all') return true
    const dash = s.match(/^(\d+)-(\d+)$/)
    if (dash) {
      const lo = Number(dash[1])
      const hi = Number(dash[2])
      for (const p of sensitivePorts) {
        if (lo <= p && p <= hi) return true
      }
    } else if (/^\d+$/.test(s)) {
      if (sensitivePorts.has(Number(s))) return true
    }
  }
  return false
}

function astNodeToJs(node) {
  if (!node) return undefined
  if (node.kind === 'str' || node.kind === 'num' || node.kind === 'bool' || node.kind === 'null') {
    return node.value
  }
  if (node.kind === 'list') return node.items.map(astNodeToJs)
  if (node.kind === 'map') {
    const obj = Object.create(null)
    for (const entry of node.order) obj[entry.key] = astNodeToJs(entry.val)
    return obj
  }
  if (node.kind === 'jsonencode') return astNodeToJs(node.arg)
  return undefined
}

function hasIamWildcardInPolicyObj(policy) {
  if (!isPlainObject(policy)) return false
  const stmts = policy.Statement ?? policy.statement
  const list = Array.isArray(stmts) ? stmts : (isPlainObject(stmts) ? [stmts] : [])
  for (const s of list) {
    if (!isPlainObject(s)) continue
    const effect = String(s.Effect ?? s.effect ?? 'Allow').toLowerCase()
    if (effect !== 'allow') continue
    const actionsRaw = s.Action ?? s.action ?? []
    const resourcesRaw = s.Resource ?? s.resource ?? []
    const actions = Array.isArray(actionsRaw) ? actionsRaw.map(String) : [String(actionsRaw)]
    const resources = Array.isArray(resourcesRaw) ? resourcesRaw.map(String) : [String(resourcesRaw)]
    const hasWildcardAction = actions.some(a => a === '*')
    const hasServiceStar = actions.some(a => a.endsWith(':*'))
    const hasWildcardRes = resources.some(r => r === '*')
    if (hasWildcardAction || (hasServiceStar && hasWildcardRes)) return true
    const principal = s.Principal ?? s.principal
    const hasWildcardPrincipal = principal === '*' || (isPlainObject(principal) && principal.AWS === '*')
    if (hasWildcardPrincipal && !s.Condition && !s.condition) return true
  }
  return false
}

export function checkTf(input) {
  if (!isPlainObject(input)) {
    throw Error('Supply an object with a config string.')
  }
  const raw = input.config
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalidChars.test(raw)) {
    throw Error('Supply a valid UTF-8 Terraform HCL or .tf.json string up to 512 KiB.')
  }

  const normalized = (raw.startsWith('\uFEFF') ? raw.slice(1) : raw).replace(/\r\n?/g, '\n')
  const lines = normalized.split('\n')
  if (lines.length > maxLines) {
    throw Error('Configuration exceeds 20,000 lines.')
  }

  let parsed
  const trimmed = normalized.trim()
  if (trimmed.startsWith('{')) {
    let jsonObj
    try {
      jsonObj = JSON.parse(trimmed)
    } catch {
      throw Error('Invalid .tf.json syntax.')
    }
    if (!isPlainObject(jsonObj)) {
      throw Error('Expected a JSON object for .tf.json.')
    }
    parsed = jsonObjectToBody(jsonObj, 1)
  } else {
    const tokens = tokenizeHcl(normalized)
    if (tokens.length === 0) {
      throw Error('Configuration contains no HCL tokens.')
    }
    parsed = parseHclTokens(tokens)
  }

  const totalTopEntries = parsed.blocks.length + parsed.attrList.length
  if (totalTopEntries === 0) {
    throw Error('Configuration contains no Terraform blocks or attributes.')
  }
  if (parsed.blocks.length > maxBlocks) {
    throw Error('Configuration exceeds 5,000 top-level blocks.')
  }

  const counts = {
    linesChecked: lines.length,
    blocksChecked: parsed.blocks.length,
    resourcesChecked: 0,
    modulesChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    openIngress: 0,
    publicExposure: 0,
    unencryptedResource: 0,
    iamWildcard: 0,
    unpinnedSource: 0,
    insecureTransport: 0,
    secretExposed: 0,
    riskyProvisioner: 0,
    missingProtection: 0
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

  const checkSecretAndTransportInNode = (keyName, node, blockIndex, varLabel = null) => {
    if (!node) return
    if (node.kind === 'str') {
      const val = node.value
      const secretByText = hasSecretInText(val)
      const effectiveKey = varLabel !== null ? (keyName === 'default' ? varLabel : '') : keyName
      const secretByKey = Boolean(effectiveKey) && secretKeyRe.test(effectiveKey) && !node.interpolated && !isPlaceholder(val)
      if (secretByText || secretByKey) {
        counts.secretExposed++
        pushEvent('secret_warning', {
          line: node.line,
          ...(blockIndex ? { blockIndex } : {}),
          flags: ['embedded_secret']
        })
      }
      if ((urlKeyRe.test(keyName) || keyName === 'source' || keyName === 'endpoint') && hasInsecureHttpUrl(val)) {
        counts.insecureTransport++
        pushEvent('transport_warning', {
          line: node.line,
          ...(blockIndex ? { blockIndex } : {}),
          flags: ['insecure_http_url']
        })
      }
      return
    }
    if (node.kind === 'list') {
      for (const item of node.items) checkSecretAndTransportInNode(keyName, item, blockIndex, varLabel)
      return
    }
    if (node.kind === 'map') {
      for (const entry of node.order) {
        checkSecretAndTransportInNode(entry.key, entry.val, blockIndex, varLabel)
      }
      return
    }
    if (node.kind === 'jsonencode') {
      checkSecretAndTransportInNode(keyName, node.arg, blockIndex, varLabel)
    }
  }

  const checkIamJsonAttr = (attr, blockIndex) => {
    if (!attr) return
    const val = attr.val
    if (val.kind === 'jsonencode') {
      const obj = astNodeToJs(val.arg)
      if (hasIamWildcardInPolicyObj(obj)) {
        counts.iamWildcard++
        pushEvent('iam_warning', { line: attr.line, blockIndex, flags: ['iam_wildcard_privilege'] })
      }
      return
    }
    if (val.kind === 'str') {
      const trimmedStr = val.value.trim()
      if (trimmedStr.startsWith('{')) {
        try {
          const obj = JSON.parse(trimmedStr)
          if (hasIamWildcardInPolicyObj(obj)) {
            counts.iamWildcard++
            pushEvent('iam_warning', { line: attr.line, blockIndex, flags: ['iam_wildcard_privilege'] })
          }
        } catch {
          // Ignore non-JSON interpolated policy templates
        }
      }
    }
  }

  const checkCommonBlockAttributes = (block, blockIndex, isVariable = false) => {
    for (const attr of block.attrList) {
      const name = attr.name
      const val = attr.val

      if (name === 'policy' || name === 'assume_role_policy') {
        checkIamJsonAttr(attr, blockIndex)
      }

      if (name === 'user_data' || name === 'user_data_base64' || name === 'startup_script' || name === 'metadata_startup_script') {
        const s = getStr(val)
        if (s && hasRiskyShell(s)) {
          counts.riskyProvisioner++
          pushEvent('provisioner_warning', { line: attr.line, blockIndex, flags: ['risky_user_data'] })
        }
      }

      if (name === 'encrypted' || name === 'storage_encrypted' || name === 'enable_encryption' ||
          name === 'at_rest_encryption_enabled' || name === 'transit_encryption_enabled' ||
          name === 'https_only' || name === 'enable_https_traffic_only') {
        if (getBool(val) === false) {
          counts.unencryptedResource++
          pushEvent('encryption_warning', { line: attr.line, blockIndex, flags: ['encryption_disabled'] })
        }
      }

      if (name === 'min_tls_version' || name === 'minimum_tls_version' || name === 'ssl_policy') {
        const s = getStr(val)
        if (s && weakTlsRe.test(s)) {
          counts.unencryptedResource++
          pushEvent('encryption_warning', { line: attr.line, blockIndex, flags: ['weak_tls_version'] })
        }
      }

      if (name === 'publicly_accessible' && getBool(val) === true) {
        counts.publicExposure++
        pushEvent('exposure_warning', { line: attr.line, blockIndex, flags: ['publicly_accessible_resource'] })
      }

      if (name === 'deletion_protection' && getBool(val) === false) {
        counts.missingProtection++
        pushEvent('protection_warning', { line: attr.line, blockIndex, flags: ['disabled_deletion_protection'] })
      }
      if (name === 'skip_final_snapshot' && getBool(val) === true) {
        counts.missingProtection++
        pushEvent('protection_warning', { line: attr.line, blockIndex, flags: ['skip_final_snapshot'] })
      }
      if (name === 'force_destroy' && getBool(val) === true) {
        counts.missingProtection++
        pushEvent('protection_warning', { line: attr.line, blockIndex, flags: ['force_destroy_enabled'] })
      }
      if (name === 'enable_key_rotation' && getBool(val) === false) {
        counts.missingProtection++
        pushEvent('protection_warning', { line: attr.line, blockIndex, flags: ['disabled_key_rotation'] })
      }

      checkSecretAndTransportInNode(name, val, blockIndex, isVariable ? (block.labels[0] || '') : null)
    }
  }

  const checkNestedBlocks = (block, resType, blockIndex) => {
    for (const sub of block.blocks) {
      if (sub.type === 'dynamic') {
        const dynType = sub.labels[0] || ''
        for (const inner of sub.blocks) {
          if (inner.type === 'content') {
            checkNestedBlocks({ ...sub, blocks: [{ ...inner, type: dynType }] }, resType, blockIndex)
          }
        }
        continue
      }

      if (sub.type === 'provisioner' && (sub.labels[0] === 'local-exec' || sub.labels[0] === 'remote-exec')) {
        const cmd = getStr(sub.attrs.get('command')?.val)
        const inlineItems = getStrList(sub.attrs.get('inline')?.val)
        const hasRisk = (cmd && hasRiskyShell(cmd)) || inlineItems.some(hasRiskyShell)
        if (hasRisk) {
          counts.riskyProvisioner++
          pushEvent('provisioner_warning', { line: sub.line, blockIndex, flags: ['risky_provisioner'] })
        }
      }

      if ((sub.type === 'node_to_node_encryption' || sub.type === 'encrypt_at_rest') &&
          getBool(sub.attrs.get('enabled')?.val) === false) {
        counts.unencryptedResource++
        pushEvent('encryption_warning', { line: sub.line, blockIndex, flags: ['encryption_disabled'] })
      }

      if (sub.type === 'metadata_options' && getStr(sub.attrs.get('http_tokens')?.val)?.toLowerCase() === 'optional') {
        counts.unencryptedResource++
        pushEvent('encryption_warning', { line: sub.line, blockIndex, flags: ['imdsv1_enabled'] })
      }

      if (sub.type === 'lifecycle' && getBool(sub.attrs.get('prevent_destroy')?.val) === false) {
        counts.missingProtection++
        pushEvent('protection_warning', { line: sub.line, blockIndex, flags: ['disabled_prevent_destroy'] })
      }

      if (sub.type === 'inline_policy') {
        checkIamJsonAttr(sub.attrs.get('policy'), blockIndex)
      }

      if (sub.type === 'vpc_config' && resType === 'aws_eks_cluster') {
        const pub = getBool(sub.attrs.get('endpoint_public_access')?.val)
        const cidrs = getStrList(sub.attrs.get('public_access_cidrs')?.val)
        if (pub === true && (cidrs.length === 0 || cidrs.some(c => publicCidrSet.has(c)))) {
          counts.publicExposure++
          pushEvent('exposure_warning', { line: sub.line, blockIndex, flags: ['public_cluster_endpoint'] })
        }
      }

      if (sub.type === 'ingress' && (resType === 'aws_security_group' || resType === 'aws_network_acl')) {
        const action = getStr(sub.attrs.get('action')?.val)?.toLowerCase()
        if (resType === 'aws_network_acl' && action && action !== 'allow') {
          checkCommonBlockAttributes(sub, blockIndex, false)
          continue
        }
        const cidrs = [
          ...getStrList(sub.attrs.get('cidr_blocks')?.val),
          ...getStrList(sub.attrs.get('ipv6_cidr_blocks')?.val),
          ...getStrList(sub.attrs.get('cidr_block')?.val),
          ...getStrList(sub.attrs.get('ipv6_cidr_block')?.val)
        ]
        if (cidrs.some(c => publicCidrSet.has(c))) {
          const fromP = getNum(sub.attrs.get('from_port')?.val)
          const toP = getNum(sub.attrs.get('to_port')?.val)
          const proto = getStr(sub.attrs.get('protocol')?.val)
          if (isSensitivePortSpec(fromP, toP, proto)) {
            counts.openIngress++
            pushEvent('network_warning', { line: sub.line, blockIndex, flags: ['open_ingress_cidr'] })
          }
        }
      }

      if (sub.type === 'allow' && resType === 'google_compute_firewall') {
        const dir = getStr(block.attrs.get('direction')?.val)?.toUpperCase() || 'INGRESS'
        const srcRanges = getStrList(block.attrs.get('source_ranges')?.val)
        if (dir === 'INGRESS' && srcRanges.some(c => publicCidrSet.has(c))) {
          const proto = getStr(sub.attrs.get('protocol')?.val)
          const ports = getPortValues(sub.attrs.get('ports')?.val)
          if (isSensitivePortSpec(null, null, proto, ports)) {
            counts.openIngress++
            pushEvent('network_warning', { line: sub.line, blockIndex, flags: ['open_ingress_cidr'] })
          }
        }
      }

      if (sub.type === 'security_rule' && resType === 'azurerm_network_security_group') {
        const dir = getStr(sub.attrs.get('direction')?.val)?.toLowerCase()
        const access = getStr(sub.attrs.get('access')?.val)?.toLowerCase()
        const src = [
          ...getStrList(sub.attrs.get('source_address_prefix')?.val),
          ...getStrList(sub.attrs.get('source_address_prefixes')?.val)
        ]
        if (dir === 'inbound' && access === 'allow' && src.some(c => publicCidrSet.has(c))) {
          const ports = [
            ...getPortValues(sub.attrs.get('destination_port_range')?.val),
            ...getPortValues(sub.attrs.get('destination_port_ranges')?.val)
          ]
          if (isSensitivePortSpec(null, null, null, ports)) {
            counts.openIngress++
            pushEvent('network_warning', { line: sub.line, blockIndex, flags: ['open_ingress_cidr'] })
          }
        }
      }

      if (sub.type === 'statement' && resType === 'aws_iam_policy_document') {
        const effect = getStr(sub.attrs.get('effect')?.val)?.toLowerCase() || 'allow'
        if (effect === 'allow') {
          const actions = getStrList(sub.attrs.get('actions')?.val)
          const notActions = getStrList(sub.attrs.get('not_actions')?.val)
          const resources = getStrList(sub.attrs.get('resources')?.val)
          const hasStarAction = actions.some(a => a === '*')
          const hasSvcStar = actions.some(a => a.endsWith(':*'))
          const hasStarRes = resources.some(r => r === '*')
          if (hasStarAction || ((hasSvcStar || notActions.length > 0) && hasStarRes)) {
            counts.iamWildcard++
            pushEvent('iam_warning', { line: sub.line, blockIndex, flags: ['iam_wildcard_privilege'] })
          }
        }
      }

      checkCommonBlockAttributes(sub, blockIndex, false)
      checkNestedBlocks(sub, resType, blockIndex)
    }
  }

  // Check top-level attributes (e.g. .tfvars)
  for (const attr of parsed.attrList) {
    checkSecretAndTransportInNode(attr.name, attr.val, 0, null)
  }

  for (let i = 0; i < parsed.blocks.length; i++) {
    const block = parsed.blocks[i]
    const blockIndex = i + 1

    if (!topLevelBlockTypes.has(block.type)) {
      pushEvent('invalid_entry', { line: block.line, blockIndex, flags: ['unknown_block_type'] })
      continue
    }

    if (block.type === 'resource' || block.type === 'data') {
      if (block.labels.length !== 2 || !block.labels[0] || !block.labels[1]) {
        pushEvent('invalid_entry', { line: block.line, blockIndex, flags: ['invalid_block_labels'] })
        continue
      }
      counts.valid++
      counts.resourcesChecked++
      const resType = block.labels[0]

      // Resource-level checks
      if ((resType === 'aws_s3_bucket' || resType === 'aws_s3_bucket_acl')) {
        const acl = getStr(block.attrs.get('acl')?.val)?.toLowerCase()
        if (acl === 'public-read' || acl === 'public-read-write' || acl === 'authenticated-read') {
          counts.publicExposure++
          pushEvent('exposure_warning', { line: block.attrs.get('acl').line, blockIndex, flags: ['public_bucket_acl'] })
        }
      }

      if (resType === 'aws_s3_bucket_public_access_block') {
        const pabKeys = ['block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets']
        if (pabKeys.some(k => getBool(block.attrs.get(k)?.val) === false)) {
          counts.publicExposure++
          pushEvent('exposure_warning', { line: block.line, blockIndex, flags: ['disabled_public_access_block'] })
        }
      }

      if (resType.startsWith('google_storage_bucket_iam_')) {
        const members = [
          ...getStrList(block.attrs.get('member')?.val),
          ...getStrList(block.attrs.get('members')?.val)
        ]
        if (members.some(m => m === 'allUsers' || m === 'allAuthenticatedUsers')) {
          counts.publicExposure++
          pushEvent('exposure_warning', { line: block.line, blockIndex, flags: ['public_storage_iam'] })
        }
      }

      if (resType === 'azurerm_storage_account' && getBool(block.attrs.get('allow_nested_items_to_be_public')?.val) === true) {
        counts.publicExposure++
        pushEvent('exposure_warning', { line: block.attrs.get('allow_nested_items_to_be_public').line, blockIndex, flags: ['public_storage_access'] })
      }
      if (resType === 'azurerm_storage_container') {
        const accessType = getStr(block.attrs.get('container_access_type')?.val)?.toLowerCase()
        if (accessType === 'blob' || accessType === 'container') {
          counts.publicExposure++
          pushEvent('exposure_warning', { line: block.attrs.get('container_access_type').line, blockIndex, flags: ['public_storage_access'] })
        }
      }

      if (resType === 'aws_security_group' || resType === 'aws_network_acl') {
        const ingressAttr = block.attrs.get('ingress')?.val
        if (ingressAttr?.kind === 'list') {
          for (const item of ingressAttr.items) {
            if (item.kind !== 'map') continue
            const action = getStr(item.entries.get('action')?.val)?.toLowerCase()
            if (resType === 'aws_network_acl' && action && action !== 'allow') continue
            const cidrs = [
              ...getStrList(item.entries.get('cidr_blocks')?.val),
              ...getStrList(item.entries.get('ipv6_cidr_blocks')?.val),
              ...getStrList(item.entries.get('cidr_block')?.val),
              ...getStrList(item.entries.get('ipv6_cidr_block')?.val)
            ]
            if (cidrs.some(c => publicCidrSet.has(c))) {
              const fromP = getNum(item.entries.get('from_port')?.val)
              const toP = getNum(item.entries.get('to_port')?.val)
              const proto = getStr(item.entries.get('protocol')?.val)
              if (isSensitivePortSpec(fromP, toP, proto)) {
                counts.openIngress++
                pushEvent('network_warning', { line: item.line, blockIndex, flags: ['open_ingress_cidr'] })
              }
            }
          }
        }
      }

      if (resType === 'aws_security_group_rule' || resType === 'aws_vpc_security_group_ingress_rule' || resType === 'aws_network_acl_rule') {
        const ruleType = getStr(block.attrs.get('type')?.val)?.toLowerCase()
        const isEgress = getBool(block.attrs.get('egress')?.val)
        const ruleAction = getStr(block.attrs.get('rule_action')?.val)?.toLowerCase()
        const isIngress = (resType === 'aws_vpc_security_group_ingress_rule') ||
          (resType === 'aws_security_group_rule' && ruleType === 'ingress') ||
          (resType === 'aws_network_acl_rule' && isEgress === false && (!ruleAction || ruleAction === 'allow'))
        if (isIngress) {
          const cidrs = [
            ...getStrList(block.attrs.get('cidr_blocks')?.val),
            ...getStrList(block.attrs.get('ipv6_cidr_blocks')?.val),
            ...getStrList(block.attrs.get('cidr_ipv4')?.val),
            ...getStrList(block.attrs.get('cidr_ipv6')?.val),
            ...getStrList(block.attrs.get('cidr_block')?.val),
            ...getStrList(block.attrs.get('ipv6_cidr_block')?.val)
          ]
          if (cidrs.some(c => publicCidrSet.has(c))) {
            const fromP = getNum(block.attrs.get('from_port')?.val)
            const toP = getNum(block.attrs.get('to_port')?.val)
            const proto = getStr(block.attrs.get('protocol')?.val) ?? getStr(block.attrs.get('ip_protocol')?.val)
            if (isSensitivePortSpec(fromP, toP, proto)) {
              counts.openIngress++
              pushEvent('network_warning', { line: block.line, blockIndex, flags: ['open_ingress_cidr'] })
            }
          }
        }
      }

      if (resType === 'azurerm_network_security_rule') {
        const dir = getStr(block.attrs.get('direction')?.val)?.toLowerCase()
        const access = getStr(block.attrs.get('access')?.val)?.toLowerCase()
        const src = [
          ...getStrList(block.attrs.get('source_address_prefix')?.val),
          ...getStrList(block.attrs.get('source_address_prefixes')?.val)
        ]
        if (dir === 'inbound' && access === 'allow' && src.some(c => publicCidrSet.has(c))) {
          const ports = [
            ...getPortValues(block.attrs.get('destination_port_range')?.val),
            ...getPortValues(block.attrs.get('destination_port_ranges')?.val)
          ]
          if (isSensitivePortSpec(null, null, null, ports)) {
            counts.openIngress++
            pushEvent('network_warning', { line: block.line, blockIndex, flags: ['open_ingress_cidr'] })
          }
        }
      }

      if (resType.startsWith('google_project_iam_') || resType.startsWith('google_folder_iam_') || resType.startsWith('google_organization_iam_')) {
        const role = getStr(block.attrs.get('role')?.val)
        if (role === 'roles/owner' || role === 'roles/editor') {
          counts.iamWildcard++
          pushEvent('iam_warning', { line: block.attrs.get('role').line, blockIndex, flags: ['iam_broad_role'] })
        }
      }

      checkCommonBlockAttributes(block, blockIndex, false)
      checkNestedBlocks(block, resType, blockIndex)
      continue
    }

    if (block.type === 'module' || block.type === 'variable' || block.type === 'output' || block.type === 'provider') {
      if (block.labels.length !== 1 || !block.labels[0]) {
        pushEvent('invalid_entry', { line: block.line, blockIndex, flags: ['invalid_block_labels'] })
        continue
      }
      counts.valid++
      if (block.type === 'module') {
        counts.modulesChecked++
        const source = getStr(block.attrs.get('source')?.val)
        const version = getStr(block.attrs.get('version')?.val)
        if (source && !source.startsWith('./') && !source.startsWith('../')) {
          if (remoteSourceRe.test(source)) {
            if (!/[?&]ref=/.test(source) || unpinnedRefRe.test(source)) {
              counts.unpinnedSource++
              pushEvent('supply_chain_warning', { line: block.attrs.get('source').line, blockIndex, flags: ['unpinned_module_source'] })
            }
          } else if (!version || version.trim() === '*' || version.trim().toLowerCase() === 'latest') {
            counts.unpinnedSource++
            pushEvent('supply_chain_warning', { line: block.line, blockIndex, flags: ['unpinned_module_version'] })
          }
        }
      }
      checkCommonBlockAttributes(block, blockIndex, block.type === 'variable')
      checkNestedBlocks(block, block.type, blockIndex)
      continue
    }

    // locals, terraform, moved, import, removed, check, assert
    counts.valid++
    if (block.type === 'terraform') {
      for (const sub of block.blocks) {
        if (sub.type === 'required_providers') {
          for (const attr of sub.attrList) {
            if (attr.val.kind === 'map') {
              const ver = getStr(attr.val.entries.get('version')?.val)
              if (!ver || ver.trim() === '*' || ver.trim().toLowerCase() === 'latest') {
                counts.unpinnedSource++
                pushEvent('supply_chain_warning', { line: attr.line, blockIndex, flags: ['unpinned_provider_version'] })
              }
            }
          }
        }
      }
    }
    checkCommonBlockAttributes(block, blockIndex, false)
    checkNestedBlocks(block, block.type, blockIndex)
  }

  if (counts.valid === 0 && parsed.attrList.length > 0) {
    counts.valid = parsed.attrList.length
  }

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
