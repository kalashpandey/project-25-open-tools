// SPDX-License-Identifier: MIT
// Local GraphQL SDL schema security & hygiene checker.
// Parses exported GraphQL SDL text in memory and returns redacted counts,
// 1-based line numbers, optional definition indices, and enum flags without
// echoing type names, field names, arguments, directives, descriptions,
// comments, default values, or secrets.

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

const builtinScalars = new Set(['Int', 'Float', 'String', 'Boolean', 'ID'])

const authDirectiveNames = new Set([
  'auth',
  'authenticated',
  'requireauth',
  'requiresauth',
  'hasrole',
  'hasroles',
  'hasscope',
  'hasscopes',
  'authorize',
  'authorized',
  'protected',
  'guard',
  'isadmin',
  'loginrequired',
  'permission',
  'permissions',
  'policy',
  'role',
  'roles',
  'scope',
  'scopes',
  'jwt',
  'session',
  'adminonly',
  'internal'
])

const publicDirectiveNames = new Set([
  'public',
  'allowanonymous',
  'unauthenticated',
  'anonymous',
  'noauth',
  'open'
])

const publicAuthMutationNames = new Set([
  'login',
  'signin',
  'signup',
  'register',
  'logout',
  'signout',
  'refreshtoken',
  'requestpasswordreset',
  'forgotpassword',
  'verifyemail',
  'confirmemail',
  'resendverification'
])

const sensitiveMutationRe = /^(?:delete|remove|destroy|purge|drop|admin|grant|revoke|impersonate|reset_?[Pp]assword|change_?[Pp]assword|set_?[Rr]ole|update_?[Rr]ole|assign_?[Rr]ole|create_?[Aa]pi_?[Kk]ey|revoke_?[Aa]pi_?[Kk]ey|rotate_?[Ss]ecret|export|ban|suspend|approve|transfer|refund)(?:$|[A-Z_0-9])/
const sensitiveQueryRe = /^(?:admin|audit_?[Ll]ogs?|all_?[Uu]sers|users|api_?[Kk]eys|secrets|internal|debug|system_?[Ii]nfo|billing_?[Ee]xports|session_?[Tt]okens|private_?[Kk]eys)(?:$|[A-Z_0-9])/

const sensitiveOutputFieldNames = new Set([
  'password',
  'passwordhash',
  'hashedpassword',
  'passphrase',
  'secret',
  'clientsecret',
  'apikey',
  'privatekey',
  'signingkey',
  'encryptionkey',
  'accesstoken',
  'refreshtoken',
  'authtoken',
  'idtoken',
  'sessiontoken',
  'ssn',
  'socialsecuritynumber',
  'creditcard',
  'cardnumber',
  'cvv',
  'cvc',
  'totpsecret',
  'recoverycodes',
  'bankaccountnumber',
  'routingnumber'
])

const paginationArgNames = new Set([
  'first',
  'last',
  'limit',
  'take',
  'pagesize',
  'perpage',
  'offset',
  'after',
  'before',
  'cursor',
  'page',
  'pagination',
  'filter'
])

const complexityDirectiveNames = new Set([
  'cost',
  'complexity',
  'ratelimit',
  'paginate',
  'paginated'
])

const permissiveScalarNames = new Set([
  'json',
  'jsonobject',
  'any',
  'object',
  'dynamic',
  'arbitrary',
  'upload'
])

const topKeywords = new Set([
  'schema',
  'scalar',
  'type',
  'interface',
  'union',
  'enum',
  'input',
  'directive',
  'extend'
])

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

function tokenizeGraphql(source) {
  const tokens = []
  const comments = []
  const lexErrors = []
  const n = source.length
  let i = 0
  let line = 1

  while (i < n) {
    const ch = source[i]

    if (ch === ' ' || ch === '\t' || ch === ',') {
      i++
      continue
    }
    if (ch === '\n') {
      line++
      i++
      continue
    }
    if (ch === '#') {
      const startLine = line
      i++
      const start = i
      while (i < n && source[i] !== '\n') i++
      comments.push({ line: startLine, text: source.slice(start, i) })
      continue
    }

    if (ch === '"' && source[i + 1] === '"' && source[i + 2] === '"') {
      const startLine = line
      i += 3
      let value = ''
      let closed = false
      while (i < n) {
        if (source[i] === '\\' && source[i + 1] === '"' && source[i + 2] === '"' && source[i + 3] === '"') {
          value += '"""'
          i += 4
          continue
        }
        if (source[i] === '"' && source[i + 1] === '"' && source[i + 2] === '"') {
          closed = true
          i += 3
          break
        }
        if (source[i] === '\n') line++
        value += source[i]
        i++
      }
      if (!closed) {
        lexErrors.push({ line: startLine, flag: 'invalid_syntax' })
        break
      }
      tokens.push({ kind: 'string', value, line: startLine, isBlock: true })
      continue
    }

    if (ch === '"') {
      const startLine = line
      i++
      let value = ''
      let closed = false
      while (i < n) {
        const c = source[i]
        if (c === '\n') break
        if (c === '\\' && i + 1 < n) {
          const esc = source[i + 1]
          if (esc === 'n') value += '\n'
          else if (esc === 'r') value += '\r'
          else if (esc === 't') value += '\t'
          else value += esc
          i += 2
          continue
        }
        if (c === '"') {
          closed = true
          i++
          break
        }
        value += c
        i++
      }
      if (!closed) {
        lexErrors.push({ line: startLine, flag: 'invalid_syntax' })
        while (i < n && source[i] !== '\n') i++
        continue
      }
      tokens.push({ kind: 'string', value, line: startLine, isBlock: false })
      continue
    }

    if (ch === '.' && source[i + 1] === '.' && source[i + 2] === '.') {
      tokens.push({ kind: 'punct', value: '...', line })
      i += 3
      continue
    }

    if ('{}()[]:= !@&|'.includes(ch) && ch !== ' ') {
      tokens.push({ kind: 'punct', value: ch, line })
      i++
      continue
    }

    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch === '_') {
      const start = i
      i++
      while (i < n && ((source[i] >= 'A' && source[i] <= 'Z') || (source[i] >= 'a' && source[i] <= 'z') || (source[i] >= '0' && source[i] <= '9') || source[i] === '_')) {
        i++
      }
      tokens.push({ kind: 'name', value: source.slice(start, i), line })
      continue
    }

    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const startLine = line
      const start = i
      if (ch === '-') i++
      if (i < n && source[i] >= '0' && source[i] <= '9') {
        while (i < n && ((source[i] >= '0' && source[i] <= '9') || source[i] === '.' || source[i] === 'e' || source[i] === 'E' || source[i] === '+' || source[i] === '-')) {
          i++
        }
        tokens.push({ kind: 'number', value: source.slice(start, i), line: startLine })
        continue
      }
      lexErrors.push({ line: startLine, flag: 'invalid_syntax' })
      continue
    }

    lexErrors.push({ line, flag: 'invalid_syntax' })
    i++
  }

  return { tokens, comments, lexErrors }
}

export function checkGraphql(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Expected an object with a schema string.')
  }
  const { schema } = input
  if (typeof schema !== 'string' || !schema.trim()) {
    throw new Error('Supply a nonempty GraphQL SDL schema string.')
  }
  if (bytes(schema) > maxBytes || invalidChars.test(schema)) {
    throw new Error('GraphQL schema exceeds 512 KiB or contains invalid characters.')
  }

  const normalized = (schema.startsWith('\uFEFF') ? schema.slice(1) : schema)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
  const rawLines = normalized.split('\n')
  if (rawLines.length > maxLines) {
    throw new Error('GraphQL schema exceeds 20,000 lines.')
  }

  const counts = {
    linesChecked: rawLines.length,
    definitionsChecked: 0,
    fieldsChecked: 0,
    operationsChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    authExposure: 0,
    sensitiveFieldExposure: 0,
    dosRisk: 0,
    secretExposed: 0,
    schemaHygiene: 0
  }

  const { tokens, comments, lexErrors } = tokenizeGraphql(normalized)

  const errorEvents = []
  const warningEvents = []
  const secretCommentLines = new Set()

  function addEvent(kind, line, flags, definitionIndex) {
    const uniqueFlags = [...new Set(flags)]
    const entry = {
      kind,
      line,
      ...(definitionIndex !== undefined ? { definitionIndex } : {}),
      flags: uniqueFlags
    }
    if (kind === 'error') errorEvents.push(entry)
    else warningEvents.push(entry)
  }

  for (const lexErr of lexErrors) {
    counts.invalid++
    addEvent('error', lexErr.line, [lexErr.flag])
  }

  for (const c of comments) {
    if (hasSecretInText(c.text)) {
      secretCommentLines.add(c.line)
      counts.secretExposed++
      counts.warnings++
      addEvent('warning', c.line, ['secret_exposed'])
    }
  }

  if (tokens.length === 0 && lexErrors.length === 0) {
    throw new Error('GraphQL schema contains no definitions.')
  }

  let pos = 0
  const peek = (offset = 0) => tokens[pos + offset] || null
  const next = () => tokens[pos++] || null

  function isPunct(tok, val) {
    return tok && tok.kind === 'punct' && tok.value === val
  }

  function isName(tok, val) {
    return tok && tok.kind === 'name' && (val === undefined || tok.value === val)
  }

  function skipBalanced(openChar, closeChar) {
    const startTok = next()
    if (!startTok) return false
    let depth = 1
    while (pos < tokens.length && depth > 0) {
      const t = next()
      if (isPunct(t, openChar)) depth++
      else if (isPunct(t, closeChar)) depth--
    }
    return depth === 0
  }

  function scanValueForSecrets(defIndex) {
    const tok = peek()
    if (!tok) return false
    if (tok.kind === 'string') {
      next()
      if (hasSecretInText(tok.value)) {
        counts.secretExposed++
        counts.warnings++
        addEvent('warning', tok.line, ['secret_exposed'], defIndex)
      }
      return true
    }
    if (tok.kind === 'number' || tok.kind === 'name') {
      next()
      return true
    }
    if (isPunct(tok, '[')) {
      next()
      while (pos < tokens.length && !isPunct(peek(), ']')) {
        if (!scanValueForSecrets(defIndex)) break
      }
      if (isPunct(peek(), ']')) {
        next()
        return true
      }
      return false
    }
    if (isPunct(tok, '{')) {
      next()
      while (pos < tokens.length && !isPunct(peek(), '}')) {
        const keyTok = peek()
        if (!keyTok || keyTok.kind !== 'name') break
        next()
        if (!isPunct(peek(), ':')) break
        next()
        if (!scanValueForSecrets(defIndex)) break
      }
      if (isPunct(peek(), '}')) {
        next()
        return true
      }
      return false
    }
    return false
  }

  function parseDirectives(defIndex) {
    const dirs = []
    while (isPunct(peek(), '@')) {
      const atTok = next()
      const nameTok = peek()
      if (!nameTok || nameTok.kind !== 'name') {
        counts.invalid++
        addEvent('error', atTok.line, ['invalid_syntax'], defIndex)
        break
      }
      next()
      const dir = { name: nameTok.value, line: atTok.line, args: [], missingDepReason: false }
      if (isPunct(peek(), '(')) {
        next()
        if (isPunct(peek(), ')')) {
          counts.invalid++
          addEvent('error', peek().line, ['invalid_syntax'], defIndex)
          next()
        } else {
          while (pos < tokens.length && !isPunct(peek(), ')')) {
            const argNameTok = peek()
            if (!argNameTok || argNameTok.kind !== 'name') {
              counts.invalid++
              addEvent('error', (argNameTok || atTok).line, ['invalid_syntax'], defIndex)
              while (pos < tokens.length && !isPunct(peek(), ')') && !isPunct(peek(), '{') && !isPunct(peek(), '}')) {
                next()
              }
              break
            }
            next()
            if (!isPunct(peek(), ':')) {
              counts.invalid++
              addEvent('error', argNameTok.line, ['invalid_syntax'], defIndex)
              while (pos < tokens.length && !isPunct(peek(), ')') && !isPunct(peek(), '{') && !isPunct(peek(), '}')) {
                next()
              }
              break
            }
            next()
            const valTok = peek()
            let stringVal = null
            if (valTok && valTok.kind === 'string') stringVal = valTok.value
            if (!scanValueForSecrets(defIndex)) {
              counts.invalid++
              addEvent('error', argNameTok.line, ['invalid_syntax'], defIndex)
              while (pos < tokens.length && !isPunct(peek(), ')') && !isPunct(peek(), '{') && !isPunct(peek(), '}')) {
                next()
              }
              break
            }
            dir.args.push({ name: argNameTok.value, stringVal })
          }
          if (isPunct(peek(), ')')) {
            next()
          } else {
            counts.invalid++
            addEvent('error', atTok.line, ['invalid_syntax'], defIndex)
          }
        }
      }
      if (dir.name === 'deprecated') {
        const reasonArg = dir.args.find(a => a.name === 'reason')
        if (!reasonArg || typeof reasonArg.stringVal !== 'string' || !reasonArg.stringVal.trim()) {
          dir.missingDepReason = true
        }
      }
      dirs.push(dir)
    }
    return dirs
  }

  function parseTypeRef(defIndex) {
    let listDepth = 0
    let outerClose = 0
    const startTok = peek()
    while (isPunct(peek(), '[')) {
      listDepth++
      if (listDepth > 16) {
        counts.invalid++
        addEvent('error', startTok.line, ['invalid_syntax'], defIndex)
        return null
      }
      next()
    }
    const baseTok = peek()
    if (!baseTok || baseTok.kind !== 'name') {
      counts.invalid++
      addEvent('error', (baseTok || startTok || { line: 1 }).line, ['invalid_syntax'], defIndex)
      return null
    }
    next()
    if (isPunct(peek(), '!')) next()
    while (outerClose < listDepth) {
      if (!isPunct(peek(), ']')) {
        counts.invalid++
        addEvent('error', baseTok.line, ['invalid_syntax'], defIndex)
        return null
      }
      next()
      outerClose++
      if (isPunct(peek(), '!')) next()
    }
    return { baseName: baseTok.value, isList: listDepth > 0, line: baseTok.line }
  }

  function parseInputValueList(defIndex) {
    const args = []
    if (!isPunct(peek(), '(')) return args
    const openTok = next()
    if (isPunct(peek(), ')')) {
      counts.invalid++
      addEvent('error', openTok.line, ['invalid_syntax'], defIndex)
      next()
      return args
    }
    while (pos < tokens.length && !isPunct(peek(), ')')) {
      if (peek().kind === 'string') {
        const descTok = next()
        if (hasSecretInText(descTok.value)) {
          counts.secretExposed++
          counts.warnings++
          addEvent('warning', descTok.line, ['secret_exposed'], defIndex)
        }
      }
      const argTok = peek()
      if (!argTok || argTok.kind !== 'name') {
        counts.invalid++
        addEvent('error', (argTok || openTok).line, ['invalid_syntax'], defIndex)
        while (pos < tokens.length && !isPunct(peek(), ')') && !isPunct(peek(), '}')) next()
        break
      }
      next()
      if (!isPunct(peek(), ':')) {
        counts.invalid++
        addEvent('error', argTok.line, ['invalid_syntax'], defIndex)
        while (pos < tokens.length && !isPunct(peek(), ')') && !isPunct(peek(), '}')) next()
        break
      }
      next()
      const typeRef = parseTypeRef(defIndex)
      if (!typeRef) {
        while (pos < tokens.length && !isPunct(peek(), ')') && !isPunct(peek(), '}')) next()
        break
      }
      if (isPunct(peek(), '=')) {
        next()
        if (!scanValueForSecrets(defIndex)) {
          counts.invalid++
          addEvent('error', argTok.line, ['invalid_syntax'], defIndex)
          while (pos < tokens.length && !isPunct(peek(), ')') && !isPunct(peek(), '}')) next()
          break
        }
      }
      const dirs = parseDirectives(defIndex)
      for (const d of dirs) {
        if (d.missingDepReason) {
          counts.schemaHygiene++
          counts.warnings++
          addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
        }
      }
      args.push({ name: argTok.value, line: argTok.line, typeRef, dirs })
    }
    if (isPunct(peek(), ')')) next()
    else {
      counts.invalid++
      addEvent('error', openTok.line, ['invalid_syntax'], defIndex)
    }
    return args
  }

  function parseFieldBlock(defIndex, isInput) {
    const fields = []
    if (!isPunct(peek(), '{')) return { present: false, fields }
    const openTok = next()
    if (isPunct(peek(), '}')) {
      counts.invalid++
      addEvent('error', openTok.line, ['invalid_syntax'], defIndex)
      next()
      return { present: true, fields }
    }
    while (pos < tokens.length && !isPunct(peek(), '}')) {
      if (peek().kind === 'string') {
        const descTok = next()
        if (hasSecretInText(descTok.value)) {
          counts.secretExposed++
          counts.warnings++
          addEvent('warning', descTok.line, ['secret_exposed'], defIndex)
        }
      }
      const fieldTok = peek()
      if (!fieldTok || fieldTok.kind !== 'name') {
        counts.invalid++
        addEvent('error', (fieldTok || openTok).line, ['invalid_syntax'], defIndex)
        while (pos < tokens.length && !isPunct(peek(), '}') && !isName(peek())) next()
        if (isPunct(peek(), '}')) break
        continue
      }
      next()
      counts.fieldsChecked++
      if (counts.definitionsChecked + counts.fieldsChecked > maxItems) {
        throw new Error('GraphQL schema exceeds 5,000 definitions and fields.')
      }
      const args = !isInput ? parseInputValueList(defIndex) : []
      if (!isPunct(peek(), ':')) {
        counts.invalid++
        addEvent('error', fieldTok.line, ['invalid_syntax'], defIndex)
        while (pos < tokens.length && !isPunct(peek(), '}') && !isPunct(peek(), '@')) {
          if (peek().kind === 'name' && isPunct(peek(1), ':')) break
          if (peek().kind === 'name' && isPunct(peek(1), '(')) break
          next()
        }
        continue
      }
      next()
      const typeRef = parseTypeRef(defIndex)
      if (!typeRef) {
        while (pos < tokens.length && !isPunct(peek(), '}')) {
          if (peek().kind === 'name' && (isPunct(peek(1), ':') || isPunct(peek(1), '('))) break
          next()
        }
        continue
      }
      if (isInput && isPunct(peek(), '=')) {
        next()
        if (!scanValueForSecrets(defIndex)) {
          counts.invalid++
          addEvent('error', fieldTok.line, ['invalid_syntax'], defIndex)
        }
      }
      const dirs = parseDirectives(defIndex)
      fields.push({ name: fieldTok.value, line: fieldTok.line, args, typeRef, dirs })
    }
    if (isPunct(peek(), '}')) next()
    else {
      counts.invalid++
      addEvent('error', openTok.line, ['invalid_syntax'], defIndex)
    }
    return { present: true, fields }
  }

  const definedTypes = new Map()
  const definedDirectives = new Set()
  const objectDefs = []
  const inputDefs = []
  const unionMembersToCheck = []
  const implementsToCheck = []
  const schemaRoots = { query: null, mutation: null, subscription: null }
  const schemaOpRefs = []
  let hasSchemaBlock = false

  while (pos < tokens.length) {
    if (peek().kind === 'string') {
      const descTok = next()
      if (hasSecretInText(descTok.value)) {
        counts.secretExposed++
        counts.warnings++
        addEvent('warning', descTok.line, ['secret_exposed'])
      }
      continue
    }

    const headTok = peek()
    if (!headTok || headTok.kind !== 'name' || !topKeywords.has(headTok.value)) {
      counts.invalid++
      addEvent('error', (headTok || { line: 1 }).line, ['invalid_syntax'])
      if (isPunct(headTok, '{')) skipBalanced('{', '}')
      else if (isPunct(headTok, '(')) skipBalanced('(', ')')
      else next()
      continue
    }

    next()
    let isExtend = false
    let kindTok = headTok
    if (headTok.value === 'extend') {
      isExtend = true
      const nextKw = peek()
      if (!nextKw || nextKw.kind !== 'name' || !topKeywords.has(nextKw.value) || nextKw.value === 'extend' || nextKw.value === 'directive') {
        counts.invalid++
        addEvent('error', headTok.line, ['invalid_syntax'])
        continue
      }
      kindTok = next()
    }

    const defIndex = ++counts.definitionsChecked
    if (counts.definitionsChecked + counts.fieldsChecked > maxItems) {
      throw new Error('GraphQL schema exceeds 5,000 definitions and fields.')
    }

    const kind = kindTok.value
    const defLine = headTok.line

    if (kind === 'schema') {
      hasSchemaBlock = true
      const dirs = parseDirectives(defIndex)
      for (const d of dirs) {
        if (d.missingDepReason) {
          counts.schemaHygiene++
          counts.warnings++
          addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
        }
      }
      if (isPunct(peek(), '{')) {
        const openTok = next()
        if (isPunct(peek(), '}')) {
          counts.invalid++
          addEvent('error', openTok.line, ['invalid_syntax'], defIndex)
          next()
        } else {
          while (pos < tokens.length && !isPunct(peek(), '}')) {
            const opTok = peek()
            if (!opTok || opTok.kind !== 'name' || !['query', 'mutation', 'subscription'].includes(opTok.value)) {
              counts.invalid++
              addEvent('error', (opTok || openTok).line, ['invalid_syntax'], defIndex)
              while (pos < tokens.length && !isPunct(peek(), '}')) next()
              break
            }
            next()
            if (!isPunct(peek(), ':')) {
              counts.invalid++
              addEvent('error', opTok.line, ['invalid_syntax'], defIndex)
              while (pos < tokens.length && !isPunct(peek(), '}')) next()
              break
            }
            next()
            const targetTok = peek()
            if (!targetTok || targetTok.kind !== 'name') {
              counts.invalid++
              addEvent('error', opTok.line, ['invalid_syntax'], defIndex)
              while (pos < tokens.length && !isPunct(peek(), '}')) next()
              break
            }
            next()
            schemaRoots[opTok.value] = targetTok.value
            schemaOpRefs.push({ name: targetTok.value, line: targetTok.line, defIndex })
          }
          if (isPunct(peek(), '}')) next()
          else {
            counts.invalid++
            addEvent('error', openTok.line, ['invalid_syntax'], defIndex)
          }
        }
      } else if (!isExtend) {
        counts.invalid++
        addEvent('error', defLine, ['invalid_syntax'], defIndex)
      }
      continue
    }

    if (kind === 'directive') {
      if (!isPunct(peek(), '@')) {
        counts.invalid++
        addEvent('error', defLine, ['invalid_syntax'], defIndex)
        continue
      }
      next()
      const nameTok = peek()
      if (!nameTok || nameTok.kind !== 'name') {
        counts.invalid++
        addEvent('error', defLine, ['invalid_syntax'], defIndex)
        continue
      }
      next()
      if (definedDirectives.has(nameTok.value)) {
        counts.invalid++
        addEvent('error', nameTok.line, ['duplicate_definition'], defIndex)
      } else {
        definedDirectives.add(nameTok.value)
      }
      const args = parseInputValueList(defIndex)
      for (const arg of args) {
        unionMembersToCheck.push({ name: arg.typeRef.baseName, line: arg.typeRef.line, defIndex })
      }
      if (isName(peek(), 'repeatable')) next()
      if (!isName(peek(), 'on')) {
        counts.invalid++
        addEvent('error', defLine, ['invalid_syntax'], defIndex)
        continue
      }
      next()
      if (isPunct(peek(), '|')) next()
      let locCount = 0
      while (peek() && peek().kind === 'name') {
        next()
        locCount++
        if (isPunct(peek(), '|')) next()
        else break
      }
      if (locCount === 0) {
        counts.invalid++
        addEvent('error', defLine, ['invalid_syntax'], defIndex)
      }
      continue
    }

    const nameTok = peek()
    if (!nameTok || nameTok.kind !== 'name') {
      counts.invalid++
      addEvent('error', defLine, ['invalid_syntax'], defIndex)
      if (isPunct(peek(), '{')) skipBalanced('{', '}')
      continue
    }
    next()
    const defName = nameTok.value

    if (!isExtend) {
      if (definedTypes.has(defName)) {
        counts.invalid++
        addEvent('error', nameTok.line, ['duplicate_definition'], defIndex)
      } else {
        definedTypes.set(defName, { kind, line: defLine, defIndex })
      }
    }

    if (kind === 'scalar') {
      const dirs = parseDirectives(defIndex)
      for (const d of dirs) {
        if (d.missingDepReason) {
          counts.schemaHygiene++
          counts.warnings++
          addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
        }
      }
      if (!isExtend && permissiveScalarNames.has(defName.toLowerCase())) {
        counts.dosRisk++
        counts.warnings++
        addEvent('warning', defLine, ['permissive_custom_scalar'], defIndex)
      }
      continue
    }

    if (kind === 'type' || kind === 'interface') {
      const impls = []
      if (isName(peek(), 'implements')) {
        next()
        if (isPunct(peek(), '&')) next()
        while (peek() && peek().kind === 'name') {
          const ifaceTok = next()
          impls.push({ name: ifaceTok.value, line: ifaceTok.line, defIndex })
          implementsToCheck.push({ name: ifaceTok.value, line: ifaceTok.line, defIndex })
          if (isPunct(peek(), '&')) next()
          else break
        }
        if (impls.length === 0) {
          counts.invalid++
          addEvent('error', defLine, ['invalid_syntax'], defIndex)
        }
      }
      const dirs = parseDirectives(defIndex)
      for (const d of dirs) {
        if (d.missingDepReason) {
          counts.schemaHygiene++
          counts.warnings++
          addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
        }
      }
      const block = parseFieldBlock(defIndex, false)
      if (!isExtend && !block.present && dirs.length === 0) {
        counts.invalid++
        addEvent('error', defLine, ['invalid_syntax'], defIndex)
      }
      objectDefs.push({ name: defName, kind, line: defLine, defIndex, isExtend, dirs, fields: block.fields })
      continue
    }

    if (kind === 'input') {
      const dirs = parseDirectives(defIndex)
      for (const d of dirs) {
        if (d.missingDepReason) {
          counts.schemaHygiene++
          counts.warnings++
          addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
        }
      }
      const block = parseFieldBlock(defIndex, true)
      if (!isExtend && !block.present && dirs.length === 0) {
        counts.invalid++
        addEvent('error', defLine, ['invalid_syntax'], defIndex)
      }
      inputDefs.push({ name: defName, line: defLine, defIndex, dirs, fields: block.fields })
      continue
    }

    if (kind === 'enum') {
      const dirs = parseDirectives(defIndex)
      for (const d of dirs) {
        if (d.missingDepReason) {
          counts.schemaHygiene++
          counts.warnings++
          addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
        }
      }
      let enumCount = 0
      if (isPunct(peek(), '{')) {
        const openTok = next()
        if (isPunct(peek(), '}')) {
          next()
          counts.invalid++
          addEvent('error', openTok.line, ['empty_enum_or_union'], defIndex)
        } else {
          while (pos < tokens.length && !isPunct(peek(), '}')) {
            if (peek().kind === 'string') {
              const descTok = next()
              if (hasSecretInText(descTok.value)) {
                counts.secretExposed++
                counts.warnings++
                addEvent('warning', descTok.line, ['secret_exposed'], defIndex)
              }
            }
            const valTok = peek()
            if (!valTok || valTok.kind !== 'name') {
              counts.invalid++
              addEvent('error', (valTok || openTok).line, ['invalid_syntax'], defIndex)
              while (pos < tokens.length && !isPunct(peek(), '}')) next()
              break
            }
            next()
            enumCount++
            const vDirs = parseDirectives(defIndex)
            for (const d of vDirs) {
              if (d.missingDepReason) {
                counts.schemaHygiene++
                counts.warnings++
                addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
              }
            }
          }
          if (isPunct(peek(), '}')) next()
          else {
            counts.invalid++
            addEvent('error', openTok.line, ['invalid_syntax'], defIndex)
          }
        }
      } else if (!isExtend) {
        counts.invalid++
        addEvent('error', defLine, ['empty_enum_or_union'], defIndex)
      }
      continue
    }

    if (kind === 'union') {
      const dirs = parseDirectives(defIndex)
      for (const d of dirs) {
        if (d.missingDepReason) {
          counts.schemaHygiene++
          counts.warnings++
          addEvent('warning', d.line, ['missing_deprecation_reason'], defIndex)
        }
      }
      if (isPunct(peek(), '=')) {
        next()
        if (isPunct(peek(), '|')) next()
        let members = 0
        while (peek() && peek().kind === 'name') {
          if (
            topKeywords.has(peek().value) &&
            peek(1) &&
            (peek(1).kind === 'name' || isPunct(peek(1), '@') || isPunct(peek(1), '{'))
          ) {
            break
          }
          const mTok = next()
          members++
          unionMembersToCheck.push({ name: mTok.value, line: mTok.line, defIndex })
          if (isPunct(peek(), '|')) next()
          else break
        }
        if (members === 0) {
          counts.invalid++
          addEvent('error', defLine, ['empty_enum_or_union'], defIndex)
        }
      } else if (!isExtend) {
        counts.invalid++
        addEvent('error', defLine, ['empty_enum_or_union'], defIndex)
      }
      continue
    }
  }

  function isKnownType(name) {
    return builtinScalars.has(name) || name.startsWith('__') || definedTypes.has(name)
  }

  for (const ref of [...schemaOpRefs, ...implementsToCheck, ...unionMembersToCheck]) {
    if (!isKnownType(ref.name)) {
      counts.invalid++
      addEvent('error', ref.line, ['unresolved_type'], ref.defIndex)
    }
  }

  const queryTypeName = schemaRoots.query || 'Query'
  const mutationTypeName = schemaRoots.mutation || 'Mutation'
  const subscriptionTypeName = schemaRoots.subscription || 'Subscription'

  const hasQuery = definedTypes.has(queryTypeName)
  const hasMutationOrSub = definedTypes.has(mutationTypeName) || definedTypes.has(subscriptionTypeName) || Boolean(schemaRoots.mutation) || Boolean(schemaRoots.subscription)
  if ((hasMutationOrSub || hasSchemaBlock) && !hasQuery) {
    counts.invalid++
    addEvent('error', 1, ['missing_root_query'])
  }

  // Check if the schema uses any auth directives anywhere on root operations
  let schemaUsesAuthDirectives = false
  for (const def of objectDefs) {
    const isRootOp = def.name === queryTypeName || def.name === mutationTypeName || def.name === subscriptionTypeName
    if (!isRootOp) continue
    if (def.dirs.some(d => authDirectiveNames.has(d.name.toLowerCase()))) {
      schemaUsesAuthDirectives = true
      break
    }
    for (const f of def.fields) {
      if (f.dirs.some(d => authDirectiveNames.has(d.name.toLowerCase()))) {
        schemaUsesAuthDirectives = true
        break
      }
    }
    if (schemaUsesAuthDirectives) break
  }

  // Input type checks (unresolved types + permissive custom scalars)
  for (const inp of inputDefs) {
    for (const f of inp.fields) {
      if (!isKnownType(f.typeRef.baseName)) {
        counts.invalid++
        addEvent('error', f.typeRef.line, ['unresolved_type'], inp.defIndex)
      }
      const warnFlags = []
      if (permissiveScalarNames.has(f.typeRef.baseName.toLowerCase())) {
        warnFlags.push('permissive_custom_scalar')
        counts.dosRisk++
      }
      for (const d of f.dirs) {
        if (d.missingDepReason) {
          warnFlags.push('missing_deprecation_reason')
          counts.schemaHygiene++
        }
      }
      if (warnFlags.length) {
        counts.warnings++
        addEvent('warning', f.line, warnFlags, inp.defIndex)
      } else if (isKnownType(f.typeRef.baseName)) {
        counts.valid++
      }
    }
  }

  // Build unbounded object list adjacency graph for cycle detection
  const unboundedGraph = new Map()
  const unboundedCandidates = []

  for (const def of objectDefs) {
    const isQuery = def.name === queryTypeName
    const isMutation = def.name === mutationTypeName
    const isSubscription = def.name === subscriptionTypeName
    const isRootOp = isQuery || isMutation || isSubscription
    const defHasAuth = def.dirs.some(d => authDirectiveNames.has(d.name.toLowerCase()))
    const defHasPublic = def.dirs.some(d => publicDirectiveNames.has(d.name.toLowerCase()))

    for (const f of def.fields) {
      if (isRootOp) counts.operationsChecked++

      let hasTypeError = false
      if (!isKnownType(f.typeRef.baseName)) {
        counts.invalid++
        addEvent('error', f.typeRef.line, ['unresolved_type'], def.defIndex)
        hasTypeError = true
      }
      for (const arg of f.args) {
        if (!isKnownType(arg.typeRef.baseName)) {
          counts.invalid++
          addEvent('error', arg.typeRef.line, ['unresolved_type'], def.defIndex)
          hasTypeError = true
        }
      }

      const warnFlags = []
      const fieldHasAuth = defHasAuth || f.dirs.some(d => authDirectiveNames.has(d.name.toLowerCase()))
      const fieldHasPublic = defHasPublic || f.dirs.some(d => publicDirectiveNames.has(d.name.toLowerCase()))

      // Auth exposure on root operations
      let flaggedAuth = false
      if (isMutation && !fieldHasAuth && !fieldHasPublic) {
        const lowerName = f.name.toLowerCase().replace(/_/g, '')
        if (!publicAuthMutationNames.has(lowerName)) {
          if (schemaUsesAuthDirectives || sensitiveMutationRe.test(f.name)) {
            warnFlags.push('unauthenticated_mutation')
            flaggedAuth = true
          }
        }
      } else if (isQuery && !fieldHasAuth && !fieldHasPublic && sensitiveQueryRe.test(f.name)) {
        warnFlags.push('sensitive_query_exposed')
        flaggedAuth = true
      }
      if (flaggedAuth) counts.authExposure++

      // Sensitive credential / PII output fields on object/interface types
      if (!isRootOp) {
        const normalizedField = f.name.toLowerCase().replace(/_/g, '')
        if (sensitiveOutputFieldNames.has(normalizedField)) {
          warnFlags.push('sensitive_field_exposed')
          counts.sensitiveFieldExposure++
        }
      }

      // DoS & unbounded list detection
      let flaggedDos = false
      if (f.args.some(arg => permissiveScalarNames.has(arg.typeRef.baseName.toLowerCase()))) {
        warnFlags.push('permissive_custom_scalar')
        flaggedDos = true
      }

      const targetDef = definedTypes.get(f.typeRef.baseName)
      const isCompositeTarget = targetDef && (targetDef.kind === 'type' || targetDef.kind === 'interface' || targetDef.kind === 'union')
      const hasPaginationArg = f.args.some(arg => paginationArgNames.has(arg.name.toLowerCase()))
      const hasComplexityDir = f.dirs.some(d => complexityDirectiveNames.has(d.name.toLowerCase()))
      const isParentConnection = /(?:Connection|Page|Paginator)$/.test(def.name)
      const isConnectionType = /(?:Connection|Edge|Page|Paginator)$/.test(f.typeRef.baseName)

      let isUnboundedObjectList = false
      if (f.typeRef.isList && isCompositeTarget && !hasPaginationArg && !hasComplexityDir && !isConnectionType && !isParentConnection) {
        isUnboundedObjectList = true
        if (!unboundedGraph.has(def.name)) unboundedGraph.set(def.name, new Set())
        unboundedGraph.get(def.name).add(f.typeRef.baseName)
      }

      // Hygiene checks
      let flaggedHygiene = false
      for (const d of f.dirs) {
        if (d.missingDepReason) {
          warnFlags.push('missing_deprecation_reason')
          flaggedHygiene = true
        }
      }
      if ((isMutation && f.args.length > 4) || ((isQuery || isSubscription) && f.args.length > 5)) {
        warnFlags.push('excessive_inline_args')
        flaggedHygiene = true
      }
      if (flaggedHygiene) counts.schemaHygiene++

      if (isUnboundedObjectList) {
        unboundedCandidates.push({
          parentName: def.name,
          targetName: f.typeRef.baseName,
          line: f.line,
          defIndex: def.defIndex,
          warnFlags,
          flaggedDos,
          hasTypeError
        })
      } else {
        if (flaggedDos) counts.dosRisk++
        if (warnFlags.length) {
          counts.warnings++
          addEvent('warning', f.line, warnFlags, def.defIndex)
        } else if (!hasTypeError) {
          counts.valid++
        }
      }
    }
  }

  function canReach(startNode, targetNode) {
    const visited = new Set()
    const stack = [startNode]
    while (stack.length > 0) {
      const cur = stack.pop()
      const neighbors = unboundedGraph.get(cur)
      if (!neighbors) continue
      for (const nxt of neighbors) {
        if (nxt === targetNode) return true
        if (!visited.has(nxt)) {
          visited.add(nxt)
          stack.push(nxt)
        }
      }
    }
    return false
  }

  for (const cand of unboundedCandidates) {
    const isCyclic = cand.targetName === cand.parentName || canReach(cand.targetName, cand.parentName)
    cand.warnFlags.push(isCyclic ? 'cyclic_unbounded_list' : 'unbounded_list_field')
    counts.dosRisk++
    counts.warnings++
    addEvent('warning', cand.line, cand.warnFlags, cand.defIndex)
  }

  const allEvents = [...errorEvents, ...warningEvents]
  return {
    counts,
    events: allEvents.slice(0, maxEvents),
    truncated: allEvents.length > maxEvents
  }
}
