// SPDX-License-Identifier: MIT
// Local Nginx configuration hygiene & security checker. Parses exported
// Nginx config text in memory and returns redacted counts, 1-based line
// numbers, and enum flags without echoing server names, paths, upstream
// URLs, header values, ciphers, or secrets.
const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxNodes = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineAuthRe = /^\s*(?:Bearer|Basic|Token)\s+([^\s]{6,})\s*$/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i
const secretVarRe = /^\$(?:[A-Za-z0-9_-]*_)?(?:secret|password|passwd|pwd|api_?key|access_?key|private_?key|auth_?token|token|signing_?key|encryption_?key)$/i
const weakProtocolSet = new Set(['sslv2', 'sslv3', 'tlsv1', 'tlsv1.0', 'tlsv1.1'])
const weakCipherTokenRe = /(?:^|[-_+])(?:rc4|des|3des|md5|null|enull|anull|export|exp)(?:$|[-_+])/i
const sensitivePathRe = /(?:^|\/|\\.)(?:\.git|\.env|\.svn|\.hg|\.htaccess|\.htpasswd|server-status|nginx_status|phpinfo|actuator)(?:$|\/|\b)|^\/(?:status|metrics|admin|wp-admin)(?:$|\/)/i
const nonRedirectDirectiveSet = new Set(['proxy_pass', 'fastcgi_pass', 'uwsgi_pass', 'scgi_pass', 'grpc_pass', 'root', 'alias', 'try_files'])

function isPlaceholder(value) {
  const s = String(value || '').trim()
  return !s || placeholderRe.test(s)
}

function hasSecretValue(value) {
  const s = String(value || '').trim()
  if (!s || isPlaceholder(s) || s.startsWith('$')) return false
  if (providerKeyRe.test(s)) return true

  credUriRe.lastIndex = 0
  let m
  while ((m = credUriRe.exec(s)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  const authMatch = s.match(inlineAuthRe)
  if (authMatch && !isPlaceholder(authMatch[1])) return true

  return false
}

function tokenize(text) {
  const tokens = []
  let line = 1
  let i = 0
  let atBoundary = true

  while (i < text.length) {
    const ch = text[i]

    if (ch === '\r') {
      if (text[i + 1] === '\n') i++
      line++
      i++
      atBoundary = true
      continue
    }
    if (ch === '\n') {
      line++
      i++
      atBoundary = true
      continue
    }
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      i++
      atBoundary = true
      continue
    }
    if (ch === '#' && atBoundary) {
      while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++
      atBoundary = true
      continue
    }
    if (ch === '{' || ch === '}' || ch === ';') {
      tokens.push({ type: ch, line })
      i++
      atBoundary = true
      continue
    }
    if (ch === '"' || ch === "'") {
      const quote = ch
      const startLine = line
      i++
      let value = ''
      let closed = false
      while (i < text.length) {
        const c = text[i]
        if (c === '\\' && i + 1 < text.length) {
          const next = text[i + 1]
          if (next === '\r') {
            if (text[i + 2] === '\n') i++
            line++
            value += '\n'
            i += 2
            continue
          }
          if (next === '\n') {
            line++
            value += '\n'
            i += 2
            continue
          }
          if (next === 'n') value += '\n'
          else if (next === 'r') value += '\r'
          else if (next === 't') value += '\t'
          else if (next === quote || next === '\\') value += next
          else value += '\\' + next
          i += 2
          continue
        }
        if (c === quote) {
          closed = true
          i++
          break
        }
        if (c === '\r') {
          if (text[i + 1] === '\n') i++
          line++
          value += '\n'
          i++
          continue
        }
        if (c === '\n') line++
        value += c
        i++
      }
      if (!closed) {
        throw Error('Unclosed quoted string in Nginx config.')
      }
      tokens.push({ type: 'WORD', value, quoted: true, line: startLine })
      atBoundary = false
      continue
    }

    const startLine = line
    let value = ''
    while (i < text.length) {
      const c = text[i]
      if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === '\f' || c === '\v' || c === '{' || c === '}' || c === ';') {
        break
      }
      value += c
      i++
    }
    tokens.push({ type: 'WORD', value, quoted: false, line: startLine })
    atBoundary = false
  }

  return { tokens, linesChecked: line }
}

function parseAst(tokens) {
  const root = { kind: 'block', name: 'root', args: [], line: 1, children: [] }
  const stack = [root]
  let words = []
  let wordLine = 0
  let nodeCount = 0

  for (const tok of tokens) {
    if (tok.type === 'WORD') {
      if (!words.length) wordLine = tok.line
      words.push(tok.value)
      continue
    }

    if (tok.type === ';') {
      if (!words.length) continue
      nodeCount++
      if (nodeCount > maxNodes) throw Error('Supply at most 5,000 Nginx directives and blocks.')
      stack[stack.length - 1].children.push({
        kind: 'directive',
        name: words[0].toLowerCase(),
        args: words.slice(1),
        line: wordLine
      })
      words = []
      wordLine = 0
      continue
    }

    if (tok.type === '{') {
      if (!words.length) throw Error('Block missing directive name in Nginx config.')
      nodeCount++
      if (nodeCount > maxNodes) throw Error('Supply at most 5,000 Nginx directives and blocks.')
      const block = {
        kind: 'block',
        name: words[0].toLowerCase(),
        args: words.slice(1),
        line: wordLine,
        children: []
      }
      stack[stack.length - 1].children.push(block)
      stack.push(block)
      words = []
      wordLine = 0
      continue
    }

    if (tok.type === '}') {
      if (words.length) throw Error('Missing semicolon before closing brace in Nginx config.')
      if (stack.length === 1) throw Error('Unexpected closing brace in Nginx config.')
      stack.pop()
    }
  }

  if (words.length) throw Error('Missing semicolon at end of Nginx config.')
  if (stack.length !== 1) throw Error('Unclosed block brace in Nginx config.')
  if (nodeCount === 0) throw Error('Supply at least one Nginx directive or block.')

  return { root, nodeCount }
}

function isLocalHost(host) {
  const h = host.toLowerCase()
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1'
}

function isListenPort80NonLocal(args) {
  if (!args.length) return { isPort80: false, isSsl: false }
  const first = args[0]
  const rest = args.slice(1).map(a => a.toLowerCase())
  const isSsl = rest.includes('ssl')
  if (first.startsWith('unix:')) return { isPort80: false, isSsl }

  let host = ''
  let port = ''
  if (first.startsWith('[')) {
    const endBracket = first.indexOf(']')
    if (endBracket !== -1) {
      host = first.slice(0, endBracket + 1)
      if (first[endBracket + 1] === ':') port = first.slice(endBracket + 2)
    }
  } else {
    const colon = first.lastIndexOf(':')
    if (colon !== -1) {
      host = first.slice(0, colon)
      port = first.slice(colon + 1)
    } else if (/^\d+$/.test(first)) {
      port = first
    }
  }

  if (host && isLocalHost(host)) return { isPort80: false, isSsl }
  return { isPort80: port === '80', isSsl }
}

function isHttpsRedirectDirective(node) {
  if (node.kind !== 'directive') return false
  if (node.name === 'return' && node.args.length >= 2) {
    const code = node.args[0]
    const target = node.args[1].toLowerCase()
    return (code === '301' || code === '302' || code === '307' || code === '308') && target.startsWith('https://')
  }
  if (node.name === 'rewrite' && node.args.length >= 2) {
    const target = node.args[1].toLowerCase()
    return target.startsWith('https://')
  }
  return false
}

function isRedirectOnlyReturn(node) {
  if (node.kind !== 'directive' || node.name !== 'return' || !node.args.length) return false
  if (node.args[0] === '444') return true
  return isHttpsRedirectDirective(node)
}

function extractLocationTarget(args) {
  if (!args.length) return ''
  if (args.length >= 2 && (args[0] === '=' || args[0] === '~' || args[0] === '~*' || args[0] === '^~')) {
    return args[1]
  }
  return args[0]
}

function isSensitiveLocation(args) {
  const target = extractLocationTarget(args)
  if (!target) return false
  const normalized = target.replace(/\\\./g, '.')
  if (/acme-challenge/i.test(normalized)) return false
  return sensitivePathRe.test(normalized)
}

function locationRestrictsAccess(block) {
  let hasDenyAll = false
  let hasDeny403or404 = false
  let hasInternal = false
  let hasAuthBasic = false
  for (const child of block.children) {
    if (child.kind !== 'directive') continue
    if (child.name === 'deny' && child.args[0]?.toLowerCase() === 'all') hasDenyAll = true
    if (child.name === 'return' && (child.args[0] === '403' || child.args[0] === '404' || child.args[0] === '444')) hasDeny403or404 = true
    if (child.name === 'internal') hasInternal = true
    if (child.name === 'auth_basic' && child.args[0]?.toLowerCase() !== 'off') hasAuthBasic = true
  }
  return hasDenyAll || hasDeny403or404 || hasInternal || hasAuthBasic
}

function isInsecureProxyTarget(target, upstreamNames) {
  const s = target.trim()
  if (!/^http:\/\//i.test(s)) return false
  const rest = s.slice(7)
  if (rest.startsWith('unix:') || rest.startsWith('$')) return false

  let hostPort = rest.split('/')[0]
  const at = hostPort.lastIndexOf('@')
  if (at !== -1) hostPort = hostPort.slice(at + 1)

  let host = hostPort
  if (hostPort.startsWith('[')) {
    const endBracket = hostPort.indexOf(']')
    if (endBracket !== -1) host = hostPort.slice(0, endBracket + 1)
  } else {
    const colon = hostPort.indexOf(':')
    if (colon !== -1) host = hostPort.slice(0, colon)
  }

  if (isLocalHost(host) || upstreamNames.has(host)) return false
  return true
}

function collectAddHeaders(block) {
  const headers = []
  for (const child of block.children) {
    if (child.kind === 'directive' && child.name === 'add_header' && child.args.length >= 2) {
      headers.push({
        name: child.args[0].toLowerCase(),
        value: child.args.slice(1).join(' '),
        line: child.line
      })
    }
  }
  return headers
}

function collectProxySetHeaders(block) {
  const names = new Set()
  let hasAny = false
  let hasInclude = false
  for (const child of block.children) {
    if (child.kind !== 'directive') continue
    if (child.name === 'proxy_set_header' && child.args.length >= 1) {
      hasAny = true
      names.add(child.args[0].toLowerCase())
    } else if (child.name === 'include') {
      hasInclude = true
    }
  }
  return { names, hasAny, hasInclude }
}

function collectUpstreams(block, out) {
  for (const child of block.children) {
    if (child.kind === 'block') {
      if (child.name === 'upstream' && child.args[0]) out.add(child.args[0])
      collectUpstreams(child, out)
    }
  }
}

export function checkNginx({ config } = {}) {
  if (typeof config !== 'string' || !config.trim()) {
    throw Error('Supply nonempty Nginx config text.')
  }
  if (invalidChars.test(config) || bytes(config) > maxBytes) {
    throw Error('Supply valid UTF-8 Nginx config text up to 512 KiB.')
  }

  const normalized = config.replace(/^\uFEFF/, '')
  const lineCount = normalized.split(/\r?\n/).length
  if (lineCount > maxLines) {
    throw Error('Supply at most 20,000 lines.')
  }

  const { tokens } = tokenize(normalized)
  const { root } = parseAst(tokens)

  const upstreamNames = new Set()
  collectUpstreams(root, upstreamNames)

  const counts = {
    linesChecked: lineCount,
    blocksChecked: 0,
    directivesChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    serverTokensOn: 0,
    weakTls: 0,
    missingTlsRedirect: 0,
    autoindexOn: 0,
    missingSecurityHeaders: 0,
    corsWildcard: 0,
    insecureProxy: 0,
    exposedSensitivePath: 0,
    secretExposed: 0,
    unboundedBody: 0,
    proxyHeaderIssue: 0
  }

  const events = []
  let totalEvents = 0

  function pushEvent(kind, line, flags) {
    totalEvents++
    if (kind === 'invalid_entry') counts.invalid++
    else counts.warnings++
    if (events.length < maxEvents) {
      events.push({ kind, line, flags })
    }
  }

  function validateDirective(dir, scope) {
    counts.directivesChecked++

    if (
      (dir.name === 'listen' && dir.args.length < 1) ||
      (dir.name === 'ssl_protocols' && dir.args.length < 1) ||
      (dir.name === 'ssl_ciphers' && dir.args.length < 1) ||
      (dir.name === 'proxy_pass' && dir.args.length < 1) ||
      (dir.name === 'client_max_body_size' && dir.args.length < 1) ||
      (dir.name === 'add_header' && dir.args.length < 2) ||
      (dir.name === 'server_tokens' && (dir.args.length !== 1 || !/^(?:on|off|build)$/i.test(dir.args[0]))) ||
      (dir.name === 'autoindex' && (dir.args.length !== 1 || !/^(?:on|off)$/i.test(dir.args[0])))
    ) {
      pushEvent('invalid_entry', dir.line, ['invalid_directive_args'])
      return
    }

    counts.valid++
    const flags = []

    if (dir.name === 'server_tokens' && /^(?:on|build)$/i.test(dir.args[0])) {
      counts.serverTokensOn++
      flags.push('server_tokens_on')
    }

    if (dir.name === 'ssl_protocols') {
      if (dir.args.some(p => weakProtocolSet.has(p.toLowerCase()))) {
        counts.weakTls++
        flags.push('weak_tls_protocol')
      }
    }

    if (dir.name === 'ssl_ciphers') {
      const cipherTokens = dir.args.join(':').split(/[:\s]+/).filter(Boolean)
      const hasWeak = cipherTokens.some(tok => !tok.startsWith('!') && !tok.startsWith('-') && weakCipherTokenRe.test(tok))
      if (hasWeak) {
        counts.weakTls++
        flags.push('weak_tls_cipher')
      }
    }

    if (dir.name === 'autoindex' && dir.args[0].toLowerCase() === 'on') {
      counts.autoindexOn++
      flags.push('autoindex_on')
    }

    if (dir.name === 'client_max_body_size' && /^0+[bkmgt]?$/i.test(dir.args[0])) {
      counts.unboundedBody++
      flags.push('unbounded_client_body')
    }

    if (dir.name === 'add_header') {
      const headerName = dir.args[0].toLowerCase()
      const headerVal = dir.args.slice(1).join(' ').replace(/\s+always$/i, '').trim()
      if (headerName === 'access-control-allow-origin' && headerVal === '*') {
        counts.corsWildcard++
        flags.push(scope.hasCorsCredsTrue ? 'cors_wildcard_with_credentials' : 'cors_wildcard')
      }
      if (hasSecretValue(headerVal)) {
        counts.secretExposed++
        flags.push('secret_in_config')
      }
    }

    if (dir.name === 'proxy_pass') {
      const target = dir.args[0]
      if (isInsecureProxyTarget(target, upstreamNames)) {
        counts.insecureProxy++
        flags.push('insecure_proxy_pass')
      }
      if (hasSecretValue(target)) {
        counts.secretExposed++
        flags.push('secret_in_config')
      }
    }

    if (dir.name === 'proxy_ssl_verify' && dir.args[0]?.toLowerCase() === 'off') {
      counts.insecureProxy++
      flags.push('proxy_ssl_verify_off')
    }

    if (dir.name === 'proxy_set_header' && dir.args.length >= 2) {
      const hName = dir.args[0].toLowerCase()
      const hVal = dir.args.slice(1).join(' ')
      if ((hName === 'authorization' || hName.includes('key') || hName.includes('secret') || hName.includes('token')) && hasSecretValue(hVal)) {
        counts.secretExposed++
        flags.push('secret_in_config')
      }
    }

    if (dir.name === 'set' && dir.args.length >= 2 && secretVarRe.test(dir.args[0])) {
      const val = dir.args.slice(1).join(' ')
      if (!val.startsWith('$') && !isPlaceholder(val) && val.length >= 6) {
        counts.secretExposed++
        flags.push('secret_in_config')
      }
    }

    if ((dir.name === 'return' || dir.name === 'rewrite') && dir.args.some(hasSecretValue)) {
      counts.secretExposed++
      flags.push('secret_in_config')
    }

    if (flags.length) {
      pushEvent('directive_warning', dir.line, flags)
    }
  }

  function inspectServerBlock(serverBlock, inherited) {
    const serverHeaders = collectAddHeaders(serverBlock)
    const effectiveHeaders = [...inherited.headers, ...serverHeaders]
    const serverLocations = serverBlock.children.filter(c => c.kind === 'block' && c.name === 'location')
    const locationHeaders = serverLocations.flatMap(collectAddHeaders)
    const allHeaderNames = new Set([...effectiveHeaders, ...locationHeaders].map(h => h.name))
    const hasCspFrameAncestors = [...effectiveHeaders, ...locationHeaders].some(
      h => h.name === 'content-security-policy' && /frame-ancestors\b/i.test(h.value)
    )

    let hasPort80 = false
    let hasSsl = false
    let hasServerTokensDirective = false
    let hasNonRedirectDirective = false
    let hasHttpsRedirect = false

    for (const child of serverBlock.children) {
      if (child.kind === 'directive') {
        if (child.name === 'listen') {
          const { isPort80, isSsl: listenSsl } = isListenPort80NonLocal(child.args)
          if (isPort80) hasPort80 = true
          if (listenSsl) hasSsl = true
        } else if (child.name === 'ssl_certificate') {
          hasSsl = true
        } else if (child.name === 'server_tokens') {
          hasServerTokensDirective = true
        }
        if (nonRedirectDirectiveSet.has(child.name)) hasNonRedirectDirective = true
        if (isHttpsRedirectDirective(child)) hasHttpsRedirect = true
      } else if (child.kind === 'block' && child.name === 'location') {
        for (const sub of child.children) {
          if (sub.kind === 'directive') {
            if (nonRedirectDirectiveSet.has(sub.name)) hasNonRedirectDirective = true
            if (isHttpsRedirectDirective(sub)) hasHttpsRedirect = true
          }
        }
      }
    }

    const isRedirectOnly = !hasSsl && !hasNonRedirectDirective && (
      hasHttpsRedirect || serverBlock.children.some(isRedirectOnlyReturn) ||
      serverLocations.some(loc => loc.children.some(isRedirectOnlyReturn))
    )

    const blockFlags = []
    if (!inherited.hasServerTokensOff && !hasServerTokensDirective) {
      counts.serverTokensOn++
      blockFlags.push('missing_server_tokens_off')
    }
    if (hasPort80 && !hasSsl && !hasHttpsRedirect) {
      counts.missingTlsRedirect++
      blockFlags.push('missing_tls_redirect')
    }
    if (!isRedirectOnly) {
      const headerFlags = []
      if (hasSsl && !allHeaderNames.has('strict-transport-security')) headerFlags.push('missing_hsts')
      if (!allHeaderNames.has('x-content-type-options')) headerFlags.push('missing_xcto')
      if (!allHeaderNames.has('x-frame-options') && !hasCspFrameAncestors) headerFlags.push('missing_frame_protection')
      if (headerFlags.length) {
        counts.missingSecurityHeaders++
        blockFlags.push(...headerFlags)
      }
    }

    if (blockFlags.length) {
      pushEvent('block_warning', serverBlock.line, blockFlags)
    }
  }

  function walk(block, inherited) {
    const localHeaders = collectAddHeaders(block)
    const hasCorsCredsTrue = localHeaders.some(
      h => h.name === 'access-control-allow-credentials' && /^true$/i.test(h.value.replace(/\s+always$/i, '').trim())
    )
    const proxySet = collectProxySetHeaders(block)
    const effectiveProxyHeaders = proxySet.hasAny ? proxySet.names : inherited.proxyHeaders
    const effectiveHasInclude = inherited.hasInclude || proxySet.hasInclude
    const hasServerTokensOff = inherited.hasServerTokensOff || block.children.some(
      c => c.kind === 'directive' && c.name === 'server_tokens' && c.args[0]?.toLowerCase() === 'off'
    )

    if (block.name === 'http') {
      const hasExplicitServerTokens = block.children.some(c => c.kind === 'directive' && c.name === 'server_tokens')
      if (!hasExplicitServerTokens) {
        counts.serverTokensOn++
        pushEvent('block_warning', block.line, ['missing_server_tokens_off'])
      }
    } else if (block.name === 'server') {
      inspectServerBlock(block, inherited)
    } else if (block.name === 'location') {
      const locFlags = []
      if (isSensitiveLocation(block.args) && !locationRestrictsAccess(block)) {
        counts.exposedSensitivePath++
        locFlags.push('exposed_sensitive_path')
      }
      const hasProxyPass = block.children.some(c => c.kind === 'directive' && c.name === 'proxy_pass')
      if (hasProxyPass && !effectiveHasInclude) {
        const hasHost = effectiveProxyHeaders.has('host')
        const hasForwarded = effectiveProxyHeaders.has('x-forwarded-for') || effectiveProxyHeaders.has('x-real-ip')
        if (!hasHost || !hasForwarded) {
          counts.proxyHeaderIssue++
          locFlags.push('proxy_missing_forward_headers')
        }
      }
      if (locFlags.length) {
        pushEvent('block_warning', block.line, locFlags)
      }
    }

    const nextInherited = {
      headers: [...inherited.headers, ...localHeaders],
      proxyHeaders: effectiveProxyHeaders,
      hasInclude: effectiveHasInclude,
      hasServerTokensOff,
      hasCorsCredsTrue
    }

    for (const child of block.children) {
      if (child.kind === 'directive') {
        validateDirective(child, nextInherited)
      } else {
        counts.blocksChecked++
        walk(child, nextInherited)
      }
    }
  }

  walk(root, {
    headers: [],
    proxyHeaders: new Set(),
    hasInclude: false,
    hasServerTokensOff: false,
    hasCorsCredsTrue: false
  })

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
