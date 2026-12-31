// SPDX-License-Identifier: MIT
// Local OpenSSH sshd_config / ssh_config hardening & hygiene checker.
// Parses exported OpenSSH configuration text in memory and returns redacted
// counts, 1-based line numbers, optional Host/Match block indices, and enum
// flags without echoing hosts, IPs, usernames, paths, commands, ciphers, or secrets.

const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxDirectives = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const pemKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/
const jwtRe = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/
const authHeaderRe = /\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+([^\s'"]{8,})/i
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|git\+https?|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|[\s;|&,?])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|client_?secret|token)\s*=\s*(['"]?)([^\s'",;|&]{6,})\1/gi
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example(?:[_-][a-z0-9_-]*)?|sample(?:[_-][a-z0-9_-]*)?|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$\([^)]{1,128}\)|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i

const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}(?:\/(?:\s|$|[;&|'"])|~(?:\/|\s|$|['"])|\*|\.\.?\/?)/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i

const strictBoolDirectives = new Set([
  'passwordauthentication',
  'permitemptypasswords',
  'pubkeyauthentication',
  'kbdinteractiveauthentication',
  'challengeresponseauthentication',
  'hostbasedauthentication',
  'rhostsrsaauthentication',
  'ignorerhosts',
  'x11forwarding',
  'forwardx11',
  'forwardx11trusted',
  'allowagentforwarding',
  'permituserenvironment',
  'permituserrc',
  'strictmodes',
  'usepam',
  'useprivilegeseparation',
  'compression'
])

const nonNegIntDirectives = new Set([
  'maxauthtries',
  'maxsessions',
  'clientaliveinterval',
  'clientalivecountmax',
  'serveraliveinterval',
  'serveralivecountmax'
])

const commandDirectives = new Set([
  'proxycommand',
  'localcommand',
  'remotecommand',
  'authorizedkeyscommand',
  'authorizedprincipalscommand'
])

const weakCipherRe = /(?:^|-)(?:cbc|arcfour(?:128|256)?|3des|des|blowfish|cast128)$|^arcfour|^none$/i
const weakMacRe = /^hmac-md5|^hmac-sha1|^umac-64|-96(?:@openssh\.com)?$|^none$/i
const weakKexRe = /sha1|^diffie-hellman-group1-/i
const weakKeyAlgoSet = new Set([
  'ssh-rsa',
  'ssh-dss',
  'ssh-rsa-cert-v01@openssh.com',
  'ssh-dss-cert-v01@openssh.com'
])

function stripQuotes(value) {
  const s = String(value || '').trim()
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1)
  }
  return s
}

function isPlaceholder(value) {
  const inner = stripQuotes(value).trim()
  return !inner || placeholderRe.test(inner)
}

function hasSecretInText(text) {
  if (!text || typeof text !== 'string') return false
  if (providerKeyRe.test(text) || pemKeyRe.test(text) || jwtRe.test(text)) return true

  let m
  authHeaderRe.lastIndex = 0
  if ((m = authHeaderRe.exec(text)) !== null && !isPlaceholder(m[1])) return true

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

function hasRiskyCommand(text) {
  return pipeToShellRe.test(text) || destructiveRmRe.test(text) || insecureChmodRe.test(text)
}

function parseBool(value) {
  const v = value.toLowerCase()
  if (v === 'yes' || v === 'true') return true
  if (v === 'no' || v === 'false') return false
  return null
}

function parseNonNegInt(value) {
  if (!/^\d+$/.test(value)) return null
  const n = Number(value)
  return Number.isSafeInteger(n) ? n : null
}

function parseSshDurationSeconds(value) {
  const s = value.toLowerCase()
  if (/^\d+$/.test(s)) {
    const n = Number(s)
    return Number.isSafeInteger(n) ? n : null
  }
  if (!/^(?:\d+[smhdw])+$/i.test(s)) return null
  const multipliers = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }
  let total = 0
  const re = /(\d+)([smhdw])/g
  let m
  while ((m = re.exec(s)) !== null) {
    total += Number(m[1]) * multipliers[m[2]]
    if (!Number.isSafeInteger(total)) return null
  }
  return total
}

function tokenizeDirectiveLine(rawLine) {
  const tokens = []
  let i = 0
  const n = rawLine.length

  while (i < n && (rawLine[i] === ' ' || rawLine[i] === '\t')) i++
  if (i >= n || rawLine[i] === '#') return { kind: 'comment', tokens: [] }

  // Read keyword up to whitespace or '='
  const kwStart = i
  while (i < n && rawLine[i] !== ' ' && rawLine[i] !== '\t' && rawLine[i] !== '=') i++
  const keyword = rawLine.slice(kwStart, i)
  if (!keyword) return { kind: 'comment', tokens: [] }

  while (i < n && (rawLine[i] === ' ' || rawLine[i] === '\t')) i++
  if (i < n && rawLine[i] === '=') {
    i++
    while (i < n && (rawLine[i] === ' ' || rawLine[i] === '\t')) i++
  }

  const rawRest = rawLine.slice(i)

  while (i < n) {
    while (i < n && (rawLine[i] === ' ' || rawLine[i] === '\t')) i++
    if (i >= n) break
    if (rawLine[i] === '#') break

    if (rawLine[i] === '"') {
      i++
      let val = ''
      let closed = false
      while (i < n) {
        const ch = rawLine[i]
        if (ch === '\\' && i + 1 < n) {
          val += rawLine[i + 1]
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
      if (!closed) return { kind: 'error', flag: 'invalid_syntax', keyword, rawRest }
      tokens.push(val)
    } else {
      const start = i
      while (i < n && rawLine[i] !== ' ' && rawLine[i] !== '\t') i++
      tokens.push(rawLine.slice(start, i))
    }
  }

  return { kind: 'directive', keyword, args: tokens, rawRest }
}

function splitAlgorithmList(args) {
  const raw = args.join(',').trim()
  if (!raw || raw.startsWith('-')) return []
  const cleaned = raw.startsWith('+') || raw.startsWith('^') ? raw.slice(1) : raw
  return cleaned.split(',').map(item => item.trim()).filter(Boolean)
}

export function checkSsh(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Expected an object with a config string.')
  }
  const { config } = input
  if (typeof config !== 'string' || !config.trim()) {
    throw new Error('Supply a nonempty SSH configuration string.')
  }
  if (bytes(config) > maxBytes || invalidChars.test(config)) {
    throw new Error('SSH configuration exceeds 512 KiB or contains invalid characters.')
  }

  const normalized = (config.startsWith('\uFEFF') ? config.slice(1) : config)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
  const rawLines = normalized.split('\n')
  if (rawLines.length > maxLines) {
    throw new Error('SSH configuration exceeds 20,000 lines.')
  }

  const counts = {
    linesChecked: rawLines.length,
    directivesChecked: 0,
    blocksChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    weakAuth: 0,
    weakCrypto: 0,
    forwardingExposure: 0,
    hostVerification: 0,
    secretExposed: 0,
    riskyCommand: 0,
    sessionHygiene: 0
  }

  const errorEvents = []
  const warningEvents = []
  let blockIndex = 0

  function addEvent(kind, line, flags, currentBlockIndex) {
    const uniqueFlags = [...new Set(flags)]
    const entry = {
      kind,
      line,
      ...(currentBlockIndex > 0 ? { blockIndex: currentBlockIndex } : {}),
      flags: uniqueFlags
    }
    if (kind === 'error') errorEvents.push(entry)
    else warningEvents.push(entry)
  }

  for (let idx = 0; idx < rawLines.length; idx++) {
    const lineNum = idx + 1
    const rawLine = rawLines[idx]
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue

    if (pemKeyRe.test(trimmed)) {
      counts.directivesChecked++
      counts.warnings++
      counts.secretExposed++
      addEvent('warning', lineNum, ['secret_exposed'], blockIndex)
      if (counts.directivesChecked > maxDirectives) {
        throw new Error('SSH configuration exceeds 5,000 directives.')
      }
      continue
    }

    const parsed = tokenizeDirectiveLine(rawLine)
    if (parsed.kind === 'comment') continue

    counts.directivesChecked++
    if (counts.directivesChecked > maxDirectives) {
      throw new Error('SSH configuration exceeds 5,000 directives.')
    }

    if (parsed.kind === 'error') {
      counts.invalid++
      addEvent('error', lineNum, [parsed.flag], blockIndex)
      continue
    }

    const key = parsed.keyword.toLowerCase()
    const args = parsed.args
    const rawRest = parsed.rawRest
    const currentBlock = key === 'host' || key === 'match' ? ++blockIndex : blockIndex
    if (key === 'host' || key === 'match') counts.blocksChecked++

    if (args.length === 0) {
      counts.invalid++
      addEvent('error', lineNum, ['missing_directive_args'], currentBlock)
      continue
    }

    const first = args[0]
    const firstLower = first.toLowerCase()
    const errFlags = []
    const warnFlags = []

    // Structural validation
    if (strictBoolDirectives.has(key)) {
      if (parseBool(first) === null) errFlags.push('invalid_directive_args')
    } else if (nonNegIntDirectives.has(key)) {
      if (parseNonNegInt(first) === null) errFlags.push('invalid_directive_args')
    } else if (key === 'port') {
      const port = parseNonNegInt(first)
      if (port === null || port < 1 || port > 65535) errFlags.push('invalid_directive_args')
    } else if (key === 'logingracetime') {
      if (parseSshDurationSeconds(first) === null) errFlags.push('invalid_directive_args')
    } else if (key === 'protocol') {
      if (!/^(?:1|2|1,2|2,1)$/.test(first)) errFlags.push('invalid_directive_args')
    } else if (key === 'permitrootlogin') {
      if (!['yes', 'no', 'prohibit-password', 'without-password', 'forced-commands-only'].includes(firstLower)) {
        errFlags.push('invalid_directive_args')
      }
    } else if (key === 'allowtcpforwarding') {
      if (!['yes', 'no', 'all', 'local', 'remote'].includes(firstLower)) {
        errFlags.push('invalid_directive_args')
      }
    } else if (key === 'allowstreamlocalforwarding') {
      if (!['yes', 'no', 'all', 'local', 'remote'].includes(firstLower)) {
        errFlags.push('invalid_directive_args')
      }
    } else if (key === 'gatewayports') {
      if (!['yes', 'no', 'clientspecified'].includes(firstLower)) {
        errFlags.push('invalid_directive_args')
      }
    } else if (key === 'stricthostkeychecking') {
      if (!['yes', 'no', 'ask', 'accept-new', 'off'].includes(firstLower)) {
        errFlags.push('invalid_directive_args')
      }
    } else if (key === 'permittunnel') {
      if (!['yes', 'no', 'point-to-point', 'ethernet'].includes(firstLower)) {
        errFlags.push('invalid_directive_args')
      }
    }

    if (errFlags.length) {
      counts.invalid++
      addEvent('error', lineNum, errFlags, currentBlock)
      continue
    }

    // Weak authentication
    let flaggedWeakAuth = false
    if (key === 'permitrootlogin' && firstLower === 'yes') {
      warnFlags.push('permit_root_login')
      flaggedWeakAuth = true
    } else if (key === 'passwordauthentication' && parseBool(first) === true) {
      warnFlags.push('password_auth_enabled')
      flaggedWeakAuth = true
    } else if (key === 'permitemptypasswords' && parseBool(first) === true) {
      warnFlags.push('empty_passwords_allowed')
      flaggedWeakAuth = true
    } else if (key === 'pubkeyauthentication' && parseBool(first) === false) {
      warnFlags.push('pubkey_auth_disabled')
      flaggedWeakAuth = true
    } else if ((key === 'kbdinteractiveauthentication' || key === 'challengeresponseauthentication') && parseBool(first) === true) {
      warnFlags.push('interactive_auth_enabled')
      flaggedWeakAuth = true
    } else if (
      ((key === 'hostbasedauthentication' || key === 'rhostsrsaauthentication') && parseBool(first) === true) ||
      (key === 'ignorerhosts' && parseBool(first) === false)
    ) {
      warnFlags.push('hostbased_or_rhosts_auth')
      flaggedWeakAuth = true
    } else if (key === 'authenticationmethods') {
      const hasPasswordOnly = args.some(chain => {
        const parts = chain.toLowerCase().split(',')
        return parts.includes('any') || ((parts.includes('password') || parts.includes('keyboard-interactive')) && !parts.includes('publickey'))
      })
      if (hasPasswordOnly) {
        warnFlags.push('weak_auth_methods')
        flaggedWeakAuth = true
      }
    }
    if (flaggedWeakAuth) counts.weakAuth++

    // Weak protocol & cryptography
    let flaggedWeakCrypto = false
    if (key === 'protocol' && first.split(',').includes('1')) {
      warnFlags.push('legacy_ssh_protocol_v1')
      flaggedWeakCrypto = true
    } else if (key === 'ciphers') {
      if (splitAlgorithmList(args).some(alg => weakCipherRe.test(alg))) {
        warnFlags.push('weak_ssh_cipher')
        flaggedWeakCrypto = true
      }
    } else if (key === 'macs') {
      if (splitAlgorithmList(args).some(alg => weakMacRe.test(alg))) {
        warnFlags.push('weak_ssh_mac')
        flaggedWeakCrypto = true
      }
    } else if (key === 'kexalgorithms') {
      if (splitAlgorithmList(args).some(alg => weakKexRe.test(alg))) {
        warnFlags.push('weak_ssh_kex')
        flaggedWeakCrypto = true
      }
    } else if (
      key === 'hostkeyalgorithms' ||
      key === 'pubkeyacceptedalgorithms' ||
      key === 'pubkeyacceptedkeytypes' ||
      key === 'casignaturealgorithms'
    ) {
      if (splitAlgorithmList(args).some(alg => weakKeyAlgoSet.has(alg.toLowerCase()))) {
        warnFlags.push('weak_ssh_key_algorithm')
        flaggedWeakCrypto = true
      }
    }
    if (flaggedWeakCrypto) counts.weakCrypto++

    // Forwarding & exposure
    let flaggedForwarding = false
    if (key === 'allowtcpforwarding' && (firstLower === 'yes' || firstLower === 'all')) {
      warnFlags.push('tcp_forwarding_enabled')
      flaggedForwarding = true
    } else if ((key === 'allowagentforwarding' || key === 'forwardagent') && parseBool(first) === true) {
      warnFlags.push('agent_forwarding_enabled')
      flaggedForwarding = true
    } else if ((key === 'x11forwarding' || key === 'forwardx11' || key === 'forwardx11trusted') && parseBool(first) === true) {
      warnFlags.push('x11_forwarding_enabled')
      flaggedForwarding = true
    } else if (key === 'gatewayports' && (firstLower === 'yes' || firstLower === 'clientspecified')) {
      warnFlags.push('gateway_ports_open')
      flaggedForwarding = true
    } else if (key === 'permittunnel' && firstLower !== 'no' && firstLower !== 'false') {
      warnFlags.push('tunnel_enabled')
      flaggedForwarding = true
    } else if (key === 'permituserenvironment' && parseBool(first) === true) {
      warnFlags.push('user_environment_enabled')
      flaggedForwarding = true
    } else if (key === 'allowstreamlocalforwarding' && (firstLower === 'yes' || firstLower === 'all')) {
      warnFlags.push('streamlocal_forwarding_enabled')
      flaggedForwarding = true
    }
    if (flaggedForwarding) counts.forwardingExposure++

    // Client host verification
    let flaggedHostVerify = false
    if (key === 'stricthostkeychecking' && (firstLower === 'no' || firstLower === 'off')) {
      warnFlags.push('disabled_host_key_checking')
      flaggedHostVerify = true
    } else if (key === 'userknownhostsfile' && args.some(a => a === '/dev/null' || a.toLowerCase() === 'none')) {
      warnFlags.push('null_known_hosts')
      flaggedHostVerify = true
    }
    if (flaggedHostVerify) counts.hostVerification++

    // Secrets & risky commands
    if (hasSecretInText(rawRest)) {
      warnFlags.push('secret_exposed')
      counts.secretExposed++
    }
    if ((commandDirectives.has(key) || (key === 'match' && /\bexec\b/i.test(rawRest))) && hasRiskyCommand(rawRest)) {
      warnFlags.push('risky_command')
      counts.riskyCommand++
    }

    // Session & server hygiene
    let flaggedSession = false
    if (key === 'maxauthtries' && parseNonNegInt(first) > 4) {
      warnFlags.push('excessive_max_auth_tries')
      flaggedSession = true
    } else if (key === 'logingracetime') {
      const secs = parseSshDurationSeconds(first)
      if (secs === 0 || secs > 120) {
        warnFlags.push('excessive_login_grace_time')
        flaggedSession = true
      }
    } else if (key === 'strictmodes' && parseBool(first) === false) {
      warnFlags.push('strict_modes_disabled')
      flaggedSession = true
    } else if (key === 'useprivilegeseparation' && parseBool(first) === false) {
      warnFlags.push('privsep_disabled')
      flaggedSession = true
    } else if (key === 'loglevel' && firstLower === 'quiet') {
      warnFlags.push('quiet_logging')
      flaggedSession = true
    } else if (key === 'permituserrc' && parseBool(first) === true) {
      warnFlags.push('user_rc_enabled')
      flaggedSession = true
    } else if (key === 'clientalivecountmax' && parseNonNegInt(first) > 3) {
      warnFlags.push('excessive_client_alive_count')
      flaggedSession = true
    }
    if (flaggedSession) counts.sessionHygiene++

    if (warnFlags.length) {
      counts.warnings++
      addEvent('warning', lineNum, warnFlags, currentBlock)
    } else {
      counts.valid++
    }
  }

  if (counts.directivesChecked === 0) {
    throw new Error('SSH configuration contains no directives.')
  }

  const allEvents = [...errorEvents, ...warningEvents]
  return {
    counts,
    events: allEvents.slice(0, maxEvents),
    truncated: allEvents.length > maxEvents
  }
}
