// SPDX-License-Identifier: MIT
// Local systemd unit (.service/.socket/.timer) security & hygiene checker.
// Parses exported systemd unit configuration text in memory and returns redacted
// counts, 1-based line numbers, optional section indices, and enum flags
// without echoing unit names, descriptions, users, paths, commands, env vars, or secrets.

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
const inlineCredRe = /(?:^|[\s;|&,?])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|client_?secret|token)\s*=\s*(['"]?)([^\s'",;|&]{4,})\1/gi
const sensitiveEnvNameRe = /(?:^|[_-])(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|secret_?key|auth_?token|client_?secret|signing_?key|encryption_?key|token|credential|dsn)(?:[_-]|$)/i
const nonSecretKeySuffixRe = /_(?:file|path|dir|ttl|expiry|timeout|enabled|header|name)$/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example(?:[_-][a-z0-9_-]*)?|sample(?:[_-][a-z0-9_-]*)?|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$\([^)]{1,128}\)|\$[A-Za-z_][A-Za-z0-9_]*|%[a-zA-Z%]|\{\{[^}]{1,64}\}\}?)$/i

const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}(?:\/(?:\s|$|[;&|'"])|~(?:\/|\s|$|['"])|\*|\.\.?\/?)/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i

const knownSections = new Set([
  'unit',
  'service',
  'socket',
  'timer',
  'mount',
  'automount',
  'swap',
  'path',
  'slice',
  'scope',
  'install'
])

const boolDirectives = new Set([
  'nonewprivileges',
  'privatetmp',
  'privatedevices',
  'privateusers',
  'privatenetwork',
  'protectkerneltunables',
  'protectkernelmodules',
  'protectkernellogs',
  'protectcontrolgroups',
  'protectclock',
  'protecthostname',
  'lockpersonality',
  'memorydenywriteexecute',
  'restrictrealtime',
  'restrictsuidsgid',
  'dynamicuser',
  'removeipc',
  'permissionsstartonly',
  'rootdirectorystartonly',
  'remainafterexit',
  'nonblocking',
  'accept'
])

const validServiceTypes = new Set([
  'simple',
  'exec',
  'forking',
  'oneshot',
  'dbus',
  'notify',
  'notify-reload',
  'idle'
])

const validRestartPolicies = new Set([
  'no',
  'on-success',
  'on-failure',
  'on-abnormal',
  'on-watchdog',
  'on-abort',
  'always'
])

const validProtectSystem = new Set(['yes', 'no', 'true', 'false', '1', '0', 'on', 'off', 'full', 'strict'])
const validProtectHome = new Set(['yes', 'no', 'true', 'false', '1', '0', 'on', 'off', 'read-only', 'tmpfs'])

const execDirectives = new Set([
  'execstart',
  'execstartpre',
  'execstartpost',
  'execreload',
  'execstop',
  'execstoppost',
  'execcondition'
])

const kernelProtectionDirectives = new Set([
  'protectkerneltunables',
  'protectkernelmodules',
  'protectkernellogs',
  'protectcontrolgroups',
  'privatedevices',
  'protectclock',
  'protecthostname',
  'lockpersonality',
  'memorydenywriteexecute',
  'restrictrealtime',
  'restrictsuidsgid'
])

const dangerousCapabilities = new Set([
  'CAP_SYS_ADMIN',
  'CAP_NET_ADMIN',
  'CAP_SYS_PTRACE',
  'CAP_SYS_MODULE',
  'CAP_SYS_RAWIO',
  'CAP_DAC_OVERRIDE',
  'CAP_DAC_READ_SEARCH',
  'CAP_SETUID',
  'CAP_SETGID',
  'CAP_CHOWN',
  'CAP_FOWNER',
  'CAP_MKNOD',
  'CAP_LINUX_IMMUTABLE',
  'CAP_BPF',
  'CAP_ALL'
])

const sensitiveWriteRoots = [
  '/',
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/boot',
  '/root',
  '/var/run/docker.sock',
  '/run/docker.sock'
]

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

function parseBool(value) {
  const v = stripQuotes(value).toLowerCase()
  if (v === 'yes' || v === 'true' || v === '1' || v === 'on') return true
  if (v === 'no' || v === 'false' || v === '0' || v === 'off') return false
  return null
}

function parseOctalMode(value) {
  const v = stripQuotes(value)
  if (!/^[0-7]{3,4}$/.test(v)) return null
  return Number.parseInt(v, 8)
}

function parseExecTokens(value) {
  const tokens = []
  let cur = ''
  let quote = null
  let escaped = false
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]
    if (escaped) {
      cur += ch
      escaped = false
      continue
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true
      continue
    }
    if (quote) {
      if (ch === quote) quote = null
      else cur += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur)
        cur = ''
      }
      continue
    }
    cur += ch
  }
  if (cur) tokens.push(cur)
  return tokens
}

function hasEnvironmentSecret(value) {
  const items = parseExecTokens(value)
  for (const item of items) {
    const eq = item.indexOf('=')
    if (eq <= 0) {
      if (providerKeyRe.test(item) || pemKeyRe.test(item) || jwtRe.test(item)) return true
      continue
    }
    const key = item.slice(0, eq).trim()
    const val = item.slice(eq + 1).trim()
    if (!val || isPlaceholder(val)) continue
    if (sensitiveEnvNameRe.test(key) && !nonSecretKeySuffixRe.test(key)) return true
    if (hasSecretInText(val)) return true
  }
  return false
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

function stripExecPrefixes(cmd) {
  let s = cmd
  while (s.length > 0 && (s[0] === '-' || s[0] === '@' || s[0] === ':' || s[0] === '+' || s[0] === '!')) {
    s = s.slice(1)
  }
  return s
}

function hasPrivilegedExecPrefix(cmd) {
  for (const ch of cmd) {
    if (ch === '+' || ch === '!') return true
    if (ch !== '-' && ch !== '@' && ch !== ':') break
  }
  return false
}

function isSensitiveWritePath(pathStr) {
  const clean = stripQuotes(pathStr).replace(/^-+/, '').replace(/\/+$/, '') || '/'
  return sensitiveWriteRoots.includes(clean)
}

function parseDurationSeconds(value) {
  const v = stripQuotes(value).toLowerCase()
  if (v === 'infinity') return Infinity
  if (/^\d+$/.test(v)) return Number(v)
  const m = /^(\d+)(us|ms|s|sec|second|seconds|m|min|minute|minutes|h|hr|hour|hours|d|day|days)$/.exec(v)
  if (!m) return null
  const num = Number(m[1])
  const unit = m[2]
  if (unit === 'us') return num / 1e6
  if (unit === 'ms') return num / 1000
  if (unit.startsWith('s')) return num
  if (unit.startsWith('m')) return num * 60
  if (unit.startsWith('h')) return num * 3600
  return num * 86400
}

function tokenizeUnitLines(raw) {
  const normalized = raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
  const lines = normalized.split('\n')
  if (lines.length > maxLines) throw new Error('Systemd unit exceeds line limit.')

  const entries = []
  let i = 0
  while (i < lines.length) {
    const startLine = i + 1
    const trimmed = lines[i].trim()
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      i++
      continue
    }

    let combined = lines[i].trimEnd()
    while (combined.endsWith('\\') && !combined.endsWith('\\\\') && i + 1 < lines.length) {
      combined = combined.slice(0, -1) + ' ' + lines[i + 1].trim()
      i++
    }
    entries.push({line: startLine, text: combined.trim()})
    i++
  }
  return {lineCount: lines.length, entries}
}

export function checkSystemd(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Expected an object with unit.')
  }
  const {unit} = input
  if (typeof unit !== 'string' || !unit.trim()) {
    throw new Error('Systemd unit must be a nonempty string.')
  }
  if (bytes(unit) > maxBytes || invalidChars.test(unit)) {
    throw new Error('Systemd unit must be valid UTF-8 up to 512 KiB.')
  }

  const {lineCount, entries} = tokenizeUnitLines(unit)

  const counts = {
    linesChecked: lineCount,
    sectionsChecked: 0,
    directivesChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    privilegeExposure: 0,
    sandboxWeakness: 0,
    networkOrCapabilityExposure: 0,
    secretExposed: 0,
    riskyCommand: 0,
    unitHygiene: 0
  }

  const errorEvents = []
  const warningEvents = []
  const addEvent = (kind, line, flags, sectionIndex) => {
    const ev = {kind, line, ...(sectionIndex ? {sectionIndex} : {}), flags}
    if (kind === 'error') errorEvents.push(ev)
    else warningEvents.push(ev)
  }

  let currentSection = null
  let currentSectionIndex = 0
  const serviceBlocks = []

  const getOrCreateService = () => {
    if (!currentSection || currentSection.type !== 'service') return null
    return currentSection
  }

  for (const entry of entries) {
    const {line, text} = entry

    if (text.startsWith('[')) {
      if (!text.endsWith(']') || text.length < 3) {
        counts.invalid++
        addEvent('error', line, ['invalid_syntax'], currentSectionIndex || undefined)
        continue
      }
      const secName = text.slice(1, -1).trim()
      const secLower = secName.toLowerCase()
      if (!secName || /[\s\[\]]/.test(secName) || (!knownSections.has(secLower) && !secLower.startsWith('x-'))) {
        counts.invalid++
        addEvent('error', line, ['invalid_syntax'], currentSectionIndex || undefined)
        continue
      }
      counts.sectionsChecked++
      currentSectionIndex = counts.sectionsChecked
      currentSection = {
        type: secLower,
        index: currentSectionIndex,
        line,
        hasExecStart: false,
        user: null,
        dynamicUser: false,
        noNewPrivileges: null,
        protectSystem: null,
        protectHome: null,
        privateTmp: null,
        typeValue: null,
        restartPolicy: null,
        restartSec: null,
        restrictNamespaces: null
      }
      if (secLower === 'service') serviceBlocks.push(currentSection)
      counts.valid++
      continue
    }

    if (!currentSection) {
      counts.invalid++
      addEvent('error', line, ['directive_before_section'])
      continue
    }

    const eqIdx = text.indexOf('=')
    if (eqIdx <= 0) {
      counts.invalid++
      addEvent('error', line, ['invalid_syntax'], currentSectionIndex)
      continue
    }

    const rawKey = text.slice(0, eqIdx).trim()
    const rawVal = text.slice(eqIdx + 1).trim()
    if (!/^[A-Za-z][A-Za-z0-9-]*$/.test(rawKey)) {
      counts.invalid++
      addEvent('error', line, ['invalid_syntax'], currentSectionIndex)
      continue
    }

    counts.directivesChecked++
    if (counts.directivesChecked > maxDirectives) {
      throw new Error('Systemd unit exceeds directive limit.')
    }

    const key = rawKey.toLowerCase()
    const valLower = stripQuotes(rawVal).toLowerCase()
    const svc = getOrCreateService()

    // Value validation
    if (rawVal !== '') {
      if (boolDirectives.has(key) && parseBool(rawVal) === null) {
        counts.invalid++
        addEvent('error', line, ['invalid_directive_value'], currentSectionIndex)
        continue
      }
      if ((key === 'socketmode' || key === 'directorymode' || key === 'umask') && parseOctalMode(rawVal) === null) {
        counts.invalid++
        addEvent('error', line, ['invalid_directive_value'], currentSectionIndex)
        continue
      }
      if (svc && key === 'type' && !validServiceTypes.has(valLower)) {
        counts.invalid++
        addEvent('error', line, ['invalid_directive_value'], currentSectionIndex)
        continue
      }
      if (svc && key === 'restart' && !validRestartPolicies.has(valLower)) {
        counts.invalid++
        addEvent('error', line, ['invalid_directive_value'], currentSectionIndex)
        continue
      }
      if (svc && key === 'protectsystem' && !validProtectSystem.has(valLower)) {
        counts.invalid++
        addEvent('error', line, ['invalid_directive_value'], currentSectionIndex)
        continue
      }
      if (svc && key === 'protecthome' && !validProtectHome.has(valLower)) {
        counts.invalid++
        addEvent('error', line, ['invalid_directive_value'], currentSectionIndex)
        continue
      }
    }

    const warnFlags = []

    // Track service state
    if (svc) {
      if (key === 'user') svc.user = rawVal !== '' ? valLower : null
      else if (key === 'dynamicuser') svc.dynamicUser = parseBool(rawVal) === true
      else if (key === 'nonewprivileges') svc.noNewPrivileges = parseBool(rawVal)
      else if (key === 'protectsystem') svc.protectSystem = rawVal !== '' ? valLower : null
      else if (key === 'protecthome') svc.protectHome = rawVal !== '' ? valLower : null
      else if (key === 'privatetmp') svc.privateTmp = parseBool(rawVal)
      else if (key === 'type') svc.typeValue = rawVal !== '' ? valLower : null
      else if (key === 'restart') svc.restartPolicy = rawVal !== '' ? valLower : null
      else if (key === 'restartsec') svc.restartSec = rawVal !== '' ? parseDurationSeconds(rawVal) : null
      else if (key === 'restrictnamespaces') svc.restrictNamespaces = rawVal !== '' ? valLower : null
      else if (key === 'execstart' && rawVal !== '') svc.hasExecStart = true
    }

    // Privilege exposure
    let flaggedPriv = false
    if ((key === 'user' || key === 'group') && (valLower === 'root' || valLower === '0')) {
      warnFlags.push('root_user')
      flaggedPriv = true
    } else if (key === 'nonewprivileges' && parseBool(rawVal) === false) {
      warnFlags.push('new_privileges_allowed')
      flaggedPriv = true
    } else if (key === 'ambientcapabilities' && rawVal !== '') {
      warnFlags.push('ambient_capabilities')
      flaggedPriv = true
    } else if (execDirectives.has(key) && rawVal !== '') {
      const tokens = parseExecTokens(rawVal)
      if (tokens.length > 0 && hasPrivilegedExecPrefix(tokens[0])) {
        warnFlags.push('privileged_exec_prefix')
        flaggedPriv = true
      }
    }
    if (flaggedPriv) counts.privilegeExposure++

    // Sandbox weaknesses
    let flaggedSandbox = false
    if (key === 'protectsystem' && rawVal !== '' && (parseBool(rawVal) === false || valLower === 'yes' || valLower === 'true')) {
      warnFlags.push('weak_protect_system')
      flaggedSandbox = true
    } else if (key === 'protecthome' && parseBool(rawVal) === false) {
      warnFlags.push('protect_home_disabled')
      flaggedSandbox = true
    } else if (key === 'privatetmp' && parseBool(rawVal) === false) {
      warnFlags.push('private_tmp_disabled')
      flaggedSandbox = true
    } else if (kernelProtectionDirectives.has(key) && parseBool(rawVal) === false) {
      warnFlags.push('kernel_protection_disabled')
      flaggedSandbox = true
    } else if ((key === 'readwritepaths' || key === 'bindpaths') && rawVal !== '') {
      const paths = parseExecTokens(rawVal)
      if (paths.some(isSensitiveWritePath)) {
        warnFlags.push('writable_sensitive_path')
        flaggedSandbox = true
      }
    }
    if (flaggedSandbox) counts.sandboxWeakness++

    // Network & capability exposure
    let flaggedNetCap = false
    if ((key === 'capabilityboundingset' || key === 'ambientcapabilities') && rawVal !== '') {
      const trimmedVal = stripQuotes(rawVal).trim()
      if (!(key === 'capabilityboundingset' && trimmedVal.startsWith('~'))) {
        const caps = trimmedVal.split(/\s+/).filter(Boolean)
        const hasDangerous = caps.some(c => !c.startsWith('~') && dangerousCapabilities.has(c.toUpperCase()))
        if (hasDangerous) {
          warnFlags.push('dangerous_capability')
          flaggedNetCap = true
        }
      }
    } else if (key === 'restrictaddressfamilies' && rawVal !== '') {
      const trimmedVal = stripQuotes(rawVal).trim()
      if (!trimmedVal.startsWith('~')) {
        const fams = trimmedVal.split(/\s+/).filter(Boolean)
        if (fams.some(f => !f.startsWith('~') && f.toUpperCase() === 'AF_PACKET')) {
          warnFlags.push('raw_packet_socket')
          flaggedNetCap = true
        }
      }
    } else if (key === 'restrictnamespaces' && parseBool(rawVal) === false) {
      warnFlags.push('unrestricted_namespaces')
      flaggedNetCap = true
    } else if ((key === 'socketmode' || key === 'directorymode') && rawVal !== '') {
      const mode = parseOctalMode(rawVal)
      if (mode !== null && (mode & 0o002) !== 0) {
        warnFlags.push('permissive_socket_mode')
        flaggedNetCap = true
      }
    } else if ((key === 'listenstream' || key === 'listendatagram') && rawVal !== '') {
      if (/^(?:0\.0\.0\.0:|\[::\]:)/.test(valLower)) {
        warnFlags.push('wildcard_socket_listen')
        flaggedNetCap = true
      }
    }
    if (flaggedNetCap) counts.networkOrCapabilityExposure++

    // Secret exposure
    let flaggedSecret = false
    if (key === 'environment' && rawVal !== '') {
      if (hasEnvironmentSecret(rawVal)) {
        warnFlags.push('secret_exposed')
        flaggedSecret = true
      }
    } else if (rawVal !== '' && hasSecretInText(rawVal)) {
      warnFlags.push('secret_exposed')
      flaggedSecret = true
    }
    if (flaggedSecret) counts.secretExposed++

    // Risky commands
    if (execDirectives.has(key) && rawVal !== '' && hasRiskyCommand(rawVal)) {
      warnFlags.push('risky_command')
      counts.riskyCommand++
    }

    // Unit hygiene
    let flaggedHygiene = false
    if (key === 'permissionsstartonly' && parseBool(rawVal) === true) {
      warnFlags.push('deprecated_permissions_start_only')
      flaggedHygiene = true
    } else if (key === 'umask' && rawVal !== '') {
      const mode = parseOctalMode(rawVal)
      if (mode !== null && (mode & 0o002) === 0) {
        warnFlags.push('permissive_umask')
        flaggedHygiene = true
      }
    } else if (key === 'limitcore' && rawVal !== '') {
      if (valLower === 'infinity' || (/^\d+$/.test(valLower) && Number(valLower) > 0)) {
        warnFlags.push('core_dumps_enabled')
        flaggedHygiene = true
      }
    } else if ((key === 'timeoutstartsec' || key === 'timeoutstopsec') && rawVal !== '') {
      const secs = parseDurationSeconds(rawVal)
      if (secs === Infinity || secs === 0) {
        warnFlags.push('infinite_timeout')
        flaggedHygiene = true
      }
    } else if (key === 'environmentfile' && rawVal !== '') {
      const envPath = stripQuotes(rawVal).replace(/^-+/, '')
      if (envPath.startsWith('/tmp/') || envPath.startsWith('/var/tmp/')) {
        warnFlags.push('untrusted_env_file')
        flaggedHygiene = true
      }
    } else if (key === 'execstart' && rawVal !== '') {
      const tokens = parseExecTokens(rawVal)
      if (tokens.length > 0) {
        const bin = stripExecPrefixes(tokens[0])
        if (bin && !bin.startsWith('/')) {
          warnFlags.push('relative_exec_path')
          flaggedHygiene = true
        }
      }
    }
    if (flaggedHygiene) counts.unitHygiene++

    if (warnFlags.length) {
      counts.warnings++
      addEvent('warning', line, warnFlags, currentSectionIndex)
    } else {
      counts.valid++
    }
  }

  // Section-level checks for [Service] blocks
  for (const svc of serviceBlocks) {
    const secFlags = []
    if (!svc.user && !svc.dynamicUser) {
      secFlags.push('missing_non_root_user')
      counts.privilegeExposure++
    }
    if (!svc.dynamicUser) {
      if (svc.noNewPrivileges === null) {
        secFlags.push('missing_no_new_privileges')
        counts.sandboxWeakness++
      }
      if (svc.protectSystem === null) {
        secFlags.push('weak_protect_system')
        counts.sandboxWeakness++
      }
      if (svc.protectHome === null) {
        secFlags.push('protect_home_disabled')
        counts.sandboxWeakness++
      }
      if (svc.privateTmp === null) {
        secFlags.push('private_tmp_disabled')
        counts.sandboxWeakness++
      }
    }
    if (svc.restartPolicy === 'always' && (svc.restartSec === null || svc.restartSec === 0)) {
      secFlags.push('restart_always_without_delay')
      counts.unitHygiene++
    }
    if (secFlags.length) {
      counts.warnings++
      addEvent('warning', svc.line, secFlags, svc.index)
    }
  }

  if (counts.sectionsChecked === 0 && counts.directivesChecked === 0 && counts.invalid === 0) {
    throw new Error('Systemd unit contains no sections or directives.')
  }

  const allEvents = [...errorEvents, ...warningEvents]
  return {
    counts,
    events: allEvents.slice(0, maxEvents),
    truncated: allEvents.length > maxEvents
  }
}
