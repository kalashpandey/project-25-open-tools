// SPDX-License-Identifier: MIT
// Local package.json hygiene & supply-chain risk checker. Parses exported
// package.json text in memory and returns redacted counts, section names,
// 1-based entry indices, and enum flags without echoing package names,
// scripts, versions, URLs, or secrets.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxEntries = 5000
const maxEvents = 50

const depSections = [
  'dependencies',
  'devDependencies',
  'peerDependencies',
  'optionalDependencies',
  'overrides',
  'resolutions'
]

const lifecycleInstallHooks = new Set(['preinstall', 'install', 'postinstall'])

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const credUriRe = /\b(?:https?|git\+https?|git\+ssh|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|\s)(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|token)\s*=\s*(['"]?)([^\s'"]{6,})\1/gi
const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}(?:\/(?:\s|$|[;&|])|~(?:\/|\s|$)|\*|\.\.?\/?)/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,64}\}?|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}?\}?)$/i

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

function isLocalhostHttp(url) {
  return /^(?:git\+)?http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:\/|$)/i.test(url)
}

function analyzeSpecifier(spec) {
  const trimmed = spec.trim()
  if (!trimmed) {
    return { invalid: true, flags: ['invalid_specifier'] }
  }

  const flags = []
  let secret = false
  let insecureTransport = false
  let floating = false
  let unpinnedSource = false

  if (hasSecretInText(trimmed)) {
    flags.push('secret_in_specifier')
    secret = true
  }

  if (/^(?:git\+)?http:\/\//i.test(trimmed) && !isLocalhostHttp(trimmed)) {
    flags.push('insecure_transport')
    insecureTransport = true
  } else if (/^git:\/\//i.test(trimmed)) {
    flags.push('insecure_transport')
    insecureTransport = true
  }

  if (/^(?:file|link):/i.test(trimmed)) {
    flags.push('local_file_dependency')
    unpinnedSource = true
  } else if (/^(?:github|gitlab|bitbucket):/i.test(trimmed) || /^(?:git\+https?|git\+ssh|git):\/\//i.test(trimmed) || /\.git(?:#.*)?$/i.test(trimmed)) {
    const hashIdx = trimmed.indexOf('#')
    const ref = hashIdx === -1 ? '' : trimmed.slice(hashIdx + 1).trim()
    if (!/^[0-9a-f]{7,40}$/i.test(ref)) {
      flags.push('unpinned_git_source')
      unpinnedSource = true
    }
  } else if (/^https?:\/\/\S+/i.test(trimmed)) {
    flags.push('unpinned_tarball_url')
    unpinnedSource = true
  } else if (/^workspace:/i.test(trimmed)) {
    // Workspace protocol links local monorepo packages cleanly.
  } else {
    const lower = trimmed.toLowerCase()
    const isTag = lower === '*' || lower === 'x' || lower === 'latest' || lower === 'next' || lower === 'canary' ||
      lower === 'alpha' || lower === 'beta' || lower === 'rc' || lower === 'dev'
    const isUnboundedRange = /^(?:>=|>)\s*\d/.test(trimmed) && !/<(?!=)?\s*\d/.test(trimmed)
    const isWildcardCaretZero = /^\^0\.0\.(?:\d+|x|\*)$/i.test(trimmed) || /^[~^]?0\.x(?:\.x)?$/i.test(trimmed)
    const isWildcardPart = /^(?:\d+\.)?(?:\d+\.)?[x*]$/i.test(trimmed)
    if (isTag || isUnboundedRange || isWildcardCaretZero || isWildcardPart) {
      flags.push('floating_version')
      floating = true
    }
  }

  return { invalid: false, flags, secret, insecureTransport, floating, unpinnedSource }
}

function collectOverrideSpecs(obj, depth = 0, out = []) {
  if (depth > 8) throw Error('Overrides nesting exceeds maximum depth.')
  for (const [, val] of Object.entries(obj)) {
    if (typeof val === 'string') {
      out.push({ ok: true, value: val })
    } else if (isPlainObject(val)) {
      collectOverrideSpecs(val, depth + 1, out)
    } else {
      out.push({ ok: false })
    }
  }
  return out
}

function collectMetadataStrings(value, depth = 0, out = []) {
  if (depth > 6) return out
  if (typeof value === 'string') {
    out.push(value)
  } else if (Array.isArray(value)) {
    for (const item of value) collectMetadataStrings(item, depth + 1, out)
  } else if (isPlainObject(value)) {
    for (const item of Object.values(value)) collectMetadataStrings(item, depth + 1, out)
  }
  return out
}

/**
 * Audit an exported package.json manifest locally without exposing package names,
 * script commands, URLs, or secrets.
 * Accepts `{ manifest }` containing a JSON-serialized package.json object.
 */
export function checkPkg(input) {
  if (!isPlainObject(input)) {
    throw Error('Supply an object with a manifest string.')
  }
  const raw = input.manifest
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply a valid UTF-8 package.json manifest up to 512 KiB.')
  }

  const parsed = JSON.parse(raw.replace(/^\uFEFF/, ''))
  if (!isPlainObject(parsed)) {
    throw Error('Expected a JSON object representing package.json.')
  }

  const counts = {
    entriesChecked: 0,
    dependenciesChecked: 0,
    scriptsChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    floatingVersion: 0,
    unpinnedSource: 0,
    insecureTransport: 0,
    installScript: 0,
    riskyScript: 0,
    duplicateDependency: 0,
    secretExposed: 0,
    missingMetadata: 0
  }

  const events = []
  let totalEvents = 0
  const pushEvent = (kind, section, index, flags) => {
    totalEvents++
    if (kind === 'invalid_entry') counts.invalid++
    else counts.warnings++
    if (events.length < maxEvents) {
      events.push({ kind, section, index, flags })
    }
  }

  const ensureEntryBudget = () => {
    counts.entriesChecked++
    if (counts.entriesChecked > maxEntries) {
      throw Error('Supply at most 5,000 manifest entries.')
    }
  }

  const primaryDepNames = {
    dependencies: new Set(),
    devDependencies: new Set(),
    optionalDependencies: new Set()
  }

  for (const section of depSections) {
    if (!Object.hasOwn(parsed, section)) continue
    const block = parsed[section]
    if (!isPlainObject(block)) {
      throw Error('Dependency sections must be JSON objects.')
    }

    let idx = 0
    for (const [pkgName, rawVal] of Object.entries(block)) {
      idx++
      if (Object.hasOwn(primaryDepNames, section)) {
        primaryDepNames[section].add(pkgName)
      }

      if (section === 'overrides' && isPlainObject(rawVal)) {
        const nestedSpecs = collectOverrideSpecs(rawVal)
        for (const item of nestedSpecs) {
          ensureEntryBudget()
          counts.dependenciesChecked++
          if (!item.ok) {
            pushEvent('invalid_entry', section, idx, ['invalid_specifier'])
            continue
          }
          const res = analyzeSpecifier(item.value)
          if (res.invalid) {
            pushEvent('invalid_entry', section, idx, res.flags)
            continue
          }
          counts.valid++
          if (res.flags.length) {
            if (res.floating) counts.floatingVersion++
            if (res.unpinnedSource) counts.unpinnedSource++
            if (res.insecureTransport) counts.insecureTransport++
            if (res.secret) counts.secretExposed++
            pushEvent('dependency_warning', section, idx, res.flags)
          }
        }
        continue
      }

      ensureEntryBudget()
      counts.dependenciesChecked++

      if (typeof rawVal !== 'string') {
        pushEvent('invalid_entry', section, idx, ['invalid_specifier'])
        continue
      }

      const res = analyzeSpecifier(rawVal)
      if (res.invalid) {
        pushEvent('invalid_entry', section, idx, res.flags)
        continue
      }

      counts.valid++
      const flags = [...res.flags]

      if (section === 'devDependencies' && primaryDepNames.dependencies.has(pkgName)) {
        flags.push('duplicate_dependency')
        counts.duplicateDependency++
      } else if (section === 'optionalDependencies' && primaryDepNames.dependencies.has(pkgName)) {
        flags.push('duplicate_dependency')
        counts.duplicateDependency++
      }

      if (flags.length) {
        if (res.floating) counts.floatingVersion++
        if (res.unpinnedSource) counts.unpinnedSource++
        if (res.insecureTransport) counts.insecureTransport++
        if (res.secret) counts.secretExposed++
        pushEvent('dependency_warning', section, idx, flags)
      }
    }
  }

  if (Object.hasOwn(parsed, 'scripts')) {
    const scripts = parsed.scripts
    if (!isPlainObject(scripts)) {
      throw Error('Scripts section must be a JSON object.')
    }
    let idx = 0
    for (const [scriptName, scriptCmd] of Object.entries(scripts)) {
      idx++
      ensureEntryBudget()
      counts.scriptsChecked++

      if (typeof scriptCmd !== 'string' || !scriptCmd.trim()) {
        pushEvent('invalid_entry', 'scripts', idx, ['invalid_script'])
        continue
      }

      counts.valid++
      const flags = []
      if (lifecycleInstallHooks.has(scriptName.toLowerCase())) {
        flags.push('lifecycle_install_script')
        counts.installScript++
      }

      let isRisky = false
      if (pipeToShellRe.test(scriptCmd)) {
        flags.push('pipe_to_shell')
        isRisky = true
      }
      if (destructiveRmRe.test(scriptCmd)) {
        flags.push('destructive_rm')
        isRisky = true
      }
      if (insecureChmodRe.test(scriptCmd)) {
        flags.push('insecure_chmod')
        isRisky = true
      }
      if (hasSecretInText(scriptCmd)) {
        flags.push('secret_in_script')
        counts.secretExposed++
        isRisky = true
      }

      if (isRisky) counts.riskyScript++
      if (flags.length) {
        pushEvent('script_warning', 'scripts', idx, flags)
      }
    }
  }

  const rootFlags = []
  if (typeof parsed.name !== 'string' || !parsed.name.trim()) {
    rootFlags.push('missing_name')
  }
  if (parsed.private !== true && (typeof parsed.license !== 'string' || !parsed.license.trim())) {
    rootFlags.push('missing_license')
  }
  if (!isPlainObject(parsed.engines) || typeof parsed.engines.node !== 'string' || !parsed.engines.node.trim()) {
    rootFlags.push('missing_engines')
  }
  if (rootFlags.length) {
    counts.missingMetadata += rootFlags.length
    pushEvent('metadata_warning', 'root', 1, rootFlags)
  }

  const metaFields = ['repository', 'homepage', 'bugs', 'author', 'publishConfig', 'config']
  const metaFlags = []
  for (const field of metaFields) {
    if (!Object.hasOwn(parsed, field)) continue
    for (const s of collectMetadataStrings(parsed[field])) {
      if (hasSecretInText(s) && !metaFlags.includes('secret_in_metadata')) {
        metaFlags.push('secret_in_metadata')
        counts.secretExposed++
      }
    }
  }
  if (isPlainObject(parsed.publishConfig) && typeof parsed.publishConfig.registry === 'string') {
    const reg = parsed.publishConfig.registry.trim()
    if (/^http:\/\//i.test(reg) && !isLocalhostHttp(reg)) {
      metaFlags.push('insecure_transport')
      counts.insecureTransport++
    }
  }
  if (metaFlags.length) {
    pushEvent('metadata_warning', 'metadata', 1, metaFlags)
  }

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
