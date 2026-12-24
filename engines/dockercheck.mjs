// SPDX-License-Identifier: MIT
// Local Dockerfile / Containerfile hygiene checker. Parses exported Dockerfile
// text in memory and returns redacted counts, 1-based line numbers, and enum
// flags without echoing images, commands, arguments, env values, or secrets.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxInstructions = 5000
const maxEvents = 50

const knownInstructions = new Set([
  'ADD', 'ARG', 'CMD', 'COPY', 'ENTRYPOINT', 'ENV', 'EXPOSE', 'FROM',
  'HEALTHCHECK', 'LABEL', 'MAINTAINER', 'ONBUILD', 'RUN', 'SHELL',
  'STOPSIGNAL', 'USER', 'VOLUME', 'WORKDIR'
])

const argOptionalInstructions = new Set([])
const secretKeyRe = /(?:^|_)(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|secret_?key|token|auth_?token|client_?secret|signing_?key|encryption_?key)(?:_|$)/i
const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,})\b/
const credUriRe = /\bhttps?:\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|\s)(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|token)\s*=\s*(['"]?)([^\s'"]{6,})\1/gi
const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const sudoRe = /(?:^|[;&|]\s*|\s)sudo\s+/i
const aptInstallRe = /\bapt(?:-get)?\s+install\b/i
const aptNoRecommendsRe = /--no-install-recommends\b/i
const aptListsCleanupRe = /\/var\/lib\/apt\/lists\b/i
const insecureChmodRe = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/i
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,64}\}?|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}?\}?)$/i

function stripQuotes(value) {
  const trimmed = value.trim()
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function isPlaceholder(value) {
  const inner = stripQuotes(value).trim()
  return !inner || placeholderRe.test(inner)
}

function hasTrailingContinuation(line, escapeChar) {
  const trimmedEnd = line.replace(/[ \t]+$/, '')
  let count = 0
  for (let i = trimmedEnd.length - 1; i >= 0 && trimmedEnd[i] === escapeChar; i--) {
    count++
  }
  return count % 2 === 1
}

function stripTrailingContinuation(line, escapeChar) {
  const trimmedEnd = line.replace(/[ \t]+$/, '')
  return trimmedEnd.slice(0, -1)
}

function parseInstructions(raw) {
  const lines = raw.replace(/^\uFEFF/, '').split(/\r?\n/)
  if (lines.length > maxLines) {
    throw Error('Supply at most 20,000 lines.')
  }

  let escapeChar = '\\'
  if (lines.length > 0) {
    const dir = lines[0].trim().match(/^#\s*escape\s*=\s*([\\`])\s*$/i)
    if (dir) escapeChar = dir[1]
  }

  const instructions = []
  let active = null

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1
    const rawLine = lines[i]
    const trimmed = rawLine.trim()

    if (!active) {
      if (!trimmed || trimmed.startsWith('#')) continue
      if (instructions.length >= maxInstructions) {
        throw Error('Supply at most 5,000 Dockerfile instructions.')
      }
      if (hasTrailingContinuation(rawLine, escapeChar)) {
        active = { line: lineNo, parts: [stripTrailingContinuation(rawLine, escapeChar)] }
      } else {
        instructions.push({ line: lineNo, text: trimmed })
      }
    } else {
      if (!trimmed || trimmed.startsWith('#')) continue
      if (hasTrailingContinuation(rawLine, escapeChar)) {
        active.parts.push(stripTrailingContinuation(rawLine, escapeChar).trimStart())
      } else {
        active.parts.push(trimmed)
        instructions.push({ line: active.line, text: active.parts.join(' ').trim() })
        active = null
      }
    }
  }

  if (active) {
    instructions.push({ line: active.line, text: active.parts.join(' ').trim() })
  }

  if (!instructions.length) {
    throw Error('Supply at least one Dockerfile instruction.')
  }

  return { linesChecked: lines.length, instructions }
}

function splitTokens(text) {
  const tokens = []
  let current = ''
  let quote = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quote) {
      current += ch
      if (ch === quote && text[i - 1] !== '\\') quote = null
    } else if (ch === '"' || ch === "'") {
      quote = ch
      current += ch
    } else if (/\s/.test(ch)) {
      if (current) {
        tokens.push(current)
        current = ''
      }
    } else {
      current += ch
    }
  }
  if (current) tokens.push(current)
  return tokens
}

function parseKeyValuePairs(keyword, args) {
  const pairs = []
  if (keyword === 'ARG') {
    const tokens = splitTokens(args)
    for (const tok of tokens) {
      const eq = tok.indexOf('=')
      if (eq === -1) pairs.push({ key: tok, value: '' })
      else pairs.push({ key: tok.slice(0, eq), value: tok.slice(eq + 1) })
    }
    return pairs
  }

  // ENV supports `KEY=VAL ...` or legacy `KEY VAL`
  const tokens = splitTokens(args)
  if (!tokens.length) return pairs
  if (tokens[0].includes('=')) {
    for (const tok of tokens) {
      const eq = tok.indexOf('=')
      if (eq > 0) pairs.push({ key: tok.slice(0, eq), value: tok.slice(eq + 1) })
    }
  } else {
    const key = tokens[0]
    const idx = args.indexOf(key)
    const value = args.slice(idx + key.length).trim()
    pairs.push({ key, value })
  }
  return pairs
}

function hasSecretInPairs(pairs) {
  for (const { key, value } of pairs) {
    const cleanVal = stripQuotes(value)
    if (providerKeyRe.test(cleanVal)) return true
    for (const m of cleanVal.matchAll(credUriRe)) {
      if (!isPlaceholder(m[1]) && !isPlaceholder(m[2])) return true
    }
    if (secretKeyRe.test(key) && cleanVal && !isPlaceholder(cleanVal)) {
      return true
    }
  }
  return false
}

function checkImagePinned(image, stageNames) {
  const lower = image.toLowerCase()
  if (lower === 'scratch' || stageNames.has(lower)) return true
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(image)) return true
  if (/@sha(?:256|512):[a-f0-9]{32,}/i.test(image)) return true
  const withoutDigest = image.split('@')[0]
  const lastSlash = withoutDigest.lastIndexOf('/')
  const tail = withoutDigest.slice(lastSlash + 1)
  const colonIdx = tail.indexOf(':')
  if (colonIdx === -1) return false
  const tag = tail.slice(colonIdx + 1).toLowerCase()
  return tag !== '' && tag !== 'latest'
}

function checkRunFlags(args) {
  const flags = []
  if (pipeToShellRe.test(args)) flags.push('pipe_to_shell')
  if (sudoRe.test(args)) flags.push('sudo_in_run')
  if (aptInstallRe.test(args) && (!aptNoRecommendsRe.test(args) || !aptListsCleanupRe.test(args))) {
    flags.push('apt_without_cleanup')
  }
  if (insecureChmodRe.test(args)) flags.push('insecure_chmod')

  let hasCred = providerKeyRe.test(args)
  if (!hasCred) {
    for (const m of args.matchAll(credUriRe)) {
      if (!isPlaceholder(m[1]) && !isPlaceholder(m[2])) {
        hasCred = true
        break
      }
    }
  }
  if (!hasCred) {
    for (const m of args.matchAll(inlineCredRe)) {
      if (!isPlaceholder(m[2])) {
        hasCred = true
        break
      }
    }
  }
  if (hasCred) flags.push('inline_credential')
  return flags
}

/**
 * Audit exported Dockerfile / Containerfile text locally without echoing base
 * images, commands, arguments, env values, or secrets. Accepts `{ dockerfile }`.
 */
export function checkDocker(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw Error('Supply an object with a dockerfile string.')
  }
  const raw = input.dockerfile
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply valid UTF-8 Dockerfile text up to 512 KiB.')
  }

  const { linesChecked, instructions } = parseInstructions(raw)

  const counts = {
    linesChecked,
    instructionsParsed: instructions.length,
    stages: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    unpinnedBase: 0,
    missingUser: 0,
    missingHealthcheck: 0,
    secretExposed: 0,
    riskyRun: 0,
    addUsage: 0,
    copyAllContext: 0,
    insecureExpose: 0
  }

  const events = []
  let truncated = false
  const pushEvent = ev => {
    if (events.length < maxEvents) events.push(ev)
    else truncated = true
  }

  const stageNames = new Set()
  let currentStage = null

  for (const inst of instructions) {
    const m = inst.text.match(/^([A-Za-z]+)(?:\s+([\s\S]*))?$/)
    if (!m) {
      counts.invalid++
      pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['invalid_instruction'] })
      continue
    }

    const keyword = m[1].toUpperCase()
    const args = (m[2] || '').trim()

    if (!knownInstructions.has(keyword)) {
      counts.invalid++
      pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['invalid_instruction'] })
      continue
    }

    if (!args && !argOptionalInstructions.has(keyword)) {
      counts.invalid++
      pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['missing_argument'] })
      continue
    }

    if (!currentStage && keyword !== 'FROM' && keyword !== 'ARG') {
      counts.invalid++
      pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['instruction_before_from'] })
      continue
    }

    if (keyword === 'FROM') {
      const tokens = splitTokens(args)
      let idx = 0
      let syntaxBad = false
      while (idx < tokens.length && tokens[idx].startsWith('--')) {
        if (!/^--platform=[^\s]+$/i.test(tokens[idx])) {
          syntaxBad = true
          break
        }
        idx++
      }
      if (syntaxBad || idx >= tokens.length) {
        counts.invalid++
        pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['invalid_syntax'] })
        continue
      }

      const image = tokens[idx++]
      let stageAlias = null
      if (idx < tokens.length) {
        if (tokens.length - idx !== 2 || tokens[idx].toLowerCase() !== 'as' || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(tokens[idx + 1])) {
          counts.invalid++
          pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['invalid_syntax'] })
          continue
        }
        stageAlias = tokens[idx + 1].toLowerCase()
      }

      counts.valid++
      counts.stages++
      const pinned = checkImagePinned(image, stageNames)
      if (stageAlias) stageNames.add(stageAlias)

      currentStage = {
        fromLine: inst.line,
        userIsNonRoot: false,
        rootUserLine: null,
        hasHealthcheck: false
      }

      if (!pinned) {
        counts.unpinnedBase++
        counts.warnings++
        pushEvent({ kind: 'stage_warning', line: inst.line, flags: ['unpinned_latest_tag'] })
      }
      continue
    }

    if (keyword === 'EXPOSE') {
      const tokens = splitTokens(args)
      let badPort = false
      let insecurePort = false
      for (const tok of tokens) {
        if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?(?:\/(?:tcp|udp))?$/i.test(tok)) continue
        const pm = tok.match(/^(\d{1,5})(?:\/(tcp|udp))?$/i)
        if (!pm) {
          badPort = true
          break
        }
        const port = Number(pm[1])
        if (port < 1 || port > 65535) {
          badPort = true
          break
        }
        if (port === 22 || port === 23) insecurePort = true
      }
      if (badPort) {
        counts.invalid++
        pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['invalid_expose_port'] })
        continue
      }
      counts.valid++
      if (insecurePort) {
        counts.insecureExpose++
        counts.warnings++
        pushEvent({ kind: 'instruction_warning', line: inst.line, flags: ['insecure_port_exposed'] })
      }
      continue
    }

    if (keyword === 'HEALTHCHECK') {
      if (/^NONE$/i.test(args)) {
        counts.valid++
        currentStage.hasHealthcheck = false
        continue
      }
      if (!/\bCMD\s+\S+/i.test(args)) {
        counts.invalid++
        pushEvent({ kind: 'invalid_instruction', line: inst.line, flags: ['missing_argument'] })
        continue
      }
      counts.valid++
      currentStage.hasHealthcheck = true
      continue
    }

    counts.valid++
    const flags = []

    if (keyword === 'USER') {
      const userToken = splitTokens(args)[0].split(':')[0].toLowerCase()
      if (userToken === 'root' || userToken === '0') {
        currentStage.userIsNonRoot = false
        currentStage.rootUserLine = inst.line
      } else {
        currentStage.userIsNonRoot = true
        currentStage.rootUserLine = null
      }
    } else if (keyword === 'ENV' || keyword === 'ARG') {
      const pairs = parseKeyValuePairs(keyword, args)
      if (hasSecretInPairs(pairs)) {
        counts.secretExposed++
        flags.push('secret_in_env_or_arg')
      }
    } else if (keyword === 'ADD' || keyword === 'COPY') {
      const tokens = splitTokens(args)
      let hasFrom = false
      const nonFlags = []
      for (const tok of tokens) {
        if (tok.startsWith('--')) {
          if (/^--from=/i.test(tok)) hasFrom = true
        } else {
          nonFlags.push(tok)
        }
      }
      if (keyword === 'ADD') {
        counts.addUsage++
        flags.push('add_instead_of_copy')
      }
      if (!hasFrom && nonFlags.length >= 2 && (nonFlags[0] === '.' || nonFlags[0] === './')) {
        counts.copyAllContext++
        flags.push('copy_all_context')
      }
    } else if (keyword === 'RUN') {
      const runFlags = checkRunFlags(args)
      if (runFlags.length) {
        counts.riskyRun++
        flags.push(...runFlags)
      }
    } else if (keyword === 'MAINTAINER') {
      flags.push('deprecated_maintainer')
    }

    if (flags.length) {
      counts.warnings++
      pushEvent({ kind: 'instruction_warning', line: inst.line, flags })
    }
  }

  if (currentStage) {
    if (!currentStage.userIsNonRoot) {
      counts.missingUser++
      counts.warnings++
      pushEvent({
        kind: 'stage_warning',
        line: currentStage.rootUserLine || currentStage.fromLine,
        flags: ['missing_non_root_user']
      })
    }
    if (!currentStage.hasHealthcheck) {
      counts.missingHealthcheck++
      counts.warnings++
      pushEvent({
        kind: 'stage_warning',
        line: currentStage.fromLine,
        flags: ['missing_healthcheck']
      })
    }
  }

  return { counts, events, truncated }
}
