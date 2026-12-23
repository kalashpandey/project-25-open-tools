// SPDX-License-Identifier: MIT
// Local secret & credential leak checker. Scans exported logs, configs,
// diffs, or JSON text in memory and returns redacted counts, 1-based line
// numbers, and enum flags without echoing matched secrets, keys, or lines.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxEvents = 50

const placeholderValue = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,64}\}?|\{\{[^}]{1,64}\}?\}?|process\.env\.[A-Za-z0-9_]+|env\.[A-Za-z0-9_]+|true|false|null|undefined)$/i
const placeholderToken = /^sk-(?:proj-|ant-api\d*-)?(?:x{4,}|your[_-]|example|placeholder)/i

const providerKeyRe = /(?:^|[^A-Za-z0-9_-])((?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}|(?:npm_|hf_)[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})(?=$|[^A-Za-z0-9_-])/g
const privateKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/
const authHeaderRe = /(?:^|[\s"'`{,])authorization['"]?\s*[:=]\s*['"]?(?:bearer|basic|token)\s+([^\s'",;}]{6,})/gi
const credentialUriRe = /\b[a-z][a-z0-9+.-]{1,15}:\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const jwtRe = /(?:^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})(?=$|[^A-Za-z0-9_-])/
const inlineSecretRe = /(?:^|[\s,{;"'])(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|access_?token|refresh_?token|bearer_?token|session_?token)['"]?\s*[:=]\s*(['"]?)([^\s'",;}]{8,})\1/gi

function isPlaceholder(value) {
  const trimmed = value.trim()
  return !trimmed || placeholderValue.test(trimmed) || placeholderToken.test(trimmed)
}

/**
 * Scan exported text for potential secret or credential leaks without echoing
 * matched tokens, key names, hosts, or line contents.
 * Accepts `{ text }`.
 */
export function checkLeaks(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw Error('Supply an object with a text string.')
  }
  const raw = input.text
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply valid UTF-8 text up to 512 KiB.')
  }

  const lines = raw.replace(/^\uFEFF/, '').split(/\r?\n/)
  if (lines.length > maxLines) {
    throw Error('Supply at most 20,000 lines.')
  }

  const counts = {
    linesChecked: lines.length,
    flaggedLines: 0,
    findings: 0,
    providerKey: 0,
    privateKey: 0,
    authHeader: 0,
    credentialUri: 0,
    jwt: 0,
    inlineSecret: 0
  }

  const events = []
  let truncated = false

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i]
    if (!lineText.trim()) continue

    const flags = []

    for (const match of lineText.matchAll(providerKeyRe)) {
      if (!isPlaceholder(match[1])) {
        flags.push('provider_key')
        counts.providerKey++
        break
      }
    }

    if (privateKeyRe.test(lineText)) {
      flags.push('private_key_block')
      counts.privateKey++
    }

    for (const match of lineText.matchAll(authHeaderRe)) {
      if (!isPlaceholder(match[1])) {
        flags.push('auth_header')
        counts.authHeader++
        break
      }
    }

    for (const match of lineText.matchAll(credentialUriRe)) {
      if (!isPlaceholder(match[1]) && !isPlaceholder(match[2])) {
        flags.push('credential_uri')
        counts.credentialUri++
        break
      }
    }

    if (jwtRe.test(lineText)) {
      flags.push('jwt_token')
      counts.jwt++
    }

    for (const match of lineText.matchAll(inlineSecretRe)) {
      if (!isPlaceholder(match[2])) {
        flags.push('inline_secret')
        counts.inlineSecret++
        break
      }
    }

    if (flags.length) {
      counts.flaggedLines++
      counts.findings += flags.length
      if (events.length < maxEvents) {
        events.push({ kind: 'leak_detected', line: i + 1, flags })
      } else {
        truncated = true
      }
    }
  }

  return { counts, events, truncated }
}
